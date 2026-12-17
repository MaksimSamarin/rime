"""Provision a new exit over a pinned SSH jump, then publish its verified relay."""
from contextlib import contextmanager
import json
import secrets
import time

from .provision import ProvisionError
from .relay_control import allocate_ports, canonical_service, forwarding_service


def available_entries(relays):
    if relays is None:
        return []
    with relays.store.connection() as db:
        return [dict(row) for row in db.execute(
            """SELECT id,name,domain,username FROM fleet_relay_entries
               WHERE state='active' AND seen_at>=? ORDER BY name,id""", (time.time()-60,))]


def selected(provision, entry_id, address):
    relays = getattr(provision, 'relays', None)
    if not relays or not provision.verify:
        raise ProvisionError('Установка через вход не настроена на панели')
    entry = relays.entry(entry_id)
    if entry['state'] != 'active' or time.time() - (entry['seen_at'] or 0) > 60:
        raise ProvisionError('Нет свежей связи с выбранным входом. Повторите проверку')
    if address == entry['address']:
        raise ProvisionError('Входной и выходной сервер должны отличаться')
    return entry


@contextmanager
def jump(provision, data, address, port):
    """Both SSH handshakes terminate on the panel. No remote agent or listener."""
    import paramiko
    entry = selected(provision, data['entry_id'], address)
    access = {k:entry[k] for k in ('host','address','ssh_port','username','fingerprint')}
    for key in ('password','private_key','key_passphrase'):
        access[key] = data.get('entry_'+key, '')
    try:
        gateway = provision.connect(access)
    except ProvisionError as exc:
        raise ProvisionError('Входной сервер. '+str(exc)) from None
    finally:
        access.clear()
    with gateway:
        try:
            channel = gateway.get_transport().open_channel(
                'direct-tcpip', (address,port), ('127.0.0.1',0), timeout=10)
        except (OSError, EOFError, paramiko.SSHException):
            raise ProvisionError('Вход не открыл SSH к выходу. Проверьте доступ и разрешение TCP forwarding') from None
        with channel:
            yield channel


def pending_management(relays, node, address, port, api_port):
    """A provisional node must never be contacted directly, even after a restart."""
    with relays.store.connection() as db:
        db.execute('BEGIN')
        route = db.execute("""SELECT t.id,t.entry,t.origin,t.state,e.address FROM fleet_tunnels t
            JOIN fleet_managed m ON m.id=t.id JOIN fleet_relay_entries e ON e.id=t.entry
            WHERE t.node=? AND t.state<>'deleted'""",(node,)).fetchone()
        if not route:
            return None
        ports = {r[0]:r[1] for r in db.execute("""SELECT origin_port,public_port FROM fleet_tunnel_services
            WHERE tunnel=? AND entry=? AND state=? AND kind='management' AND protocol='tcp'""",
            (route['id'],route['entry'],route['state']))}
    if route['state']=='active' and not ports:
        return None
    if route['state'] not in ('preparing','active') or route['origin']!=address or set(ports)!={port,api_port}:
        raise ConnectionError('Управление новой нодой через вход требует сверки')
    return route['address'],ports[port],ports[api_port]


def withdraw(relays, job, entry_id):
    """Retryable cleanup, including a lost response to the last GOST add."""
    with relays.store.connection() as db:
        route = db.execute('SELECT * FROM fleet_tunnels WHERE id=?',(job,)).fetchone()
        if not route or route['state']=='deleted':
            return
        if (route['entry']!=entry_id or route['state'] not in ('preparing','needs_reconcile')
                or json.loads(route['flags']).get('provision_job')!=job
                or db.execute('SELECT 1 FROM fleet_managed WHERE id=? AND active=1',(job,)).fetchone()):
            raise ProvisionError('Нельзя снять правила опубликованной или другой ноды')
        rules = [json.loads(row['config']) for row in db.execute(
            'SELECT config FROM fleet_tunnel_services WHERE tunnel=? AND entry=?',(job,entry_id))]
    try:
        control = relays.control(relays.entry(entry_id))
        actual = {s['name']:s for s in control.services()}
        for rule in rules:
            live = actual.get(rule['name'])
            if live and canonical_service(live)!=canonical_service(rule):
                raise ProvisionError('Правила входа изменились. Нужна сверка')
        for rule in rules:
            if rule['name'] in actual:
                control.remove(rule['name'])
        control.save()
    except Exception:
        with relays.store.connection(write=True) as db:
            db.execute("UPDATE fleet_tunnels SET state='needs_reconcile' WHERE id=?",(job,))
            db.execute("UPDATE fleet_tunnel_services SET state='needs_reconcile' WHERE tunnel=?",(job,))
        raise
    with relays.store.connection(write=True) as db:
        db.execute("UPDATE fleet_tunnels SET state='deleted' WHERE id=?",(job,))
        db.execute("UPDATE fleet_tunnel_services SET state='deleted' WHERE tunnel=?",(job,))


class EntryDeployment:
    def __init__(self, provision, data, job, ports):
        self.job = job
        self.origin = data['address']
        self.entry = selected(provision,data['entry_id'],self.origin)
        self.relays = provision.relays
        self.native = data['protocol']=='vless'
        if self.native and not provision.settings.get('control_source'):
            raise ProvisionError('Для управления через вход настройте IPv4 панели в control_source')
        if len(ports)!=len(set(ports)) or (data['ssh_port'],'tcp') in ports:
            raise ProvisionError('Порты VPN, управления и SSH не должны пересекаться')
        specs = [dict(kind='management' if self.native and i>=len(ports)-2 else 'vpn',
                      origin_port=number,protocol=net,proxy=None)
                 for i,(number,net) in enumerate(ports)]
        self.services = allocate_ports(specs,self.relays.occupied_ports(self.entry))
        self.reserved = self.staged = self.accepted = False
        self.result = None

    def summary(self):
        summary = {'Установка по SSH':'Через '+self.entry['name']+' без открытия SSH-порта на входе',
                   'Адрес в подписке':self.entry['domain']}
        for kind,title in [('vpn','VPN на входе → выход'),('management','Управление mTLS')]:
            mappings = [f"{s['public_port']}/{s['protocol']} → {s['origin_port']}"
                        for s in self.services if s['kind']==kind]
            if mappings:
                summary[title] = ', '.join(mappings)
        return summary

    def reserve(self):
        identity = self.entry['id']
        with self.relays.lock:
            if identity in self.relays.busy:
                raise ProvisionError('На входе выполняется другая операция. Повторите проверку')
            self.relays.busy.add(identity)
            self.reserved = True
        current = selected(self.relays.provision,identity,self.origin)
        if any(self.entry[key]!=current[key] for key in ('address','domain','host','fingerprint','ssh_port','username')):
            raise ProvisionError('Входной сервер изменился. Повторите проверку')
        occupied = self.relays.occupied_ports(current)
        if any((s['public_port'],s['protocol']) in occupied for s in self.services):
            raise ProvisionError('Порт на входе уже занят. Повторите проверку для нового плана')

    def release(self):
        if self.reserved:
            with self.relays.lock:
                self.relays.busy.discard(self.entry['id'])
                self.reserved = False

    def stage(self, registration):
        node = registration['node']
        if self.native and (registration.get('management_auth')!='controller-mtls-v1'
                            or not registration.get('management_tls',{}).get('certificate')):
            raise ProvisionError('Установленная служба не поддерживает управление с mTLS')
        eid = self.entry['id']
        with self.relays.store.connection(write=True) as db:
            row = db.execute('SELECT * FROM fleet_managed WHERE id=? AND active=0',(self.job,)).fetchone()
            if not row or node!=('xray:'+str(row['native_id']) if self.native else self.job):
                raise ProvisionError('Регистрация новой ноды изменилась')
            if self.native:
                identity = db.execute('SELECT id,address,port,api_port,created_at FROM nodes WHERE id=?',
                                      (row['native_id'],)).fetchone()
            else:
                identity = db.execute('SELECT id,address,created_at FROM fleet_inventory WHERE id=?',(node,)).fetchone()
            if not identity or identity['address']!=self.origin:
                raise ProvisionError('Адрес выходной ноды изменился')
            self.source = dict(node=node,identity=dict(identity),native=dict(identity) if self.native else None)
            db.execute("""INSERT INTO fleet_tunnels(id,node,entry,origin,generation,state,created_at,snapshot,flags)
                          VALUES(?,?,?,?,?,'preparing',?,?,?)""",
                       (self.job,node,eid,self.origin,str(identity['created_at']),time.time(),
                        json.dumps(self.source),json.dumps({'include_proxies':False,'provision_job':self.job})))
            for service in self.services:
                key = secrets.token_hex(16)
                rule = forwarding_service(key+'-'+secrets.token_hex(4),service['public_port'],
                                          self.origin,service['origin_port'],service['protocol'])
                service.update(id=key,config=rule)
                db.execute("INSERT INTO fleet_tunnel_services VALUES(?,?,?,?,?,?,?,?,?,'preparing')",
                           (key,self.job,eid,service['kind'],None,service['protocol'],
                            service['origin_port'],service['public_port'],json.dumps(rule)))
        self.staged = True
        control = self.relays.control(self.entry)
        for service in self.services:
            control.add(service['config'])
        control.save()

    def start_native(self):
        from .native_sources import current
        from app import xray
        node = self.source['node']
        # The observer can deliver the allowlist before Xray is started.
        policy = current.refresh(node)
        if self.entry['address'] not in policy['sources']:
            raise ProvisionError('Вход отсутствует в списке разрешённых источников управления')
        current.wait_applied(policy)
        native = self.source['native']
        with self.relays.store.connection(write=True) as db:
            if db.execute("""UPDATE nodes SET status='connecting' WHERE id=? AND name=? AND status='disabled'
                             AND address=?""",(native['id'],'fleet-'+self.job,self.origin)).rowcount!=1:
                raise ProvisionError('Изменилась регистрация новой ноды')
        xray.operations.connect_node(native['id'],refresh_endpoint=True)

    def verify(self, target):
        from . import native_sources
        if target['node']!=self.source['node'] or target['expected_ip']!=self.origin:
            raise ProvisionError('Изменился адрес проверки новой ноды')
        modes = target.get('transport_profiles',[])
        configs = target.get('variants') or [target['config']]
        if modes and len(configs)!=len(modes):
            raise ProvisionError('Не все профили доступны для проверки')
        targets = [{**target,'config':config,'variants':[],
                    'transport_profiles':modes[i:i+1]} for i,config in enumerate(configs)]
        profile = self.relays.proxies.recovery.load(target['node'])
        try:
            self.result = self.relays.verify_route(self.source,profile,self.entry,self.origin,
                                                   self.services,targets=targets)
            if not self.result['passed'] or (self.native and not self.result['management_passed']):
                raise ProvisionError('Не подтверждена передача через вход')
        finally:
            if self.native:
                native_sources.current.refresh(target['node'],clear_leases=True)
        return self.result

    def publish(self, db):
        if not self.result or not self.result['passed']:
            raise ProvisionError('Маршрут ещё не проверен')
        if not db.execute('SELECT 1 FROM fleet_managed WHERE id=? AND active=0',(self.job,)).fetchone():
            raise ProvisionError('Регистрация ноды изменилась до публикации')
        saved = {row['id']:row for row in db.execute(
            'SELECT * FROM fleet_tunnel_services WHERE tunnel=?',(self.job,))}
        for item in self.services:
            actual = saved.get(item['id'])
            if (not actual or any(item[k]!=actual[k] for k in ('kind','protocol','public_port','origin_port'))
                    or json.loads(actual['config'])!=item['config']):
                raise ProvisionError('Карта портов изменилась после проверки')
        if db.execute("""UPDATE fleet_tunnels SET state='active',result=?,checked_at=?
                         WHERE id=? AND node=? AND state='preparing' AND entry=? AND origin=?""",
                      (json.dumps(self.result),time.time(),self.job,self.source['node'],
                       self.entry['id'],self.origin)).rowcount!=1:
            raise ProvisionError('Маршрут изменился во время установки')
        if db.execute("""UPDATE fleet_tunnel_services SET state='active'
                         WHERE tunnel=? AND entry=? AND state='preparing'""",
                      (self.job,self.entry['id'])).rowcount!=len(self.services):
            raise ProvisionError('Карта портов изменилась во время установки')
