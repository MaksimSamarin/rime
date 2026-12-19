"""Refresh the physical IP of a managed direct node without changing its links."""
from dataclasses import dataclass
import ipaddress
import json
import logging
import socket
import ssl
import time

from .native_trust import match_certificate
from .provision import ProvisionError

LOG = logging.getLogger('fleet')
INTERVAL = 60


def public_v4(host):
    """Require one unambiguous IPv4. Never choose a member of a DNS pool."""
    if not host or not isinstance(host, str) or '.' not in host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    records = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    values = {row[4][0] for row in records}
    if len(values) != 1 or any(row[0] != socket.AF_INET for row in records):
        return None
    address = ipaddress.IPv4Address(values.pop())
    if not address.is_global or address.is_multicast or address.is_reserved:
        return None
    return str(address)


@dataclass(frozen=True)
class Registration:
    job: str
    node: str
    domain: str
    address: str
    generation: str
    native_id: int | None
    port: int
    pin: str
    proxies: tuple

    def proxy_updates(self, target):
        for proxy,host,address,domain,generation,_ in self.proxies:
            if domain.lower()!=self.domain.lower():
                continue
            try:
                ipaddress.IPv4Address(host)
            except ValueError:
                new_host=host
            else:
                new_host=target
            if address!=target or new_host!=host:
                yield proxy,new_host,generation


def _snapshot(db, job):
    """Re-read the same registration under the write lock after network I/O."""
    row = db.execute('SELECT * FROM fleet_managed WHERE id=? AND active=1', (job,)).fetchone()
    if not row:
        return None
    native = row['native_id']
    node = 'xray:' + str(native) if native is not None else job
    if node == 'xray:local':
        return None
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'fleet_tunnels' in tables and db.execute(
            "SELECT 1 FROM fleet_tunnels WHERE node=? AND state<>'deleted'", (node,)).fetchone():
        return None
    if db.execute("SELECT 1 FROM fleet_node_transfers WHERE node=? AND state='switched'", (node,)).fetchone():
        return None
    if db.execute("""SELECT 1 FROM fleet_jobs WHERE state='running'
                     AND (id=? OR json_extract(context,'$.move_node')=?)""", (job,node)).fetchone():
        return None
    if db.execute("SELECT 1 FROM fleet_proxy_jobs WHERE node=? AND state='running'", (node,)).fetchone():
        return None
    if native is not None:
        identity = db.execute("SELECT * FROM nodes WHERE id=? AND status<>'disabled'", (native,)).fetchone()
        if not identity or row['protocol'] != 'vless':
            return None
        trust = db.execute("SELECT certificate FROM fleet_native_trust WHERE node=? AND generation=?",
                           (node,str(identity['created_at']))).fetchone()
        port, pin = identity['port'], trust[0] if trust else ''
    else:
        identity = db.execute("SELECT * FROM fleet_inventory WHERE id=? AND enabled=1", (job,)).fetchone()
        if not identity or row['protocol'] != 'hysteria2':
            return None
        # A completed transfer supersedes the installer's original SSH pin.
        latest = db.execute("""SELECT context FROM fleet_jobs WHERE state='succeeded'
                               AND (id=? OR json_extract(context,'$.move_node')=?)
                               ORDER BY created_at DESC LIMIT 1""", (job,node)).fetchone()
        context = json.loads(latest[0]) if latest else {}
        port, pin = context.get('ssh_port',22), context.get('fingerprint','')
    try:
        ipaddress.IPv4Address(identity['address'])
    except ValueError:
        return None
    proxies = tuple(tuple(p) for p in db.execute(
        """SELECT id,host,address,domain,node_generation,runtime_id FROM fleet_proxy_services
           WHERE node=? AND active=1 ORDER BY id""", (node,)))
    return Registration(job,node,row['domain'],identity['address'],str(identity['created_at']),
                        native,port,pin,proxies)


def _conflict(db, item, target):
    if db.execute('SELECT 1 FROM nodes WHERE address=? AND id<>?', (target,item.native_id or -1)).fetchone():
        return True
    if db.execute('SELECT 1 FROM fleet_inventory WHERE address=? AND id<>?', (target,item.job)).fetchone():
        return True
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_relay_entries'").fetchone():
        if db.execute("SELECT 1 FROM fleet_relay_entries WHERE state<>'deleted' AND address IN (?,?)",
                      (item.address,target)).fetchone():
            return True
    return False


def _event(db, node, blocked, changed=False):
    now = time.time()
    row = db.execute("""SELECT id FROM fleet_events WHERE node=? AND code='dns_sync_blocked'
                        AND resolved_at IS NULL""", (node,)).fetchone()
    if blocked:
        if row:
            db.execute('UPDATE fleet_events SET last_at=?,occurrences=occurrences+1 WHERE id=?',(now,row[0]))
        else:
            db.execute("""INSERT INTO fleet_events(node,code,severity,first_at,last_at)
                          VALUES(?,'dns_sync_blocked','warning',?,?)""", (node,now,now))
    elif row:
        db.execute('UPDATE fleet_events SET last_at=?,resolved_at=? WHERE id=?',(now,now,row[0]))
    if changed:
        db.execute("""INSERT INTO fleet_events(node,code,severity,first_at,last_at,resolved_at)
                      VALUES(?,'dns_sync_applied','info',?,?,?)""",(node,now,now,now))


class ManagedDNS:
    def __init__(self, provision, proxies, xray, guard):
        self.provision = provision
        self.store = provision.store
        self.proxies = proxies
        self.xray = xray
        self.guard = guard
        self.pending = {}

    def _verify(self, item, target):
        if not item.pin or not item.port:
            return False
        # Never pass panel login material, user keys or a proxy password to a DNS candidate.
        if item.native_id is not None:
            certificate = ssl.get_server_certificate((target,item.port),timeout=5)
            match_certificate(item.pin,certificate)
            return True
        scan = self.provision.scan(target,item.port)
        return scan['address']==target and scan['fingerprint']==item.pin

    def _apply(self, item, target):
        with self.guard, self.store.connection(write=True) as db:
            if _snapshot(db,item.job)!=item or _conflict(db,item,target):
                return False
            if item.native_id is not None and item.address!=target:
                db.execute("UPDATE nodes SET address=?,status='connecting',message=NULL WHERE id=?",
                           (target,item.native_id))
            elif item.native_id is None and item.address!=target:
                db.execute("UPDATE fleet_inventory SET address=? WHERE id=?",(target,item.job))
            for proxy,new_host,generation in item.proxy_updates(target):
                if not generation or self.proxies.current_generation(db,item.node)!=generation:
                    raise ProvisionError('Прокси относится к другой регистрации')
                db.execute("""UPDATE fleet_proxy_services SET host=?, address=?,checked_at=0,result='{}'
                              WHERE id=? AND active=1 AND node=?""",(new_host,target,proxy,item.node))
            _event(db,item.node,False,changed=True)
        if item.native_id is not None and item.address!=target:
            self.xray.operations.connect_node(item.native_id,refresh_endpoint=True)
        return True

    def sync(self, job):
        with self.store.connection() as db:
            item = _snapshot(db,job)
        if item is None:
            self.pending.pop(job,None)
            return
        target = public_v4(item.domain)
        if not target or (target==item.address and not any(item.proxy_updates(target))):
            self.pending.pop(job,None)
            if target:
                with self.store.connection() as db:
                    blocked=db.execute("""SELECT 1 FROM fleet_events WHERE node=? AND
                        code='dns_sync_blocked' AND resolved_at IS NULL""",(item.node,)).fetchone()
                if blocked:
                    with self.store.connection(write=True) as db:
                        if _snapshot(db,job)==item:
                            _event(db,item.node,False)
            return
        now = time.monotonic()
        previous = self.pending.get(job)
        if not previous or previous[:2]!=(item,target) or now-previous[2]>INTERVAL*3:
            self.pending[job]=(item,target,now)
            return
        if now-previous[2]<INTERVAL/2:
            return
        self.pending.pop(job,None)
        try:
            settings=self.provision.settings
            if target==settings.get('control_source') or target in settings.get('protected_hosts',[]):
                raise ProvisionError('Защищённый адрес')
            self.provision.target(target,item.port)
            with self.store.connection() as db:
                if _conflict(db,item,target):
                    raise ProvisionError('Адрес уже занят')
            if not self._verify(item,target):
                raise ProvisionError('Не подтверждена идентичность')
            if public_v4(item.domain)!=target:
                return
            self._apply(item,target)
        except (OSError,ValueError,ProvisionError) as error:
            LOG.warning('Managed DNS check deferred for %s (%s)',item.node,type(error).__name__)
            with self.store.connection(write=True) as db:
                if _snapshot(db,job)==item:
                    _event(db,item.node,True)

    def run(self):
        with self.store.connection() as db:
            jobs={r[0] for r in db.execute('SELECT id FROM fleet_managed WHERE active=1')}
        for job in set(self.pending)-jobs:
            self.pending.pop(job,None)
        for job in sorted(jobs):
            try:
                self.sync(job)
            except Exception as error:
                self.pending.pop(job,None)
                LOG.warning('Managed DNS refresh deferred for %s (%s)',job,type(error).__name__)
