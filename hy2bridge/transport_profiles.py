"""Profiles for one managed Xray node, scoped to an existing VLESS policy."""
from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from hashlib import sha256
import hmac
import json
from pathlib import Path
from urllib.parse import quote, urlencode
from uuid import UUID


PROFILES = {
    'xhttp-h2': 'XHTTP H2',
    'xhttp-h3': 'XHTTP H3',
    'xhttp-split': 'XHTTP Split',
    'masque-h2': 'MASQUE H2',
    'masque-h3': 'MASQUE H3',
}
MASQUE_TAG = 'RIME_MASQUE'
EDGE_PORT = 24443
BACKEND_PORT = 24444
MASQUE_PORT = 28443
XRAY_VERSION = '26.11.9'
PROBE_BINARY = '/opt/rime-transports/xray'


def compact(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False)


def choices(items):
    if (not isinstance(items, list) or not items or len(items) > len(PROFILES)
            or any(not isinstance(k, str) or k not in PROFILES for k in items)
            or len(set(items)) != len(items)):
        raise ValueError('Выберите поддерживаемые варианты транспорта без повторов')
    return tuple(k for k in PROFILES if k in items)


def available(settings):
    return bool(settings.get('vless_template') and settings.get('transport_profiles_enabled') is True
                and settings.get('probe_username')
                and Path(settings.get('transport_probe_binary') or PROBE_BINARY).is_file())


def masque_credentials(job, email, auth):
    # An independent credential for each node and user. Preserve the billing email.
    if not email or ':' in email or any(ord(c)<32 for c in email):
        raise ValueError('Unsupported account name for MASQUE')
    digest = hmac.new(UUID(str(auth)).bytes, f'rime/masque/v1/{job}/{email}'.encode(), sha256)
    return base64.urlsafe_b64encode(digest.digest()).decode().rstrip('=')


def basic(job, email, auth):
    raw = f'{email}:{masque_credentials(job,email,auth)}'.encode()
    return {'Authorization': 'Basic ' + base64.b64encode(raw).decode()}


@dataclass(frozen=True)
class Profiles:
    job: str
    source: str
    modes: tuple[str, ...]
    vpn_port: int
    masque_port: int

    @classmethod
    def decode(cls, value):
        spec=json.loads(value)
        spec['modes']=choices(spec['modes'])
        return cls(**spec)

    @classmethod
    def make(cls, job, data, settings):
        modes = choices(data['transport_profiles'])
        tag = settings['vless_template']['inbound_tag']
        if not tag or tag == MASQUE_TAG or ',' in tag:
            raise ValueError('Некорректный вход шаблона VLESS')
        obj = cls(job, tag, modes, data['vpn_port'], data.get('masque_port', 8443))
        for port in (obj.vpn_port, obj.masque_port):
            if type(port) != int or not 1 <= port <= 65535:
                raise ValueError('Недопустимый порт профиля')
        if obj.xhttp and obj.masque and obj.vpn_port == obj.masque_port:
            raise ValueError('Для XHTTP и MASQUE нужны разные порты')
        if not obj.xhttp and obj.vpn_port != obj.masque_port:
            raise ValueError('Для MASQUE укажите единый порт сервера')
        return obj

    @property
    def xhttp(self):
        return any(k.startswith('xhttp-') for k in self.modes)

    @property
    def masque(self):
        return any(k.startswith('masque-') for k in self.modes)

    @property
    def path(self):
        return '/x/' + sha256(self.job.encode()).hexdigest()[:20]

    @property
    def tags(self):
        return ([self.source] if self.xhttp else []) + ([MASQUE_TAG] if self.masque else [])

    def publish(self):
        ports = []
        if 'xhttp-h2' in self.modes or 'xhttp-split' in self.modes:
            ports.append((self.vpn_port, EDGE_PORT, 'tcp'))
        if 'xhttp-h3' in self.modes or 'xhttp-split' in self.modes:
            ports.append((self.vpn_port, EDGE_PORT, 'udp'))
        for mode, net in (('masque-h2','tcp'),('masque-h3','udp')):
            if mode in self.modes:
                ports.append((self.masque_port, MASQUE_PORT, net))
        return ports

    def inbound_config(self, inbound):
        if inbound.get('protocol') != 'vless' or inbound.get('tag') != self.source:
            raise ValueError('Missing managed VLESS policy')
        accounts = inbound['settings'].get('clients', [])
        result = []
        if self.xhttp:
            result.append({
                'tag': self.source, 'protocol':'vless', 'listen':'127.0.0.1', 'port':BACKEND_PORT,
                'settings':{'decryption':'none','clients':[
                    {k: u[k] for k in ('email','level','id') if k in u} for u in accounts]},
                'streamSettings':{'network':'xhttp','security':'none',
                                  'sockopt':{'trustedXForwardedFor':[]},
                                  'xhttpSettings':{'path':self.path,'mode':'auto'}},
            })
        if self.masque:
            result.append({
                'tag':MASQUE_TAG, 'protocol':'masque', 'listen':'0.0.0.0', 'port':MASQUE_PORT,
                'settings':{'address':['10.89.0.1/16'],'mtu':1280,'clients':[
                    {'email':u['email'],'level':u.get('level',0),
                     'pass':masque_credentials(self.job,u['email'],u['id'])} for u in accounts]},
                'streamSettings':{'network':'masque','security':'tls','masqueSettings':{},
                                  'tlsSettings':{'alpn':[k[-2:] for k in self.modes if k.startswith('masque-')]}},
            })
        return result

    def caddy(self, domain):
        protocols = ['h1','h2']
        if (self.vpn_port, EDGE_PORT, 'udp') in self.publish():
            protocols.append('h3')
        proxy = {'handler':'reverse_proxy','transport':{'protocol':'http','versions':['h2c']},
                 'upstreams':[{'dial':f'127.0.0.1:{BACKEND_PORT}'}], 'flush_interval':-1,
                 'headers':{'request':{'delete':['X-Forwarded-For']}}}
        server = {'listen':[f':{EDGE_PORT}'],'protocols':protocols,'automatic_https':{'disable':True},
                  'tls_connection_policies':[{}], 'routes':[
                      {'match':[{'host':[domain],'path':[self.path,self.path+'/*']}],'handle':[proxy]},
                      {'handle':[{'handler':'static_response','status_code':404}]}]}
        return {'admin':{'disabled':True,'config':{'persist':False}},
                'apps':{'tls':{'certificates':{'load_files':[{'certificate':'/state/cert.pem','key':'/state/key.pem'}]}},
                        'http':{'servers':{'vpn':server}}}}

    def client(self, variant, domain, email, auth):
        if variant not in self.modes:
            raise ValueError('Unknown profile')
        alpn = 'h2' if variant.endswith('-h2') else 'h3'
        tls = {'serverName':domain, 'alpn':[alpn]}
        if alpn == 'h2':
            tls['fingerprint']='chrome'
        stream = {'security':'tls','tlsSettings':tls}
        if variant.startswith('masque-'):
            stream.update(network='masque',masqueSettings={'headers':basic(self.job,email,auth)})
            return {'protocol':'masque','settings':{'address':domain,'port':self.masque_port},'streamSettings':stream}
        xs = {'path':self.path, 'host':domain, 'mode':'stream-up' if alpn=='h2' else 'packet-up'}
        if variant=='xhttp-split':
            xs['extra']={'downloadSettings':{
                'address':domain,'port':self.vpn_port,'network':'xhttp','security':'tls',
                'tlsSettings':{'serverName':domain,'alpn':['h2'],'fingerprint':'chrome'},
                'xhttpSettings':{'host':domain,'path':self.path}}}
        stream.update(network='xhttp',xhttpSettings=xs)
        return {'protocol':'vless','settings':{'vnext':[{
            'address':domain,'port':self.vpn_port,'users':[{'id':str(auth),'encryption':'none'}]}]},
            'streamSettings':stream}

    def outbounds(self, domain, name, email, auth, routes=None):
        def endpoint(port, network):
            if not routes:
                return domain,port
            entry=routes[('vpn',port,network)]
            return entry['domain'],entry['public_port']

        for variant in self.modes:
            outbound=self.client(variant,domain,email,auth)
            stream=outbound['streamSettings']
            tls=stream['tlsSettings']
            network='udp' if tls['alpn']==['h3'] else 'tcp'
            if outbound['protocol']=='masque':
                target=outbound['settings']
            else:
                target=outbound['settings']['vnext'][0]
            target['address'],target['port']=endpoint(target['port'],network)
            download=stream.get('xhttpSettings',{}).get('extra',{}).get('downloadSettings')
            if download:
                download['address'],download['port']=endpoint(self.vpn_port,'tcp')
            yield variant,name+' · '+PROFILES[variant],outbound

    def links(self, domain, name, email, auth, routes=None):
        for variant,label,outbound in self.outbounds(domain,name,email,auth,routes):
            stream=outbound['streamSettings']
            tls=stream['tlsSettings']
            query={'security':'tls','sni':domain,'alpn':tls['alpn'][0],
                   'rimeId':sha256(self.job.encode()).hexdigest()[:24]+'-'+variant}
            if 'fingerprint' in tls:
                query['fp']=tls['fingerprint']
            if 'masqueSettings' in stream:
                target=outbound['settings']
                prefix=f"masque://{target['address']}:{target['port']}"
                query['headers']=compact(stream['masqueSettings']['headers'])
            else:
                target=outbound['settings']['vnext'][0]
                prefix=f"vless://{UUID(str(auth))}@{target['address']}:{target['port']}"
                query.update(type='xhttp',encryption='none',**stream['xhttpSettings'])
                if 'extra' in query:
                    query['extra']=compact(query['extra'])
            yield prefix+'?'+urlencode(query,quote_via=quote)+'#'+quote(label,safe='')

    def probe(self, node, address, domain, email, auth, ca_file=None):
        configs=[]
        for variant in self.modes:
            outbound=self.client(variant,domain,email,auth)
            stream=outbound['streamSettings']
            down=stream.get('xhttpSettings',{}).get('extra',{}).get('downloadSettings')
            if ca_file:
                for leg in [stream]+([down] if down else []):
                    leg['tlsSettings']['certificates']=[{'certificateFile':ca_file,'usage':'verify'}]
            configs.append({'_hostname':domain,
                'inbounds':[{'listen':'127.0.0.1','port':0,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],
                'outbounds':[outbound]})
        return {'node':node,'expected_ip':address,'config':configs[0],'variants':configs,'transport_profiles':list(self.modes)}

    def save(self, db):
        db.execute('INSERT INTO fleet_transport_profiles(job,spec) VALUES(?,?)',(self.job,compact(asdict(self))))


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS fleet_transport_profiles(
        job TEXT PRIMARY KEY REFERENCES fleet_managed(id) ON DELETE CASCADE, spec TEXT NOT NULL)''')


def load(db, *, job=None, node=None):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='fleet_transport_profiles'").fetchone():
        return None
    row=db.execute("""SELECT t.spec FROM fleet_transport_profiles t
                      JOIN fleet_managed m ON m.id=t.job
                      WHERE t.job=? OR ('xray:'||m.native_id)=?""",(job,node)).fetchone()
    if row is None:
        return None
    return Profiles.decode(row[0])
