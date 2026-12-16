"""Read-only Linux resource observer. Standard library, no VPN configuration access."""
import argparse
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import signal
import ssl
import threading
import time
import tempfile
import urllib.parse
import urllib.request

LOG=logging.getLogger('rime.observer')
try:from .connections import tcp_summary,hy2_summary
except ImportError:from connections import tcp_summary,hy2_summary


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class Resources:
    def __init__(self, config, proc='/proc'):
        self.config=config;self.proc=Path(proc);self.previous=None
        self.detail_key=(config.get('token') or os.urandom(32).hex()).encode()
        self.stats=None
        if config.get('stats_url'):
            url=urllib.parse.urlsplit(config['stats_url'])
            if url.scheme not in ('http','https') or url.hostname not in ('127.0.0.1','localhost','::1') or url.username or url.password or url.path not in ('','/') or url.query or url.fragment:
                raise ValueError('Hysteria statistics must use a loopback endpoint')
            if len(config.get('stats_secret',''))<16:raise ValueError('A statistics API secret is required')
            self.stats=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())

    def connections(self):
        if self.stats is None:return {'online_users':None,'online_connections':None,'connection_metric_state':'not_configured'}
        try:
            request=urllib.request.Request(self.config['stats_url'].rstrip('/')+'/online',headers={'Authorization':self.config['stats_secret']})
            with self.stats.open(request,timeout=2) as response:
                raw=response.read(1024*1024+1)
                if len(raw)>1024*1024:raise ValueError('Statistics response is too large')
                data=json.loads(raw)
            if not isinstance(data,dict) or not all(type(v) is int and v>=0 for v in data.values()):raise ValueError('Invalid connection statistics')
            return {'online_users':sum(v>0 for v in data.values()),'online_connections':sum(data.values()),'connection_metric_state':'available','connection_details':hy2_summary(data,self.detail_key)}
        except Exception:
            return {'online_users':None,'online_connections':None,'connection_metric_state':'unavailable'}

    def cgroup_cpus(self, directory):
        """CPUs available to the node: its cgroup quota, otherwise the processors it is shown."""
        try:
            quota,period=(directory/'cpu.max').read_text().split()[:2]
            if quota!='max' and int(period)>0:return max(int(quota)/int(period),0.01)
        except (OSError,ValueError):pass
        try:
            count=sum(line.startswith('processor') for line in (self.proc/'cpuinfo').read_text().splitlines())
            if count:return count
        except OSError:pass
        return os.cpu_count() or 1

    def cgroup_cpu(self):
        """CPU use of the node's own cgroup when the installer mounted its counters.

        Inside an LXC container, /proc/stat seen by Docker is the whole host, and some
        lxcfs builds report system time the container never used. The cgroup counter
        belongs to the node itself, so it is preferred when present.
        """
        directory=Path(self.config.get('cgroup_dir','/host-cgroup'))
        try:
            usage=next(int(line.split()[1]) for line in (directory/'cpu.stat').read_text().splitlines() if line.startswith('usage_usec '))
        except (OSError,StopIteration,ValueError,IndexError):
            return False,None
        now=time.monotonic();cpu=None
        previous=getattr(self,'previous_cgroup',None)
        if previous and now>previous[1]:
            cpu=max(0,min(100,round(100*(usage-previous[0])/((now-previous[1])*1e6*self.cgroup_cpus(directory)),2)))
        self.previous_cgroup=(usage,now)
        return True,cpu

    def sample(self):
        values=[int(x) for x in (self.proc/'stat').read_text().splitlines()[0].split()[1:]]
        total=sum(values[:8]);idle=values[3]+values[4];cpu=None
        if self.previous:
            delta=total-self.previous[0]
            if delta>0:cpu=max(0,min(100,round(100*(1-(idle-self.previous[1])/delta),2)))
        self.previous=(total,idle)
        available,cgroup=self.cgroup_cpu()
        if available:cpu=cgroup
        memory={line.split(':')[0]:int(line.split()[1])*1024 for line in (self.proc/'meminfo').read_text().splitlines()}
        fs=os.statvfs(self.config.get('disk_path','/'))
        port=int(self.config['vpn_port']);protocol=self.config['protocol']
        listening=False;connections=0;socket_rows=[]
        for filename in (('tcp','tcp6') if protocol=='xray' else ('udp','udp6')):
            path=self.proc/'net'/filename
            if not path.exists():continue
            for line in path.read_text().splitlines()[1:]:
                fields=line.split()
                if int(fields[1].rsplit(':',1)[1],16)!=port:continue
                if fields[3]==('0A' if protocol=='xray' else '07'):listening=True
                if protocol=='xray' and fields[3]=='01':connections+=1;socket_rows.append((6 if filename.endswith('6') else 4,fields))
        if self.config.get('vpn_listeners'):
            expected={(int(number),network) for number,network in self.config['vpn_listeners']}
            found=set()
            for network in ('tcp','udp'):
                for suffix in ('','6'):
                    path=self.proc/'net'/(network+suffix)
                    if not path.exists():continue
                    for line in path.read_text().splitlines()[1:]:
                        fields=line.split()
                        if fields[3]==('0A' if network=='tcp' else '07'):
                            found.add((int(fields[1].rsplit(':',1)[1],16),network))
            listening=expected<=found
        running=False;processes=[]
        for path in self.proc.iterdir():
            if not path.name.isdigit():continue
            try:
                name=(path/'comm').read_text().strip()
                state=(path/'stat').read_text().rsplit(')',1)[1].split()[0]
                if state!='Z' and any(name.startswith(n) for n in self.config['process_names']):running=True;processes.append(path)
            except (OSError,IndexError):continue
        network=self.proc/'net/dev';rx=tx=None
        if network.exists():
            values=[line.split(':',1)[1].split() for line in network.read_text().splitlines()[2:] if ':' in line]
            rx=sum(int(row[0]) for row in values);tx=sum(int(row[8]) for row in values)
        result={'cpu_percent':cpu,'cpu_load1':os.getloadavg()[0],
            'core_version':self.config.get('core_version','unknown'),
            'mem_total_bytes':memory['MemTotal'],'mem_available_bytes':memory.get('MemAvailable',memory.get('MemFree',0)),
            'swap_total_bytes':memory.get('SwapTotal',0),'swap_free_bytes':memory.get('SwapFree',0),
            'disk_total_bytes':fs.f_blocks*fs.f_frsize,'disk_free_bytes':fs.f_bavail*fs.f_frsize,
            'uptime_seconds':int(float((self.proc/'uptime').read_text().split()[0])),
            'net_rx_bytes':rx,'net_tx_bytes':tx,
            'online_connections':connections if protocol=='xray' else None,
            'service_healthy':bool(running and listening)}
        if protocol=='hysteria2':result.update(self.connections())
        else:
            result['connection_details']=tcp_summary(socket_rows,processes,self.detail_key,port)
            result['online_connections']=result['connection_details']['total']
            result['connection_metric_state']='available'
        return result


class Sender:
    def __init__(self,config):
        self.url=config['url'];self.token=config['token']
        self.policy_dir=Path(config['management_policy_dir']) if config.get('management_policy_dir') else None
        parsed=urllib.parse.urlsplit(self.url)
        local_test=bool(config.get('allow_loopback_http') and parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','localhost','::1'))
        if (parsed.scheme!='https' and not local_test) or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError('Observer requires a verified HTTPS telemetry endpoint')
        if not parsed.path.startswith('/api/fleet/telemetry/') or len(self.token)<32:
            raise ValueError('Invalid telemetry endpoint or token')
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=config.get('ca_file'))))

    def send(self,data):
        data=dict(data)
        if self.policy_dir:
            try:
                ack=json.loads((self.policy_dir/'applied.json').read_text())
                if type(ack.get('revision')) is int and isinstance(ack.get('digest'),str):
                    data['management_policy_ack']={'revision':ack['revision'],'digest':ack['digest']}
            except (OSError,ValueError,TypeError):pass
        request=urllib.request.Request(self.url,data=json.dumps(data).encode(),
            headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'})
        with self.opener.open(request,timeout=5) as response:
            result=json.loads(response.read(4096))
        if result.get('received') is not True:raise ValueError('Telemetry was not acknowledged')
        if self.policy_dir and result.get('management_policy') is not None:
            self.save_policy(result['management_policy'])

    def save_policy(self,policy):
        if not isinstance(policy,dict) or type(policy.get('revision')) is not int or policy['revision']<1:
            raise ValueError('Invalid management source policy')
        expected=urllib.parse.unquote(urllib.parse.urlsplit(self.url).path.rsplit('/',1)[1])
        if policy.get('node')!=expected:raise ValueError('Management source policy belongs to another node')
        sources=policy.get('sources')
        if not isinstance(sources,list) or not 1<=len(sources)<=64:raise ValueError('Invalid management source list')
        normalized=sorted({str(ipaddress.IPv4Address(value)) for value in sources})
        digest=hashlib.sha256(json.dumps(normalized,separators=(',',':')).encode()).hexdigest()
        if normalized!=sources or policy.get('digest')!=digest:raise ValueError('Invalid management source digest')
        target=self.policy_dir/'sources.json'
        if self.policy_dir.is_symlink() or target.is_symlink():raise ValueError('Management source path must be owned')
        raw=json.dumps({'node':expected,'revision':policy['revision'],'sources':sources,'digest':digest},sort_keys=True)+'\n'
        if target.is_file() and target.read_text()==raw:return
        with tempfile.NamedTemporaryFile(mode='w',dir=self.policy_dir,prefix='.sources-',delete=False) as stream:
            temporary=Path(stream.name)
            try:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            except BaseException:
                temporary.unlink(missing_ok=True);raise
        try:
            temporary.replace(target)
            trigger=self.policy_dir/'refresh'
            if trigger.is_symlink():raise ValueError('Management source trigger must be owned')
            with trigger.open('w') as changed:
                changed.write(str(policy['revision'])+'\n');changed.flush();os.fsync(changed.fileno())
        finally:temporary.unlink(missing_ok=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--config',required=True);parser.add_argument('--once',action='store_true')
    args=parser.parse_args();config=json.loads(Path(args.config).read_text())
    logging.basicConfig(level=logging.INFO,format='%(levelname)s %(message)s')
    sampler=Resources(config);sender=Sender(config);stop=threading.Event();failed=False;meter=None;meter_failed=False
    if config.get('meter'):
        try:from .meter import MeterAgent
        except ImportError:from meter import MeterAgent
        meter=MeterAgent(config)
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
    while not stop.is_set():
        try:
            sender.send(sampler.sample())
            if failed:LOG.info('Resource telemetry recovered')
            failed=False
        except Exception as error:
            if not failed:LOG.warning('Resource telemetry unavailable (%s)',type(error).__name__)
            failed=True
            if args.once:raise SystemExit(1)
        if meter:
            try:
                meter.cycle()
                if meter_failed:LOG.info('VPN metering delivery recovered')
                meter_failed=False
            except Exception as error:
                if not meter_failed:LOG.warning('VPN metering delivery unavailable (%s)',type(error).__name__)
                meter_failed=True
        if args.once:
            if meter_failed:raise SystemExit(1)
            break
        stop.wait(max(5,min(20,int(config.get('interval',10)))))


if __name__=='__main__':main()
