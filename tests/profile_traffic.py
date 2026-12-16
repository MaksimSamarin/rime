"""Isolated Linux test. Uses real Xray, real Caddy and only a local echo endpoint."""
import argparse
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from hy2bridge.native_users import reconcile
from hy2bridge.transport_profiles import Profiles, PROFILES, MASQUE_PORT, EDGE_PORT

HOST='vpn.example.org'
ADDR='127.0.0.1'
EMAIL='42.demo'
IDENTITY='00000000-0000-4000-8000-000000000007'
PROFILE=Profiles('0123456789abcdef0123456789abcdef','VLESS_LAB',tuple(PROFILES),443,8443)


def certificates(folder):
    now=datetime.now(timezone.utc)
    def issue(cn,issuer=None):
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,cn)])
        key=ec.generate_private_key(ec.SECP256R1())
        signer,issuer_name=(issuer[0],issuer[1].subject) if issuer else (key,name)
        b=(x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name)
           .public_key(key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(hours=1))
           .add_extension(x509.BasicConstraints(ca=not issuer,path_length=None), True))
        if issuer:
            b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),False)
        return key,b.sign(signer,hashes.SHA256())
    ca=issue('Lab only')
    key,cert=issue(HOST,ca)
    (folder/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    (folder/'ca.pem').write_bytes(ca[1].public_bytes(serialization.Encoding.PEM))


def free_port():
    with socket.socket() as s:
        s.bind((ADDR,0))
        return s.getsockname()[1]


@contextmanager
def run(argv,config,check_port):
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        proc.stdin.write(json.dumps(config).encode())
        proc.stdin.close()
        for _ in range(100):
            if proc.poll() is not None:raise RuntimeError(Path(argv[0]).name+' failed to start')
            try:
                with socket.create_connection((ADDR,check_port),timeout=.1):break
            except OSError:time.sleep(.04)
        else:raise TimeoutError('No local listener')
        yield
    finally:
        if proc.poll() is None:proc.terminate()
        try:proc.wait(timeout=4)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data:=self.request.recv(65536):
            self.request.sendall(data)


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def exact(sock,n):
    value=bytearray()
    while len(value)<n:
        x=sock.recv(n-len(value))
        if not x:raise EOFError
        value.extend(x)
    return bytes(value)


def payload(port,remote_port,timeout=7):
    body=secrets.token_bytes(256*1024)
    with socket.create_connection((ADDR,port),timeout=timeout) as c:
        c.sendall(b'\x05\x01\x00')
        assert exact(c,2)==b'\x05\x00'
        c.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('192.0.2.1')+remote_port.to_bytes(2,'big'))
        reply=exact(c,4)
        assert reply[1]==0
        exact(c,{1:6,4:18}[reply[3]])
        c.sendall(body)
        assert exact(c,len(body))==body


def datagram(port,remote_port):
    body=secrets.token_bytes(896)
    with socket.create_connection((ADDR,port),timeout=4) as control, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        control.sendall(b'\x05\x01\x00')
        assert exact(control,2)==b'\x05\x00'
        control.sendall(b'\x05\x03\x00\x01'+bytes(6))
        reply=exact(control,4)
        assert reply[1]==0
        addr=exact(control,{1:6,4:18}[reply[3]])
        endpoint=(ADDR,int.from_bytes(addr[-2:],'big'))
        packet=b'\0\0\0\x01'+socket.inet_aton('192.0.2.1')+remote_port.to_bytes(2,'big')+body
        sock.sendto(packet,endpoint)
        answer,_=sock.recvfrom(2048)
        assert answer[:4]==packet[:4] and answer[10:]==body


def local_client(outbound,folder):
    # Replace the public DNS name and Docker port mapping only for this namespace.
    out=deepcopy(outbound)
    st=out['streamSettings']
    if out['protocol']=='masque':
        endpoint=out['settings']
        assert endpoint['port']==PROFILE.masque_port
        endpoint['port']=MASQUE_PORT
    else:
        endpoint=out['settings']['vnext'][0]
        assert endpoint['port']==PROFILE.vpn_port
        endpoint['port']=EDGE_PORT
    assert endpoint['address']==HOST
    endpoint['address']=ADDR
    other=st.get('xhttpSettings',{}).get('extra',{}).get('downloadSettings')
    if other:
        assert other['address']==HOST and other['port']==PROFILE.vpn_port
        other.update(address=ADDR,port=EDGE_PORT)
    for path in [st]+([other] if other else []):
        tls=path['tlsSettings']
        assert tls['serverName']==HOST and not tls.get('allowInsecure')
        tls.update(disableSystemRoot=True,certificates=[{'usage':'verify','certificateFile':str(folder/'ca.pem')}])
    port=free_port()
    obj={'inbounds':[{'listen':ADDR,'protocol':'socks','port':port,'settings':{'auth':'noauth','udp':True}}],'outbounds':[out]}
    return port,obj


def exercise(xray,caddy,external=None):
    from xray_api import XRay
    from xray_api.types.account import VLESSAccount
    assert all(ifname=='lo' for _,ifname in socket.if_nameindex()), 'Run in an isolated network namespace'
    with ExitStack() as stack:
        folder=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        os.environ.update(HOME=str(folder),XDG_CONFIG_HOME=str(folder),XDG_DATA_HOME=str(folder))
        certificates(folder)
        echo=stack.enter_context(socketserver.ThreadingTCPServer((ADDR,0),Echo))
        echo.daemon_threads=True
        threading.Thread(target=echo.serve_forever,daemon=True).start()
        stack.callback(echo.shutdown)
        dest=echo.server_address[1]
        udp=stack.enter_context(socketserver.ThreadingUDPServer((ADDR,dest),DatagramEcho))
        threading.Thread(target=udp.serve_forever,daemon=True).start()
        stack.callback(udp.shutdown)
        endpoint=str(folder/'api.sock')
        def inbounds(identity):
            accounts=[] if not identity else [{'email':EMAIL,'id':identity}]
            ins=PROFILE.inbound_config({'protocol':'vless','tag':PROFILE.source,'settings':{'clients':accounts}})
            ins[-1]['streamSettings']['tlsSettings']['certificates']=[
                {'certificateFile':str(folder/'cert.pem'),'keyFile':str(folder/'key.pem')}]
            return ins
        server={'inbounds':inbounds(IDENTITY),
                'api':{'listen':endpoint,'tag':'API','services':['HandlerService','StatsService']},'stats':{},
                'policy':{'levels':{'0':{'statsUserUplink':True,'statsUserDownlink':True}}},
                'outbounds':[{'protocol':'freedom','settings':{'redirect':f'{ADDR}:{dest}','finalRules':[
                    {'action':'allow','ip':[ADDR+'/32'],'port':str(dest)},{'action':'block'}]}}]}
        edge=PROFILE.caddy(HOST)
        edge['apps']['tls']['certificates']['load_files']=[{'certificate':str(folder/'cert.pem'),'key':str(folder/'key.pem')}]
        stack.enter_context(run([xray,'run','-c','stdin:'],server,MASQUE_PORT))
        stack.enter_context(run([caddy,'run','--config','-'],edge,EDGE_PORT))
        api=XRay(ADDR,0,unix_socket=endpoint)
        stack.callback(api._channel.close)
        assert reconcile(api,server,PROFILE.tags,VLESSAccount)
        clients=external or [PROFILE.client(k,HOST,EMAIL,IDENTITY) for k in PROFILES]
        assert len(clients)==len(PROFILES)
        def transfer(out,expected=True,check_udp=False):
            port,cfg=local_client(out,folder)
            with run([xray,'run','-c','stdin:'],cfg,port):
                try:
                    payload(port,dest,7 if expected else 1.5)
                except (OSError,EOFError):
                    if expected:raise
                else:
                    assert expected,'Revoked profile still accepted traffic'
                    if check_udp:datagram(port,dest)
        for name,out in zip(PROFILES,clients):
            before=api.get_user_stats(EMAIL,timeout=2)
            transfer(out,check_udp=True)
            after=api.get_user_stats(EMAIL,timeout=2)
            assert after.downlink>before.downlink and after.uplink>before.uplink,'Missing per-user accounting: '+name
            print('PASS',name,'256 KiB TCP in both directions, UDP echo, user counters increased',flush=True)
        assert reconcile(api,{'inbounds':inbounds(None)},PROFILE.tags,VLESSAccount)
        for out in [clients[0],clients[-1]]:transfer(out,False)
        rotated=str(UUID(int=19))
        assert reconcile(api,{'inbounds':inbounds(rotated)},PROFILE.tags,VLESSAccount)
        for k in ['xhttp-split','masque-h2']:
            transfer(PROFILE.client(k,HOST,EMAIL,rotated))
        assert reconcile(api,server,PROFILE.tags,VLESSAccount)
        for out in [clients[1],clients[-1]]:transfer(out)
        print('PASS revoke, add, change credential, reconnect without restarting the core')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--xray',default='/opt/rime-transports/xray')
    p.add_argument('--caddy',default='/opt/rime-transports/caddy')
    p.add_argument('--outbounds',type=Path)
    args=p.parse_args()
    exercise(args.xray,args.caddy,json.loads(args.outbounds.read_text()) if args.outbounds else None)
