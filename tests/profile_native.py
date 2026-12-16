"""Run only inside the native image in a throwaway network namespace."""
import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import profile_traffic as t


def main():
    assert Path('/.dockerenv').is_file() and all(n=='lo' for _,n in socket.if_nameindex())
    parser=argparse.ArgumentParser()
    parser.add_argument('--outbounds',type=Path)
    parser.add_argument('--entry',default='/opt/rime-node-build/transport_entry.py')
    args=parser.parse_args()
    folder=Path('/tmp/native-profile-fixture')
    folder.mkdir(mode=0o700)
    t.certificates(folder)
    for name in ['cert.pem','key.pem']:
        with (Path('/state')/name).open('xb') as stream:
            stream.write((folder/name).read_bytes())
    os.environ.update(SSL_CLIENT_CERT_FILE=str(folder/'ca.pem'),SSL_KEY_FILE=str(folder/'key.pem'),
        SSL_CERT_FILE=str(folder/'cert.pem'),INBOUNDS=','.join(t.PROFILE.tags),
        RIME_TRANSPORTS='1',RIME_NODE_LISTEN='0.0.0.0',RIME_NODE_RECOVERY_FILE='/state/recovery-config.json',
        SERVICE_HOST='127.0.0.1',SERVICE_PORT='62050',PYTHONPATH='/code')
    with Path('/state/caddy.json').open('x') as stream:
        json.dump(t.PROFILE.caddy(t.HOST),stream)
    ctx=ssl.create_default_context(cafile=str(folder/'ca.pem'))
    ctx.load_cert_chain(folder/'cert.pem',folder/'key.pem')
    def request(path,**kwargs):
        conn=http.client.HTTPSConnection(t.HOST,62050,context=ctx,timeout=12)
        conn._create_connection=lambda *a,**k: socket.create_connection((t.ADDR,62050),timeout=10)
        try:
            conn.request('POST',path,json.dumps(kwargs),{'Content-Type':'application/json'})
            res=conn.getresponse()
            body=res.read()
            if res.status!=200:raise RuntimeError(f'{path} status {res.status}')
            return json.loads(body)
        finally:
            conn.close()
    with socketserver.ThreadingTCPServer((t.ADDR,0),t.Echo) as server:
        server.daemon_threads=True
        threading.Thread(target=server.serve_forever,daemon=True).start()
        port=server.server_address[1]
        ins=t.PROFILE.inbound_config({'protocol':'vless','tag':t.PROFILE.source,
                                      'settings':{'clients':[{'id':t.IDENTITY,'email':t.EMAIL}]}})
        config={'inbounds':ins,'outbounds':[{'tag':'DIRECT','protocol':'freedom','settings':{
            'redirect':f'127.0.0.1:{port}','finalRules':[{'action':'allow','ip':['127.0.0.1/32'],'port':str(port)},{'action':'block'}]}}]}
        process=subprocess.Popen([sys.executable,args.entry],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(90):
                if process.poll() is not None:raise RuntimeError('Management or frontend failed to start')
                try:
                    session=request('/connect')
                    break
                except OSError:time.sleep(.1)
            else:raise TimeoutError('No native management')
            result=request('/start',session_id=session['session_id'],config=json.dumps(config))
            assert result['core_version']=='26.11.9' and result['api_mtls'] and result['api_direct'] and result['started']
            assert result['user_tags']==t.PROFILE.tags
            print('PASS authenticated management, users and private API',flush=True)
            recovery=Path('/state/recovery-config.json').read_text()
            assert t.EMAIL not in recovery and t.IDENTITY not in recovery
            clients=json.loads(args.outbounds.read_text()) if args.outbounds else [
                t.PROFILE.client(mode,t.HOST,t.EMAIL,t.IDENTITY) for mode in t.PROFILES]
            assert len(clients)==5
            for name,out in zip(t.PROFILES,clients):
                local,cfg=t.local_client(out,folder)
                with t.run(['/opt/rime-transports/xray','run','-c','stdin:'],cfg,local):
                    t.payload(local,port)
                print('PASS native',name,flush=True)
            request('/stop',session_id=session['session_id'])
        finally:
            process.terminate()
            try:process.wait(10)
            except subprocess.TimeoutExpired:process.kill();process.wait()
            server.shutdown()


if __name__=='__main__':
    main()
