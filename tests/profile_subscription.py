"""Run with the packaged panel, a temporary SQLite database and --network none."""
import base64
import json
import socket
import sqlite3
import sys
from urllib.parse import urlsplit, parse_qs
from urllib.request import Request

import e2e as t
from hy2bridge.transport_profiles import Profiles, PROFILES


def subscription(user,agent):
    uri=user['subscription_url']
    target=t.BASE+urlsplit(uri).path
    with t.HTTP.open(Request(target,headers={'User-Agent':agent}),timeout=10) as r:
        return base64.b64decode(r.read()).decode().splitlines()


def run():
    assert all(n=='lo' for _,n in socket.if_nameindex())
    t.save('xray.json',{'log':{'loglevel':'warning'},'inbounds':[{
        'tag':'VLESS_LAB','listen':'127.0.0.1','port':16443,'protocol':'vless',
        'settings':{'clients':[],'decryption':'none'},'streamSettings':{'network':'tcp'}}],
        'outbounds':[{'protocol':'freedom','tag':'DIRECT'}]})
    t.save('panel.json',{'node_tokens':{},'safe_period_reset':False})
    migration=t.start('migrate',[sys.executable,'-m','alembic','upgrade','head'])
    assert migration.wait(timeout=40)==0
    panel,admin=t.panel('console')
    t.request('/api/admin',{'username':'labadmin','password':t.ENV['SUDO_PASSWORD'],'is_sudo':True},token=admin)
    create=lambda name,nodes:t.request('/api/fleet/users',{'username':name,'status':'active','nodes':nodes,'tags':[]},token=admin)
    all_user=create('lab_all',None)
    limited=create('lab_local',['xray:local'])
    before=subscription(all_user,'v2rayNG/2.2.4')
    before_local=subscription(limited,'AntiGoblin')
    identity='e'*32
    spec=Profiles(identity,'VLESS_LAB',tuple(PROFILES),443,8443)
    with sqlite3.connect(t.STATE/'db.sqlite3') as db:
        db.execute("INSERT INTO fleet_managed VALUES(?, 'vless','x','Lab','vpn.example.org',443,0,99,NULL)",(identity,))
        spec.save(db)
    assert subscription(all_user,'AntiGoblin')==before
    with sqlite3.connect(t.STATE/'db.sqlite3') as db:
        db.execute('UPDATE fleet_managed SET active=1 WHERE id=?',(identity,))
    current=subscription(all_user,'AntiGoblin')
    assert current[:len(before)]==before
    variants=current[len(before):]
    assert len(variants)==5 and [urlsplit(u).scheme for u in variants]==['vless']*3+['masque']*2
    assert len({parse_qs(urlsplit(u).query)['rimeId'][0] for u in variants})==5
    for agent in ['v2rayNG/2.2.4','v2rayNG/2.3.15','v2rayNG/2.4.6']:
        assert subscription(all_user,agent)==current
    documents=t.request(urlsplit(all_user['subscription_url']).path.rstrip('/')+'/v2ray-json')
    streams=[doc['outbounds'][0] for doc in documents[-5:]]
    assert [s['protocol'] for s in streams]==['vless']*3+['masque']*2
    assert streams[2]['streamSettings']['xhttpSettings']['extra']['downloadSettings']['tlsSettings']['alpn']==['h2']
    assert all('Authorization' in s['streamSettings']['masqueSettings']['headers'] for s in streams[-2:])
    assert subscription(limited,'AntiGoblin')==before_local
    with sqlite3.connect(t.STATE/'db.sqlite3') as db:
        db.execute("INSERT INTO fleet_subscription_hidden VALUES('xray:99',1)")
    assert subscription(all_user,'AntiGoblin')==before
    with sqlite3.connect(t.STATE/'db.sqlite3') as db:
        db.execute("DELETE FROM fleet_subscription_hidden WHERE node='xray:99'")
    t.stop(panel)
    panel,admin=t.panel('again')
    assert subscription(all_user,'AntiGoblin')==current
    print('PASS real subscription URL, five profiles, client agents, activation, ACL, hiding and restart')


if __name__=='__main__':
    try:run()
    finally:
        for proc in reversed(t.PROCESSES):t.stop(proc)
        for f in t.LOGS:f.close()
