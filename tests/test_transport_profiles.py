"""Managed transport profiles share one policy and one accounting identity."""
import base64
import json
from itertools import combinations
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit, unquote
from uuid import UUID

import test_accounting
import test_transfer
from hy2bridge import access, native_users
from hy2bridge.provision import Provisioner, ProvisionError
from hy2bridge.provision_probe import ProvisionProbe
from hy2bridge.registry import Registry
from hy2bridge.transfer import NodeTransfer
from hy2bridge.proxy_service import ProxyService
from hy2bridge.transport_profiles import (Profiles, choices, load, PROFILES, MASQUE_TAG,
                                         BACKEND_PORT, EDGE_PORT, MASQUE_PORT, masque_credentials)

JOB='a'*32
AUTH=str(UUID('12345678-1234-4234-8234-123456789012'))
EMAIL='1.alice'
SOURCE='test-vless'
NODE='xray:7'
DOMAIN='profiles.example.org'


class ProfileTests(unittest.TestCase):
    tearDown=test_accounting.AccountingTests.tearDown

    def setUp(self):
        test_accounting.AccountingTests.setUp(self)
        self.registry=Registry(self.store)
        self.acl=access.Access(self.store)
        current=patch.object(access,'current',self.acl)
        current.start()
        self.addCleanup(current.stop)
        self.data=dict(protocol='vless',domain=DOMAIN,host='node.example.org',name='Example',vpn_port=443,
                       masque_port=8443,ssh_port=22,transport_profiles=list(PROFILES),certificate='test',certificate_key='test')
        self.settings=dict(transport_profiles_enabled=True,transport_probe_binary=__file__,
                           probe_username='alice',panel_url='https://panel.example.org',control_source='192.0.2.7',
                           vless_template=dict(image='node',inbound_tag=SOURCE,inbound_port=25333,service_port=62050,
                                               api_port=62051,client_certificate='client',certificate_path='/test/crt',key_path='/test/key'))
        self.spec=Profiles.make(JOB,self.data,self.settings)
        self.p=Provisioner(self.store,self.settings,Mock(),Mock(),Mock(),verify=Mock())
        with self.store.connection(write=True) as db:
            db.execute('UPDATE proxies SET settings=?',(json.dumps({'id':AUTH}),))
            db.execute("INSERT INTO fleet_managed VALUES(?, 'vless','x','Example',?,443,1,7,NULL)",(JOB,DOMAIN))
            self.spec.save(db)

    def links(self,tag=SOURCE,auth=AUTH):
        return self.registry.transport_links({'vless':{'id':auth}}, {'vless':[tag]})

    def test_links_and_android_decoding(self):
        links=self.links()
        self.assertEqual(len(links),5)
        ids=set()
        for mode,uri in zip(PROFILES,links):
            parts=urlsplit(uri)
            q={k:unquote(v) for k,v in (s.split('=',1) for s in parts.query.split('&'))}
            ids.add(q['rimeId'])
            self.assertNotIn('+',parts.query)
            self.assertEqual(q['sni'],DOMAIN)
            self.assertEqual(q['security'],'tls')
            if mode.startswith('masque'):
                self.assertIsNone(parts.username)
                self.assertEqual((parts.scheme,parts.port),('masque',8443))
                header=json.loads(q['headers'])['Authorization']
                self.assertEqual(base64.b64decode(header.removeprefix('Basic ')).decode(),
                                 EMAIL+':'+masque_credentials(JOB,EMAIL,AUTH))
                self.assertNotIn(AUTH,uri)
            else:
                self.assertEqual((parts.scheme,parts.port,parts.username),('vless',443,AUTH))
                self.assertEqual(q['mode'],'stream-up' if mode.endswith('h2') else 'packet-up')
                if mode=='xhttp-split':
                    down=json.loads(q['extra'])['downloadSettings']
                    self.assertEqual(down['tlsSettings']['alpn'],['h2'])
                    self.assertEqual(down['xhttpSettings']['path'],q['path'])
        self.assertEqual(len(ids),5)
        changed=list(self.spec.links('renamed.example.org','Other',EMAIL,UUID(int=9)))
        self.assertEqual(ids,{s.split('rimeId=')[1].split('&')[0].split('#')[0] for s in changed})
        self.assertNotEqual(masque_credentials('b'*32,EMAIL,AUTH),masque_credentials(JOB,EMAIL,AUTH))

    def test_publication_and_policy(self):
        self.assertEqual(self.links('other'),[])
        self.assertEqual(self.links(auth='unknown'),[])
        self.acl.save(1,[],['xray:8'])
        self.assertEqual(self.links(),[])
        self.acl.save(1,[],[NODE])
        self.assertEqual(len(self.links()),5)
        self.acl.set_subscription_visible(NODE,False)
        self.assertEqual(self.links(),[])
        self.acl.set_subscription_visible(NODE,True)
        for sql in ["UPDATE users SET status='disabled'", "UPDATE users SET status='active',used_traffic=1000",
                    "UPDATE users SET used_traffic=0,expire=10", "UPDATE users SET expire=NULL;"]:
            with self.store.connection(write=True) as db:db.execute(sql)
            self.assertEqual(len(self.links()),5 if 'expire=NULL' in sql else 0)
        with self.store.connection(write=True) as db:db.execute('UPDATE fleet_managed SET active=0')
        self.assertEqual(self.links(),[])
        with self.store.connection(write=True) as db:
            db.execute('DELETE FROM fleet_managed')
            self.assertEqual(db.execute('SELECT count(*) FROM fleet_transport_profiles').fetchone()[0],0)

    def test_per_node_configuration_and_live_mapping(self):
        cfg={'inbounds':[{'tag':SOURCE,'protocol':'vless','settings':{'clients':[
            {'email':EMAIL,'id':AUTH,'flow':'xtls-rprx-vision'}]}}]}
        result=access.filter_config(cfg,NODE)
        self.assertEqual(access.filter_config(cfg,'xray:99'),cfg)
        self.assertNotIn('streamSettings',cfg['inbounds'][0])
        v,m=result['inbounds']
        self.assertEqual((v['listen'],v['port']),('127.0.0.1',BACKEND_PORT))
        self.assertNotIn('flow',v['settings']['clients'][0])
        self.assertEqual(m['settings']['clients'][0]['pass'],masque_credentials(JOB,EMAIL,AUTH))
        self.assertEqual(m['streamSettings']['tlsSettings']['alpn'],['h2','h3'])
        self.assertNotIn(AUTH,json.dumps(m))
        node=SimpleNamespace(_transport_profiles=self.spec,_user_reconcile=True,_user_tags=self.spec.tags)
        self.assertEqual([tag for tag,_ in native_users.targets(node,SOURCE)],[SOURCE,MASQUE_TAG])
        self.assertEqual(list(native_users.targets(node,'other')),[])
        self.acl.save(1,[],[])
        self.assertTrue(all(not i['settings']['clients'] for i in access.filter_config(cfg,NODE)['inbounds']))
        with patch('hy2bridge.quotas.blocked',return_value=True):
            self.assertEqual(access.filter_config(cfg,NODE)['inbounds'],[])

    def test_installer_and_check_share_a_profile(self):
        self.assertTrue(all(self.p.options()['transport_profiles'].values()))
        cfg=self.p.configuration(JOB,self.data,'token')
        self.assertEqual(cfg['env']['INBOUNDS'],SOURCE+','+MASQUE_TAG)
        self.assertEqual(cfg['publish'][:4],[(443,EDGE_PORT,'tcp'),(443,EDGE_PORT,'udp'),
                         (8443,MASQUE_PORT,'tcp'),(8443,MASQUE_PORT,'udp')])
        self.assertNotIn(BACKEND_PORT,[p[1] for p in cfg['publish']])
        self.assertEqual(self.p.required_ports(self.data),[(a,b) for a,_,b in cfg['publish']])
        caddy=json.loads(cfg['files']['caddy.json'])
        self.assertTrue(caddy['admin']['disabled'])
        self.assertEqual(caddy['apps']['http']['servers']['vpn']['protocols'],['h1','h2','h3'])
        probe=ProvisionProbe(self.store,self.settings,Mock(),Mock())
        probe.transfer=Mock()
        target=probe.target(JOB,dict(self.data,address='192.0.2.7'))
        probe.transfer.recovery.load.assert_not_called()
        self.assertEqual(len(target['variants']),5)
        for k,c in zip(PROFILES,target['variants']):
            self.assertEqual(c['outbounds'],[self.spec.client(k,DOMAIN,EMAIL,AUTH)])

    def test_smaller_combinations(self):
        for mode in PROFILES:
            with self.subTest(mode=mode):
                data=dict(self.data,transport_profiles=[mode])
                if mode.startswith('masque'):data['vpn_port']=8443
                cfg=self.p.configuration(JOB,data,'token')
                self.assertEqual('caddy.json' in cfg['files'],mode.startswith('xhttp'))
                self.assertEqual(len(cfg['publish']),4 if mode=='xhttp-split' else 3)
                if mode.startswith('masque'):
                    self.assertEqual(cfg['env']['INBOUNDS'],MASQUE_TAG)
                if mode.endswith('h3'):
                    self.assertEqual(cfg['publish'][0][2],'udp')
        del self.settings['transport_profiles_enabled']
        self.assertFalse(any(self.p.options()['transport_profiles'].values()))

    def test_every_supported_combination_matches_the_published_listeners(self):
        for n in range(1,len(PROFILES)+1):
            for names in combinations(PROFILES,n):
                with self.subTest(modes=names):
                    data=dict(self.data,transport_profiles=list(names))
                    if all(k.startswith('masque') for k in names):
                        data['vpn_port']=8443
                    spec=Profiles.make(JOB,data,self.settings)
                    config=self.p.configuration(JOB,data,'test')
                    expected=set()
                    for name in names:
                        port=443 if name.startswith('xhttp') else 8443
                        expected.add((port,'tcp' if name.endswith('h2') else 'udp'))
                        if name=='xhttp-split':expected.add((443,'tcp'))
                    self.assertEqual(expected,{(p,net) for p,_,net in config['publish'][:-2]})
                    self.assertEqual(len(list(spec.links(DOMAIN,'test',EMAIL,AUTH))),n)
                    self.assertEqual(len(spec.probe(NODE,'192.0.2.2',DOMAIN,EMAIL,AUTH)['variants']),n)

    def test_relay_keeps_certificate_name_and_routes_tcp_and_udp_independently(self):
        from hy2bridge import relay_routes
        routes={('vpn',p,net):{'domain':'edge.example.org','public_port':31000+index}
                for index,(p,_,net) in enumerate(self.spec.publish())}
        with patch.object(relay_routes,'current',SimpleNamespace(endpoint_map=lambda node:routes)):
            links=self.links()
            self.assertEqual([urlsplit(v).port for v in links],[31000,31001,31001,31002,31003])
            for uri in links:
                self.assertEqual(urlsplit(uri).hostname,'edge.example.org')
                self.assertIn('sni='+DOMAIN,uri)
            extra=json.loads(unquote(urlsplit(links[2]).query.split('extra=')[1]))
            self.assertEqual(extra['downloadSettings']['address'],'edge.example.org')
            self.assertEqual(extra['downloadSettings']['port'],31000)
            self.assertEqual(extra['downloadSettings']['tlsSettings']['serverName'],DOMAIN)
            routes.pop(('vpn',443,'tcp'))
            self.assertEqual(self.links(),[])

    def test_invalid_input(self):
        for names in [[],['unknown'],['xhttp-h2']*2,['masque'],[None],'xhttp-h2']:
            with self.assertRaises(ValueError):choices(names)
        for port in (0,65536,443,True):
            with self.assertRaises(ValueError):Profiles.make(JOB,dict(self.data,masque_port=port),self.settings)
        for port in (62050,62051,22):
            with self.assertRaises(ProvisionError):self.p.required_ports(dict(self.data,vpn_port=port))

    def test_profile_roundtrip(self):
        with self.store.connection() as db:
            self.assertEqual(load(db,node=NODE),self.spec)
            self.assertEqual(load(db,job=JOB),self.spec)
            self.assertIsNone(load(db,node='xray:9'))

    def test_wizard_summary_contains_audience_warning_but_no_credentials(self):
        from unittest.mock import MagicMock
        self.p.validate=Mock()
        self.p.connect=Mock(return_value=MagicMock())
        fixture={'uid':0,'home':'/example','checks':[],'python_available':False}
        with patch('hy2bridge.bootstrap.inspect',return_value=fixture),patch('hy2bridge.provision.threading.Timer'):
            plan=self.p.preflight(dict(self.data,password='sample-ssh-password'))
        self.assertTrue(plan['ready'])
        self.assertIn('Изоляция клиентов',plan['summary'])
        self.assertNotIn('sample-ssh-password',json.dumps(plan))
        self.assertEqual(len(plan['summary']['Порт'].split(', ')),4)


class TransportTransferTests(unittest.TestCase):
    tearDown=test_transfer.TransferTests.tearDown
    engine=test_transfer.TransferTests.engine

    def setUp(self):
        test_transfer.TransferTests.setUp(self)
        self.spec=Profiles(JOB,'VLESS_TEST',tuple(PROFILES),443,8443)
        with self.store.connection(write=True) as db:
            db.execute('DROP TABLE fleet_proxy_services')
            db.execute('DELETE FROM fleet_host_nodes WHERE host_id=1')
            db.execute('DELETE FROM hosts WHERE id=1')
            db.execute('UPDATE proxies SET settings=?',(json.dumps({'id':AUTH}),))
            db.execute("INSERT INTO fleet_managed VALUES(?, 'vless','x','Example',?,443,1,1,NULL)",(JOB,DOMAIN))
            self.spec.save(db)
        self.base.settings.update(probe_username='alice',transport_profiles_enabled=True,transport_probe_binary=__file__)
        self.base.settings['vless_template'].update(image='node',inbound_port=25333,client_certificate='client',
                                                    certificate_path='/test/crt',key_path='/test/key')
        self.probe=ProvisionProbe(self.store,self.base.settings,Mock(),Mock())
        self.proxies=ProxyService(self.store,self.base)
        self.recovery=self.proxies.recovery
        self.recovery.remember_vpn('xray:1',dict(
            protocol='vless',transport_profiles=list(PROFILES),masque_port=8443,publish=self.spec.publish(),
            config={'inbounds':self.spec.inbound_config({'protocol':'vless','tag':self.spec.source,'settings':{}})},
            certificate='fixture',certificate_key='fixture'))
        self.transfer=NodeTransfer(self.base,self.operations,self.probe,self.life,self.recovery,self.proxies)

    def test_redeployment_keeps_identity_credentials_and_path(self):
        data=test_transfer.TransferTests.data(self)
        data.update(_profile=self.transfer.prepare_profile('xray:1'),certificate='fixture',certificate_key='fixture',
                    transport_profiles=[],masque_port=8443)
        next_job='b'*32
        cfg=self.transfer.configuration(next_job,data,'fresh-token')
        self.assertEqual(cfg['id'],next_job)
        self.assertIn(self.spec.path,cfg['files']['caddy.json'])
        self.assertEqual(cfg['publish'][:-2],self.spec.publish())
        self.assertNotIn('RIME_NODE_PROFILE',cfg['env'])
        targets=self.probe.transfer_targets(data['_source'],data['_profile'],data)
        self.assertEqual(len(targets),5)
        for k,target in zip(PROFILES,targets):
            self.assertEqual(target['config']['outbounds'],[self.spec.client(k,DOMAIN,EMAIL,AUTH)])
        with self.store.connection(write=True) as db:
            self.transfer.write_managed(db,dict(data['_source']['managed'],token_hash='changed'))
            self.assertEqual(load(db,node='xray:1'),self.spec)

    def test_missing_profiles_fail_before_transfer(self):
        self.recovery.remember_vpn('xray:1',{'protocol':'vless','config':{'inbounds':[]}})
        with self.assertRaises(ProvisionError):self.transfer.prepare_profile('xray:1')


if __name__=='__main__':
    unittest.main()
