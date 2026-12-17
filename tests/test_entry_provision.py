"""Synthetic exit bootstrap and atomic publication through an existing entry."""
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from hy2bridge import native_sources, relay_routes
from hy2bridge.entry_provision import EntryDeployment, selected, withdraw
from hy2bridge.provision import Provisioner, ProvisionError
from hy2bridge.registry import Registry
from hy2bridge.relays import Relays
from hy2bridge.store import Store
from test_relays import Control


ENTRY, JOB = 'a'*32, 'b'*32
EDGE, EXIT, HUB = '192.0.2.10', '192.0.2.20', '192.0.2.30'


class EntryProvisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)/'panel.db'
        sqlite3.connect(path).close()
        self.store = Store(path)
        self.registry = Registry(self.store)
        self.p = Provisioner(self.store,{'control_source':HUB,'allowed_hosts':[EDGE,EXIT]},
                             MagicMock(),MagicMock(),MagicMock(),MagicMock(),MagicMock())
        self.proxies = SimpleNamespace(recovery=MagicMock())
        self.r = self.p.relays = Relays(self.p,SimpleNamespace(),self.proxies)
        self.control = Control()
        self.r.control = lambda _:self.control
        self.peer = {'name':'another-exit','addr':'0.0.0.0:443'}
        self.control.add(self.peer)
        with self.store.connection(write=True) as db:
            db.executescript("""
                CREATE TABLE fleet_inventory(id TEXT,address TEXT,created_at TEXT);
                CREATE TABLE nodes(id INTEGER,name TEXT,status TEXT,address TEXT,port INTEGER,api_port INTEGER,created_at TEXT);
                CREATE TABLE fleet_proxy_services(address TEXT,active INTEGER,http_port INTEGER,https_port INTEGER);
            """)
            db.execute("""INSERT INTO fleet_relay_entries
                 VALUES(?,?,?,?,?,62080,62081,62082,'encrypted',22,'gateway-user','trusted','active',?,?,'{}')""",
                 (ENTRY,'Edge',EDGE,EDGE,'entry.example',time.time(),time.time()))
        self.data = dict(entry_id=ENTRY,entry_password='entry-test',host=EXIT,address=EXIT,
                         ssh_port=22,username='root',password='exit-test',fingerprint='pinned',
                         domain='exit.example',name='Test',protocol='vless',vpn_port=443)
        self.policy = native_sources.ManagementSources(self.store,self.p.settings)
        for module,value in [(native_sources,self.policy),(relay_routes,self.r)]:
            mock=patch.object(module,'current',value)
            mock.start()
            self.addCleanup(mock.stop)

    def plan(self,native=True,masque=False):
        d=self.data
        if not native:d['protocol']='hysteria2'
        with self.store.connection(write=True) as db:
            db.execute('INSERT INTO fleet_managed(id,protocol,name,domain,port,native_id) VALUES(?,?,?,?,?,?)',
                       (JOB,d['protocol'],'Test',d['domain'],443,7 if native else None))
            if native:
                db.execute("INSERT INTO nodes VALUES(7,?,'disabled',?,62050,62051,'original')",('fleet-'+JOB,EXIT))
            else:db.execute("INSERT INTO fleet_inventory VALUES(?,?,'original')",(JOB,EXIT))
        ports=[(443,'tcp'),(443,'udp'),(62050,'tcp'),(62051,'tcp')] if native else [(443,'udp')]
        if masque:ports.insert(2,(8443,'udp'))
        r = EntryDeployment(self.p,d,JOB,ports)
        self.addCleanup(r.release)
        return r

    def registration(self):
        return dict(node='xray:7',management_auth='controller-mtls-v1',management_tls={'certificate':'test'})

    def test_pinned_jump_only_opens_ssh_to_exit_and_never_reuses_secrets(self):
        gateway,exit_client=MagicMock(),MagicMock()
        channel=gateway.get_transport.return_value.open_channel.return_value
        with patch.object(self.p,'_ssh_client',return_value=gateway) as connect:
            with patch('paramiko.Transport') as transport:
                key=transport.return_value.__enter__.return_value.get_remote_server_key.return_value
                key.asbytes.return_value=b'fixture'
                result=self.p.scan(EXIT,22,self.data)
                self.assertEqual(result['address'],EXIT)
                transport.assert_called_once_with(channel)
            gateway.get_transport.return_value.open_channel.assert_called_once_with(
                'direct-tcpip',(EXIT,22),('127.0.0.1',0),timeout=10)
            seen=[]
            def client(data,address,sock=None):
                seen.append((data.copy(),address,sock))
                return gateway if address==EDGE else exit_client
            connect.side_effect=client
            with self.p.connect(self.data):pass
            self.assertEqual((seen[0][0]['password'],seen[0][0]['fingerprint']),('entry-test','trusted'))
            self.assertNotIn('exit-test',repr(seen[0]))
            self.assertEqual(seen[1][0]['password'],'exit-test')
            self.assertIs(seen[1][2],channel)
            self.assertTrue(gateway.__exit__.called and channel.__exit__.called)

    def test_gateway_failure_does_not_dial_exit(self):
        gateway=MagicMock()
        gateway.get_transport.return_value.open_channel.side_effect=OSError()
        with patch.object(self.p,'_ssh_client',return_value=gateway) as connect:
            with self.assertRaises(ProvisionError):
                with self.p.connect(self.data):pass
            self.assertEqual(connect.call_count,1)
        with self.assertRaises(ProvisionError):selected(self.p,ENTRY,EDGE)
        with self.assertRaises(ProvisionError):self.p.scan('127.0.0.1',22,self.data)

    def test_options_filter_and_stale_entry_rejection(self):
        self.assertEqual(self.p.options()['entries'],[
            dict(id=ENTRY,name='Edge',domain='entry.example',username='gateway-user')])
        with self.store.connection(write=True) as db:db.execute('UPDATE fleet_relay_entries SET seen_at=0')
        self.assertEqual(self.p.options()['entries'],[])
        with self.assertRaises(ProvisionError):selected(self.p,ENTRY,EXIT)
        self.p.relays=None
        with self.assertRaises(ProvisionError):selected(self.p,ENTRY,EXIT)

    def test_panel_only_controls_through_pending_route_and_acl(self):
        route=self.plan()
        self.assertNotIn('test',str(route.summary()))
        route.reserve()
        route.stage(self.registration())
        self.assertEqual(self.r.endpoint_map('xray:7'),{})
        self.assertEqual(relay_routes.management('xray:7',EXIT,62050,62051),(EDGE,62050,62051))
        policy=self.policy.refresh('xray:7')
        self.assertEqual(set(policy['sources']),{EDGE,HUB})
        self.assertFalse(any(s['kind']=='ssh' for s in route.services))
        self.assertEqual([(s['public_port'],s['protocol']) for s in route.services[:2]],[(10443,'tcp'),(443,'udp')])
        with self.store.connection(write=True) as db:
            with self.assertRaises(ProvisionError):route.publish(db)
        withdraw(self.r,JOB,ENTRY)
        self.assertEqual(self.control.services(),[self.peer])
        self.assertEqual(self.policy.refresh('xray:7')['sources'],[HUB])

    def test_wrong_runtime_or_port_change_fails_before_mutation(self):
        route=self.plan()
        with self.assertRaises(ProvisionError):route.stage({'node':'xray:7'})
        self.control.add({'name':'concurrent','addr':'0.0.0.0:10443'})
        with self.assertRaises(ProvisionError):route.reserve()
        route.release()
        self.assertFalse(self.r.busy)

    def test_lost_ack_rollback_keeps_peer_and_rejects_foreign_edit(self):
        route=self.plan()
        route.reserve()
        add=self.control.add
        def lost_ack(service):
            add(service)
            raise OSError('reply lost')
        self.control.add=lost_ack
        with self.assertRaises(OSError):route.stage(self.registration())
        name=route.services[0]['config']['name']
        self.control.values[name]={**self.control.values[name],'addr':'0.0.0.0:10555'}
        with self.assertRaises(ProvisionError):withdraw(self.r,JOB,ENTRY)
        self.assertIn(name,self.control.values)
        with self.assertRaises(ConnectionError):relay_routes.management('xray:7',EXIT,62050,62051)
        self.control.values[name]=route.services[0]['config']
        withdraw(self.r,JOB,ENTRY)
        withdraw(self.r,JOB,ENTRY)
        self.assertEqual(self.control.services(),[self.peer])

    def test_hy2_publication_waits_for_payload_and_keeps_exit_sni(self):
        route=self.plan(False)
        route.reserve()
        route.stage({'node':JOB})
        self.assertEqual(self.registry.links('test-id'),[])
        target=dict(node=JOB,expected_ip=EXIT,config={'_kind':'hy2','server':EXIT+':443','tls':{'sni':'exit.example'}})
        with patch('hy2bridge.client_probe.probe',return_value={'passed':True,'stage':'payload'}) as probe:
            route.verify(target)
        args=probe.call_args.args[0]
        self.assertEqual((args['config']['server'],args['expected_egress_ip']),(EDGE+':443',EXIT))
        self.assertEqual(self.registry.links('test-id'),[])
        with self.store.connection(write=True) as db:
            route.publish(db)
            db.execute('UPDATE fleet_managed SET active=1 WHERE id=?',(JOB,))
        self.assertIn('@entry.example:443/?sni=exit.example',self.registry.links('test-id')[0])
        with self.assertRaises(ProvisionError):withdraw(self.r,JOB,ENTRY)

    def test_split_and_masque_are_checked_over_their_own_mapped_ports(self):
        from hy2bridge.transport_profiles import Profiles
        route=self.plan(masque=True)
        route.reserve()
        route.stage(self.registration())
        self.proxies.recovery.load.return_value={'vpn':{'management_auth':'controller-mtls-v1',
                                                        'management_source_policy':1}}
        spec=Profiles(JOB,'source',('xhttp-split','masque-h3'),443,8443)
        target=spec.probe('xray:7',EXIT,'exit.example','1.test','11111111-1111-4111-8111-111111111111')
        with patch.object(self.policy,'wait_applied',return_value=True), \
             patch('hy2bridge.client_probe.probe',return_value={'passed':True,'stage':'payload'}) as payload, \
             patch('hy2bridge.native_management.probe_management',
                   return_value={'passed':True,'management_passed':True,'services':[]}) as management:
            route.verify(target)
        management.assert_called_once()
        checks=[call.args[0] for call in payload.call_args_list]
        self.assertEqual(len(checks),2)
        self.assertTrue(all(c['resolved_ip']==EDGE and c['expected_egress_ip']==EXIT and not c['variants'] for c in checks))
        split,masque=[c['config']['outbounds'][0] for c in checks]
        self.assertEqual(split['settings']['vnext'][0]['address'],EDGE)
        down=split['streamSettings']['xhttpSettings']['extra']['downloadSettings']
        self.assertEqual((down['address'],down['port']),('exit.example',10443))
        self.assertEqual((masque['settings']['address'],masque['settings']['port']),(EDGE,8443))
        self.assertEqual(masque['streamSettings']['tlsSettings']['serverName'],'exit.example')
        with self.store.connection(write=True) as db:
            route.publish(db)
            db.execute('UPDATE fleet_managed SET active=1 WHERE id=?',(JOB,))
        self.assertEqual(len(self.r.endpoint_map('xray:7')),5)

    def test_cleanup_cannot_switch_jump_or_target(self):
        self.p.update(JOB,'failed','test',{k:self.data[k] for k in
                      ('address','fingerprint','host','ssh_port','username','entry_id')})
        for key in ('address','fingerprint','entry_id'):
            with self.assertRaises(ProvisionError):
                self.p.cleanup_context({**self.data,'cleanup_job':JOB,key:'different'})

    def test_worker_rolls_back_exit_and_own_rules_on_failed_verification(self):
        route=self.plan(False)
        self.p.validate=MagicMock()
        self.p.connect=MagicMock()
        self.p.configuration=MagicMock(return_value={'action':'install'})
        self.p.settings['hy2_bundle']='test'
        self.p.upload=MagicMock(return_value='fixture')
        self.p.remote=MagicMock(return_value={'running':True})
        self.p.register.return_value={'node':JOB}
        self.p.ready.return_value=True
        self.p.capture=MagicMock()
        self.p.verify.side_effect=ProvisionError('payload failure')
        record={'plan':{'id':JOB},'data':{**self.data,'_route':route},'remote':{'home':'/tmp'}}
        self.p.worker(record)
        self.assertEqual(self.p.job(JOB)['state'],'rolled_back')
        self.assertEqual(self.control.services(),[self.peer])
        self.p.activate.assert_not_called()
        self.assertEqual(self.p.remote.call_args.args[1]['action'],'rollback')
        self.assertFalse(self.r.busy)
        self.assertFalse(record['data'])
