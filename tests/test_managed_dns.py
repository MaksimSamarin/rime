import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from hy2bridge.dns_sync import ManagedDNS, public_v4
from hy2bridge.native_trust import NodeCertificateError
from hy2bridge.store import Store


OLD='198.51.100.11'
NEW='198.51.100.12'
HOST='exit.example'
PIN='SHA256:fixture'


class DNSTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/'test.db'
        sqlite3.connect(path).close()
        self.store=Store(path)
        with self.store.connection(write=True) as db:
            db.executescript("""
            CREATE TABLE fleet_managed(id TEXT, native_id INTEGER,domain TEXT,protocol TEXT,active INTEGER);
            CREATE TABLE fleet_inventory(id TEXT,address TEXT,created_at REAL,enabled INTEGER);
            CREATE TABLE nodes(id INTEGER,address TEXT,port INTEGER,status TEXT,created_at TEXT,message TEXT);
            CREATE TABLE fleet_native_trust(node TEXT,generation TEXT,certificate TEXT);
            CREATE TABLE fleet_proxy_services(id TEXT,node TEXT,active INTEGER,host TEXT,address TEXT,
                domain TEXT,node_generation TEXT,runtime_id TEXT,checked_at REAL,result TEXT);
            CREATE TABLE fleet_jobs(id TEXT,context TEXT,state TEXT,created_at REAL);
            CREATE TABLE fleet_tunnels(node TEXT,state TEXT);
            CREATE TABLE fleet_relay_entries(address TEXT,state TEXT);
            CREATE TABLE fleet_events(id INTEGER PRIMARY KEY,node TEXT,code TEXT,severity TEXT,
                first_at REAL,last_at REAL,occurrences INTEGER DEFAULT 1,resolved_at REAL);
            CREATE TABLE fleet_proxy_jobs(node TEXT,state TEXT);
            CREATE TABLE fleet_node_transfers(node TEXT,state TEXT);
            """)
            db.execute("INSERT INTO fleet_managed VALUES('job',NULL,?,'hysteria2',1)",(HOST,))
            db.execute("INSERT INTO fleet_inventory VALUES('job',?,1,1)",(OLD,))
            db.execute("INSERT INTO fleet_jobs VALUES('job',?,'succeeded',1)",
                       (json.dumps(dict(ssh_port=2222,fingerprint=PIN)),))
            db.execute("INSERT INTO fleet_proxy_services VALUES('proxy','job',1,?,?,?,'gen','runtime',1,'old')",
                       (OLD,OLD,HOST))
        self.provision=Mock(store=self.store,settings={'control_source':'192.0.2.1'})
        self.provision.scan.return_value={'address':NEW,'fingerprint':PIN}
        self.proxies=Mock()
        self.proxies.current_generation.return_value='gen'
        self.xray=Mock()
        self.worker=ManagedDNS(self.provision,self.proxies,self.xray,threading.RLock())
        self.clock=0
        self.dns=self.start('hy2bridge.dns_sync.public_v4',return_value=NEW)
        self.start('hy2bridge.dns_sync.time.monotonic',side_effect=lambda:self.clock)

    def start(self,target,**kwargs):
        p=patch(target,**kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def sql(self,statement,params=()):
        with self.store.connection(write=True) as db:
            return [tuple(x) for x in db.execute(statement,params)]

    def native(self):
        self.sql("UPDATE fleet_managed SET native_id=7,protocol='vless'")
        self.sql("INSERT INTO nodes VALUES(7,?,62050,'error','first','old')",(OLD,))
        self.sql("INSERT INTO fleet_native_trust VALUES('xray:7','first','trusted')")
        self.sql("UPDATE fleet_proxy_services SET node='xray:7'")

    def ticks(self,n=2):
        for i in range(n):
            self.worker.run()
            self.clock+=60

    def address(self):
        return self.sql('SELECT address FROM fleet_inventory')[0][0]

    def test_single_public_ipv4_only(self):
        def answer(host):
            family=socket.AF_INET6 if ':' in host else socket.AF_INET
            return family,1,6,'',(host,0)
        for ips in [[],['127.0.0.1'],['169.254.169.254'],['10.0.0.1'],['224.0.0.1'],
                    ['8.8.8.8','1.1.1.1'],['8.8.8.8','::1']]:
            with patch('socket.getaddrinfo',return_value=list(map(answer,ips))):
                self.assertIsNone(public_v4(HOST))
        with patch('socket.getaddrinfo',return_value=[answer('8.8.8.8')]*2):
            self.assertEqual(public_v4(HOST),'8.8.8.8')
            self.assertIsNone(public_v4('8.8.8.8'))

    def test_hy2_uses_latest_transfer_pin_preserves_subscription_and_updates_related_proxy(self):
        self.sql("INSERT INTO fleet_jobs VALUES('replacement',?,'succeeded',2)",
                 (json.dumps(dict(move_node='job',ssh_port=22,fingerprint='replacement-pin')),))
        self.provision.scan.return_value={'address':NEW,'fingerprint':'replacement-pin'}
        self.ticks(1)
        self.assertEqual(self.address(),OLD)
        self.provision.scan.assert_not_called()
        self.ticks(3)
        self.assertEqual(self.address(),NEW)
        self.provision.scan.assert_called_once_with(NEW,22)
        self.assertEqual(self.sql('SELECT domain FROM fleet_managed'),[(HOST,)])
        self.assertEqual(self.sql('SELECT host,address,domain,runtime_id FROM fleet_proxy_services'),
                         [(NEW,NEW,HOST,'runtime')])
        self.assertEqual(self.sql('SELECT code FROM fleet_events'),[('dns_sync_applied',)])
        self.xray.operations.connect_node.assert_not_called()

    def test_wrong_ssh_identity_never_adopted_and_event_recovers(self):
        self.provision.scan.return_value={'address':NEW,'fingerprint':'another-host'}
        self.ticks(4)
        self.assertEqual(self.address(),OLD)
        self.assertEqual(self.sql('SELECT code,occurrences FROM fleet_events'),[('dns_sync_blocked',2)])
        self.assertEqual(self.sql('SELECT address FROM fleet_proxy_services'),[(OLD,)])
        self.dns.return_value=OLD
        self.ticks(1)
        self.assertFalse(self.sql('SELECT 1 FROM fleet_events WHERE resolved_at IS NULL'))

    def test_no_pin_no_probe(self):
        self.sql("UPDATE fleet_jobs SET context='{}'")
        self.ticks()
        self.provision.scan.assert_not_called()
        self.assertEqual(self.address(),OLD)

    def test_no_change_during_transfer_or_behind_relay(self):
        for statement in ["INSERT INTO fleet_tunnels VALUES('job','active')",
                          "INSERT INTO fleet_tunnels VALUES('job','preparing')",
                          "INSERT INTO fleet_tunnels VALUES('job','needs_reconcile')",
                          "INSERT INTO fleet_node_transfers VALUES('job','switched')",
                          "INSERT INTO fleet_proxy_jobs VALUES('job','running')",
                          "UPDATE fleet_inventory SET enabled=0",
                          "UPDATE fleet_managed SET active=0"]:
            with self.subTest(statement=statement):
                self.sql(statement)
                self.ticks()
                self.provision.scan.assert_not_called()
                self.assertEqual(self.address(),OLD)
                for table in ('fleet_tunnels','fleet_node_transfers','fleet_proxy_jobs'):
                    self.sql('DELETE FROM '+table)
                self.sql('UPDATE fleet_inventory SET enabled=1')
                self.sql('UPDATE fleet_managed SET active=1')

    def test_flapping_dns_and_transient_errors_restart_observation(self):
        self.dns.side_effect=[NEW,socket.gaierror(),NEW,None,NEW,OLD,NEW,NEW,OLD]
        self.ticks(8)
        self.assertEqual(self.address(),OLD)
        self.assertEqual(self.sql('SELECT address FROM fleet_proxy_services'),[(OLD,)])

    def test_rejects_protected_or_shared_ip_before_any_dial(self):
        self.provision.settings['protected_hosts']=[NEW]
        self.ticks()
        self.provision.settings.clear()
        self.sql("INSERT INTO fleet_relay_entries VALUES(?,'active')",(NEW,))
        self.ticks()
        self.sql('DELETE FROM fleet_relay_entries')
        self.sql("INSERT INTO nodes VALUES(3,?,62050,'connected','first','')",(NEW,))
        self.ticks()
        self.assertEqual(self.address(),OLD)
        self.provision.scan.assert_not_called()

    def test_concurrent_operator_edit_wins(self):
        def changed(*args):
            self.sql("UPDATE fleet_inventory SET address='192.0.2.22'")
            return {'address':NEW,'fingerprint':PIN}
        self.provision.scan.side_effect=changed
        self.ticks()
        self.assertEqual(self.address(),'192.0.2.22')
        self.assertEqual(self.sql('SELECT address FROM fleet_proxy_services'),[(OLD,)])

    def test_proxy_generation_mismatch_rolls_back_both(self):
        self.proxies.current_generation.return_value='other'
        self.ticks()
        self.assertEqual(self.address(),OLD)
        self.assertEqual(self.sql('SELECT host,address FROM fleet_proxy_services'),[(OLD,OLD)])

    def test_proxy_only_drift_is_verified_without_reconnect(self):
        self.native()
        self.sql("UPDATE nodes SET address=?,status='connected'",(NEW,))
        self.sql("UPDATE fleet_proxy_services SET host=?",(HOST,))
        with patch('ssl.get_server_certificate',return_value='verified'), \
             patch('hy2bridge.dns_sync.match_certificate') as check:
            self.ticks(4)
        check.assert_called_once_with('trusted','verified')
        self.assertEqual(self.sql('SELECT host,address FROM fleet_proxy_services'),[(HOST,NEW)])
        self.assertEqual(self.sql('SELECT status FROM nodes'),[('connected',)])
        self.xray.operations.connect_node.assert_not_called()

    def test_other_proxy_domain_is_untouched(self):
        self.sql("UPDATE fleet_proxy_services SET domain='other.example'")
        self.ticks()
        self.assertEqual(self.address(),NEW)
        self.assertEqual(self.sql('SELECT address FROM fleet_proxy_services'),[(OLD,)])

    def test_native_pin_required_before_refresh_and_no_restart(self):
        self.native()
        with patch('ssl.get_server_certificate',return_value='new'), \
             patch('hy2bridge.dns_sync.match_certificate',side_effect=NodeCertificateError('wrong')):
            self.ticks()
        self.assertEqual(self.sql('SELECT address FROM nodes'),[(OLD,)])
        self.xray.operations.connect_node.assert_not_called()
        with patch('ssl.get_server_certificate',return_value='verified') as tls, \
             patch('hy2bridge.dns_sync.match_certificate') as check:
            self.ticks(3)
        tls.assert_called_once_with((NEW,62050),timeout=5)
        check.assert_called_once_with('trusted','verified')
        self.assertEqual(self.sql('SELECT address,status FROM nodes'),[(NEW,'connecting')])
        self.xray.operations.connect_node.assert_called_once_with(7,refresh_endpoint=True)
        self.xray.operations.remove_node.assert_not_called()
        self.assertEqual(self.sql('SELECT domain FROM fleet_managed'),[(HOST,)])

    def test_native_does_not_inherit_previous_server_certificate(self):
        self.native()
        self.sql("UPDATE nodes SET created_at='different'")
        with patch('ssl.get_server_certificate') as tls:
            self.ticks()
        tls.assert_not_called()
        self.assertEqual(self.sql('SELECT address FROM nodes'),[(OLD,)])
