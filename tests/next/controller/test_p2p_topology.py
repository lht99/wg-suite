"""Relay selection requires fresh, reciprocal and authorized observations."""
from contextlib import closing
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from modules import p2p_topology as p


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = self.tmp.name + '/test.db'
        self.now = int(time.time())
        self.ips = ['10.20.0.%d' % i for i in range(1, 51)]
        self.owners = {ip: 'key-%d' % i for i, ip in enumerate(self.ips)}
        with closing(sqlite3.connect(self.path)) as con, con:
            con.executescript('CREATE TABLE gateways(wg_ip TEXT,public_key TEXT);'
                              'CREATE TABLE issued_peers(wg_ip TEXT,public_key TEXT);')
            con.executemany('INSERT INTO gateways VALUES(?,?)', self.owners.items())
        for name in ('db', 'db_readonly'):
            item = patch.object(p, name, lambda: sqlite3.connect(self.path))
            item.start()
            self.addCleanup(item.stop)
        self.permissions = {ip: set(self.ips) - {ip} for ip in self.ips}

    def row(self, ip, ms=10):
        return dict(ip=ip, handshake=self.now, measured=self.now, ms=ms, state='ok')

    def report(self, source, rows, ident='a' * 32, at=None, owner=None):
        return p.receive(source, owner or self.owners[source], dict(id=ident, at=at or self.now, rows=rows),
                         self.permissions, self.now)

    def test_reject_forgery_replay_stale_and_revoked(self):
        a, b = self.ips[:2]
        self.assertIsNone(self.report(a, [self.row(b)], owner='wrong'))
        self.assertIsNone(self.report(a, [self.row(b)], at=self.now - 121))
        self.assertEqual(self.report(a, [self.row(b)]), 'a' * 32)
        self.assertEqual(self.report(a, [self.row(b)]), 'a' * 32)
        self.assertIsNone(self.report(a, [self.row(b)], ident='b' * 32, at=self.now - 1))
        self.assertEqual(p.topology(self.permissions, self.now), [])  # One end alone is insufficient.
        self.report(b, [self.row(a, 20)])
        self.assertEqual(p.topology(self.permissions, self.now)[0]['ms'], 15)
        self.permissions[a].remove(b)
        self.assertEqual(p.topology(self.permissions, self.now), [])
        self.assertIsNone(self.report(a, [self.row(b)], ident='c' * 32))

    def test_fifty_nodes_rank_only_direct_live_relays(self):
        for i, source in enumerate(self.ips):
            rows = [self.row(ip, 1 + abs(i - j)) for j, ip in enumerate(self.ips) if ip != source]
            self.assertIsNotNone(self.report(source, rows))
        edges = p.topology(self.permissions, self.now)
        self.assertEqual(len(edges), 1225)
        a, b, c, d = self.ips[:4]
        self.assertEqual(p.ranked(a, edges, {b: 100, c: 2, d: 3})[:2], [c, d])
        self.assertNotIn(b, p.ranked(a, edges, {c: 2}))
        self.assertEqual(p.topology(self.permissions, self.now + 211), [])

    def test_no_loop_or_unconfirmed_edge(self):
        a, b, c = self.ips[:3]
        self.report(a, [self.row(b)])
        self.report(b, [self.row(c)])
        self.report(c, [self.row(b)])
        edges = p.topology(self.permissions, self.now)
        self.assertEqual(p.ranked(a, edges, {b: 1, c: 2}), [])
        self.assertEqual(p.ranked(b, edges, {c: 2}), [c])


if __name__ == '__main__':
    unittest.main()
