"""Controller grants, deduplication and offline history."""
from contextlib import ExitStack
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from modules import sync_relay
from modules import agent_registration, route_diagnostics


class RelayHistoryTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = stack.enter_context(tempfile.TemporaryDirectory())
        path = Path(root) / 'sync.db'
        stack.enter_context(patch.object(sync_relay, 'db', lambda: sqlite3.connect(path)))

    def test_duplicate_events_and_silence(self):
        now = int(time.time())
        event = {'id': 'a' * 32, 'at': now, 'kind': 'changed', 'path': 'node-relay',
                 'node': '100.100.100.2', 'reason': 'switch', 'duration': 0}
        report = {'events': [event], 'active': ['node-relay', '100.100.100.2'],
                  'paths': [{'path': 'node-relay', 'node': '100.100.100.2',
                             'reason': 'ok', 'ms': 12, 'last_ok': now}]}
        self.assertEqual(sync_relay.receive('100.100.100.3', report), ['a' * 32])
        sync_relay.receive('100.100.100.3', report)
        with patch.object(sync_relay.time, 'time', return_value=now + 100):
            history = sync_relay.history()
            self.assertEqual(len(history['events']), 2)
            self.assertTrue(history['presence'][0]['down'])
            sync_relay.receive('100.100.100.3', dict(report, events=[]))
            history = sync_relay.history()
        self.assertEqual(len(history['events']), 3)
        self.assertFalse(history['presence'][0]['down'])

    def test_reject_bad_report_and_public_node(self):
        now = int(time.time())
        event = {'id': 'a' * 32, 'at': now, 'kind': 'lost', 'path': 'node-relay',
                 'node': '8.8.8.8', 'reason': 'connect', 'duration': 0}
        self.assertEqual(sync_relay.receive('100.100.100.3', {'events': [event, dict(event, id='bad')]}), ['a' * 32])
        self.assertIsNone(sync_relay.history()['events'][0]['node'])

    def test_grants_only_authorized_nodes_with_own_key(self):
        now = int(time.time())
        session = ('100.100.100.2', 'public', now + 300, 'session', 'shared', True)
        with patch.dict(agent_registration._SESSIONS, {'sid': session}), \
             patch.dict(sync_relay.NODES, {}, clear=True), \
             patch.object(agent_registration, '_session_identity_current', return_value=True), \
             patch.object(sync_relay, 'db_readonly', return_value=FakeNodes()), \
             patch.object(sync_relay.gateway_keys, 'own', return_value='own'):
            answer = {'session_id': 'sid', 'role': 'gateway'}
            request = {'relay_v': 1, 'relay_port': 44344}
            sync_relay.register(request, answer)
            self.assertNotIn('relay_node', answer)
            agent_registration._SESSIONS['sid'] = (*session[:4], 'own', True)
            sync_relay.register(request, answer)
            self.assertEqual(answer['relay_node'], 1)
            with patch.object(route_diagnostics, 'inventory', return_value={'source': set()}):
                self.assertEqual(sync_relay.offers('source', 'sid2'), [])
            with patch.object(route_diagnostics, 'inventory', return_value={'source': {'100.100.100.2'}}):
                grants = sync_relay.offers('source', 'sid2')
                self.assertEqual(len(grants), 1)
                self.assertEqual(grants[0]['ip'], '100.100.100.2')
                self.assertEqual(sync_relay.offers('100.100.100.2', 'sid2'), [])


class FakeNodes:
    def execute(self, sql):
        return [('100.100.100.2', 'public')]

    def close(self):
        pass
