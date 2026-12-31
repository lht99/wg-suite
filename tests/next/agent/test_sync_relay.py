"""Exercise opaque forwarding, replay limits and transport fallback."""
import time
import unittest
from unittest.mock import patch

import pairing_crypto
from modules import controller, sync_relay, sync_state
import sync_relay_frame as wire


class RelayTests(unittest.TestCase):
    def tearDown(self):
        sync_relay.configure()
        controller.ENC.clear()
        controller.TUNNEL.clear()
        controller.ROUTES.clear()
        controller.BACKOFF.clear()
        sync_state.STATES.clear()

    def test_ticket_bound_to_frame_source_node_and_time(self):
        key, node, source = 'n' * 64, '10.8.0.2', 'session'
        frame = pairing_crypto.seal_frame('s' * 64, source, {'private': 'payload'})
        grant = wire.ticket(key, source, node, 1120)
        self.assertTrue(wire.verify(key, grant, node, frame, 1000))
        self.assertFalse(wire.verify(key, grant, '10.8.0.3', frame, 1000))
        self.assertFalse(wire.verify(key, grant, node, frame, 1121))
        other = pairing_crypto.seal_frame('s' * 64, 'other', {})
        self.assertFalse(wire.verify(key, grant, node, other, 1000))
        self.assertFalse(wire.verify('bad', grant, node, frame, 1000))

    def test_forward_cannot_read_and_rejects_replay(self):
        key, secret, node = 'n' * 64, 's' * 64, '10.8.0.2'
        sync_relay.configure(key, node, 'controller', 9555)
        frame = pairing_crypto.seal_frame(secret, 'session', {'private': 'payload'})
        grant = wire.ticket(key, 'session', node, int(time.time()) + 120)
        data = wire.pack(grant, frame)
        self.assertNotIn(b'payload', data)
        with self.assertRaises(ValueError):
            pairing_crypto.open_frame(key, frame)
        def forward(raw, config):
            self.assertEqual(raw, frame)
            return pairing_crypto.seal_frame(secret, 'session', {'status': 'ok'})
        reply = sync_relay.forward(data, exchange=forward)
        self.assertEqual(pairing_crypto.open_frame(secret, reply)['status'], 'ok')
        with self.assertRaises(ValueError):
            sync_relay.forward(data, exchange=forward)

    def test_direct_and_vps_failure_then_encrypted_node(self):
        secret, label, source = 's' * 64, 'session', '10.8.0.3'
        controller.ENC.update(id=label, secret=secret, on=True, frame=True)
        controller.TUNNEL.update(ip='10.8.0.1')
        controller.ROUTES[source] = (label, [{'ip': '10.8.0.2', 'port': 44344, 'ticket': 'grant'}])
        def relay(route, frame, timeout):
            self.assertEqual(pairing_crypto.open_frame(secret, frame)['gateway_ip'], source)
            return pairing_crypto.seal_frame(secret, label, {'status': 'ok'}), 12
        with patch.object(controller, '_exchange', side_effect=OSError), patch.object(sync_relay, 'send', relay):
            result = controller.request_controller({'cmd': 'agent_wait_v1', 'gateway_ip': source,
                'session_id': label}, 'host', 9555)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(sync_state.snapshot(source)['active'], ('node-relay', '10.8.0.2'))
        self.assertEqual(sync_state.snapshot(source)['paths'][0]['reason'], 'connect')

    def test_failed_relay_tries_next_node_without_exposing_frame(self):
        secret, label, source = 's' * 64, 'session', '10.8.0.3'
        controller.ENC.update(id=label, secret=secret, on=True, frame=True)
        controller.TUNNEL.update(ip='10.8.0.1')
        controller.ROUTES[source] = (label, [
            {'ip': '10.8.0.2', 'port': 44344, 'ticket': 'first'},
            {'ip': '10.8.0.4', 'port': 44344, 'ticket': 'second'}])
        def relay(route, frame, timeout):
            self.assertNotIn(b'gateway_ip', frame)
            if route['ticket'] == 'first':
                raise OSError()
            return pairing_crypto.seal_frame(secret, label, {'status': 'ok'}), 15
        with patch.object(controller, '_exchange', side_effect=OSError), patch.object(sync_relay, 'send', relay):
            answer = controller.request_controller({'cmd': 'agent_wait_v1', 'gateway_ip': source,
                'session_id': label}, 'host', 9555)
        self.assertEqual(answer['status'], 'ok')
        self.assertEqual(sync_state.snapshot(source)['active'], ('node-relay', '10.8.0.4'))

    def test_loss_and_recovery_duration(self):
        with patch.object(sync_state.time, 'time', return_value=100):
            sync_state.finish('source', 'vpn-controller')
            sync_state.finish('source')
        with patch.object(sync_state.time, 'time', return_value=127):
            sync_state.finish('source', 'node-relay', '10.8.0.2')
        events = sync_state.snapshot('source')['events']
        self.assertEqual([e['kind'] for e in events], ['lost', 'restored'])
        self.assertEqual(events[-1]['duration'], 27)

    def test_old_registration_never_uses_relay(self):
        with patch.object(controller, '_exchange', side_effect=OSError), patch.object(sync_relay, 'send') as send:
            controller.request_controller({'cmd': 'agent_register_v3', 'public_key': 'key'},
                                          'host', 9555, secret='s' * 64, label='key')
        send.assert_not_called()
