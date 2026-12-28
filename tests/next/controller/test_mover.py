"""The talk between two VPS, both in this process. No WireGuard; only local sockets."""
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault('WG_INTERFACE', 'wg0')
os.environ.setdefault('WG_NETWORK', '10.9.9.0/24')
import mover
from settings import Invalid


def free(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class MoverTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ('MINE', 'SEEN'):
            item = patch.object(mover, name, Path(folder.name) / name)
            item.start()
            self.addCleanup(item.stop)
        mover._CHECKED.clear()
        mover._REPORTS.clear()
        self.addCleanup(self.settle)
        self.data = {'role': 'old', 'id': 'i1', 'key': 'k' * 40, 'stage': 'offered', 'expires': time.time() + 60, 'public_key': 'P'}
        mover.write(mover.MINE, self.data)
        self.wanted = {'host': '127.0.0.1', 'port': free(), 'udp': free(socket.SOCK_DGRAM)}

    def settle(self):
        end = time.time() + 15
        while mover._CHECKED.get('busy') and time.time() < end:
            time.sleep(0.02)

    @staticmethod
    def controller(listener):
        try:
            with listener.accept()[0] as link:
                link.recv(100)
                link.sendall(b'{"status":"error"}\n')
        except OSError:
            pass

    def ask(self, action, key='k' * 40, **fields):
        body = {'cmd': 'move_v1', 'id': 'i1', 'action': action, 'timestamp': int(time.time()), 'nonce': os.urandom(16).hex(), **fields}
        return dict(body, mac=mover.sign(key, 'ask', body))

    def test_only_signed_fresh_questions(self):
        good = self.ask('ask', **self.wanted)
        self.assertEqual(mover.serve(good)['answer'], {'state': 'waiting'})
        for bad in (good, self.ask('ask', key='x' * 40, **self.wanted), dict(self.ask('ask', **self.wanted), host='evil'), {'id': 'i1'}):
            self.assertEqual(mover.serve(bad)['status'], 'error')
        self.assertTrue(mover.asked())

    def test_approval_needs_the_code_and_open_ports(self):
        with self.assertRaises(Invalid):
            mover.approve({'approve': True})
        mover.serve(self.ask('ask', **self.wanted))
        view = mover.old_view([{'wg_ip': '10.9.9.2'}])
        self.assertEqual((view['stage'], view['code']), ('asked', mover.code('k' * 40, self.wanted)))
        self.assertNotEqual(view['code'], mover.code('k' * 40, dict(self.wanted, host='127.0.0.2')))
        with self.assertRaises(Invalid):
            mover.approve({'approve': True, 'code': '0'})
        found = mover.approve({'approve': True, 'code': view['code'], 'force': True})
        self.assertEqual([i['ok'] for i in found['items']], [True, True, False, False, True])
        self.assertTrue(all(i['text'] for i in found['items']))
        self.assertFalse(found['ok'] or mover.frozen())  # Nothing changed, and there is no way around it.
        doors = mover.Doors(dict(self.data, wanted=self.wanted))
        self.addCleanup(doors.close)
        self.assertTrue(all(mover.probe(self.wanted, 'x' * 40, 'i1', kind, 0.6) for kind in ('tcp', 'udp')))
        mover.serve(self.ask('ask', problems=['trùng'], **self.wanted))
        self.assertEqual([i['text'] for i in mover.approve({'approve': True, 'code': view['code']})['items'] if not i['ok']], ['trùng'])
        mover.serve(self.ask('ask', problems=[], **self.wanted))
        mover.write(mover.SEEN, dict(mover.read(mover.SEEN), at=time.time() - 100))
        self.assertFalse(mover.check()['ok'])
        mover.serve(self.ask('ask', problems=[], **self.wanted))
        self.assertTrue(mover.check()['ok'])
        self.assertFalse(mover.frozen())
        self.assertTrue(mover.approve({'approve': True, 'code': view['code']})['ok'])
        self.assertTrue(mover.frozen())
        self.assertIsNone(mover.instruction())  # Not before the new VPS runs.
        with self.assertRaises(Invalid):
            mover.finish()
        with patch.object(mover, 'everything', lambda *a: (b'x' * 300000, 0)):
            first, second = (mover.serve(self.ask('part', offset=n))['answer'] for n in (0, mover.PART))
        self.assertEqual((first['size'], len(second['data']) < len(first['data'])), (300000, True))
        mover.serve(self.ask('running', arrived=['10.9.9.2']))
        self.settle()
        doors.close()
        mover.serve(self.ask('running', arrived=['10.9.9.2']))
        self.assertIsNone(mover.instruction())  # Not before this VPS reached it.
        with socket.socket() as controller:
            if os.name == 'posix':  # Like the real server: the port was in use a moment ago.
                controller.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            controller.bind(('127.0.0.1', self.wanted['port']))
            controller.listen()
            threading.Thread(target=self.controller, args=(controller,), daemon=True).start()
            mover._CHECKED.clear()
            self.assertNotIn('checked', mover.serve(self.ask('running', arrived=['10.9.9.2']))['answer'])
            self.settle()
            self.assertTrue(mover.serve(self.ask('running', arrived=['10.9.9.2']))['answer']['checked']['ok'])
        self.assertEqual(mover.instruction()['move'], dict(self.wanted, id='i1', public_key='P'))
        self.assertTrue(mover.old_view([{'wg_ip': '10.9.9.2'}])['machines'][0]['arrived'])
        self.settle()
        with self.assertRaises(Invalid):
            mover.finish()  # The new VPS does not answer now.
        with patch.object(mover, 'serves', lambda *a: ''):
            mover.finish([{'wg_ip': '10.9.9.2', 'label': 'NAS'}, {'wg_ip': '10.9.9.3', 'label': ''}])
        self.assertEqual([m['arrived'] for m in mover.old_view()['machines']], [True, False])
        self.assertTrue(mover.finished())
        self.assertIsNone(mover.instruction())
        self.assertEqual(mover.direction()['move']['final'], True)
        mover.report('10.9.9.3', 'TCP đóng')
        answer = mover.serve(self.ask('running', arrived=['10.9.9.2', '10.9.9.3']))['answer']  # Still answered after the end.
        self.assertEqual((answer['state'], answer['reports']), ('finished', {'10.9.9.3': 'TCP đóng'}))
        self.assertEqual([m['arrived'] for m in mover.old_view()['machines']], [True, True])
        self.settle()
        self.settle()  # Windows does not delete a file that is being read.
        mover.resume()
        self.assertFalse(mover.frozen())

    def test_the_new_vps_learns_what_is_closed(self):
        with patch.object(mover, 'current_udp', lambda d: 51000):
            self.assertEqual({k: v for k, v in mover.serve(self.ask('hello'), '5.6.7.8')['answer'].items() if k != 'settings'}, {'state': 'waiting', 'you': '5.6.7.8'})
        self.assertEqual(mover.serve(self.ask('ask', problems=[], **self.wanted))['answer'], {'state': 'waiting'})
        self.settle()
        found = mover.serve(self.ask('ask', problems=[], **self.wanted))['answer']['checked']
        self.assertEqual([i['ok'] for i in found['items']], [True, True, False, False, True])
        self.assertEqual(mover.old_view()['checked'], found)
        self.assertNotIn('checked', mover.serve(self.ask('ask', **dict(self.wanted, host='127.0.0.2')))['answer'])  # Not of this address.

    def test_a_code_instead_of_a_file(self):
        data = {'public_host': '127.0.0.1', 'port': free(), 'interface': 'wgs0'}
        with patch.object(mover, 'public_key', lambda d: 'P'), patch.object(mover, 'current_udp', lambda d: 51000):
            mover.write(mover.MINE, dict(self.data, id='ab' * 8))
            made = mover.make_code(data)
            self.assertEqual(mover.make_code(data)['code'], made['code'])
            for wrong in ('', 'WGS1.abc', made['code'][:-9], 'WGM1.' + 'x' * 40):
                with self.assertRaises(Invalid):
                    mover.read_code(wrong)
            with patch.object(mover, 'ask', lambda offered, action, patience: mover.respond(mover.role('old'), {'action': action}, '8.8.8.8')):
                offered, old, seen = mover.read_code(' ' + made['code'][:20] + '\n' + made['code'][20:])
                self.assertEqual((offered['id'], offered['key'], offered['port'], old['udp'], seen), ('ab' * 8, 'k' * 40, data['port'], 51000, '8.8.8.8'))
            with self.assertRaises(Invalid):
                mover.read_code(made['code'])  # Nobody answers there.
            mover.write(mover.MINE, dict(self.data, stage='approved', wanted=self.wanted))
            with self.assertRaises(Invalid):
                mover.make_code(data)

    @unittest.skipUnless(os.name == 'nt', 'Linux never refuses this')
    def test_a_file_that_is_held_is_not_the_end_of_the_move(self):
        path, real, left = Path(mover.MINE), Path.read_text, [3]
        mover.write(path, {'role': 'new', 'stage': 'running'})

        def held(self, *more, **options):
            if left[0]:
                left[0] -= 1
                raise PermissionError(13, 'in use')
            return real(self, *more, **options)
        with patch.object(Path, 'read_text', held):
            self.assertEqual(mover.role('new')['stage'], 'running')
        self.assertEqual(left, [0])

    def test_unknown_name(self):
        mover.serve(self.ask('ask', **dict(self.wanted, host='khong-co.invalid')))
        self.assertIn('DNS', [i for i in mover.check()['items'] if not i['ok']][0]['text'])

    def test_take_the_approval_back(self):
        with self.assertRaises(Invalid):
            mover.redo()
        mover.write(mover.MINE, dict(self.data, stage='approved', wanted=self.wanted, approved=1, expires=5))
        mover.serve(self.ask('failed', message='port bận'))
        self.assertEqual(mover.old_view()['failed'], 'port bận')
        self.settle()  # Windows does not delete a file that is being read.
        mover.redo()
        self.assertEqual((mover.frozen(), mover.old_view()['stage']), (False, 'offered'))
        self.assertEqual(mover.serve(self.ask('ask', **self.wanted))['answer'], {'state': 'waiting'})  # The same file.
        mover.write(mover.MINE, dict(self.data, stage='approved', wanted=self.wanted))
        mover.serve(self.ask('running', arrived=[]))
        with self.assertRaises(Invalid):
            mover.redo()
        self.assertEqual([i['ok'] for i in mover.check(0.6)['items']], [True, True, False, None])
        self.settle()  # Windows does not delete a file that is being read.
        mover.cancel()
        self.assertEqual((mover.old_view(), mover.frozen()), (None, False))

    def test_one_file_for_both_uses(self):
        made, data = [], {'public_host': 'h', 'port': 9555}
        with patch.object(mover, 'public_key', lambda d: 'P'), patch.object(mover, 'current_udp', lambda d: 51000), \
                patch.object(mover, 'everything', lambda d, p, about: (made.append(about), (b'f', 0))[1]):
            mover.serve(self.ask('ask', **self.wanted))
            self.assertEqual(mover.export(data, 'mật khẩu dài'), (b'f', 0, True, True))
            self.assertEqual((made[0]['move']['id'], mover.asked()), ('i1', True))  # The waiting request goes on.
            mover.write(mover.MINE, dict(self.data, stage='approved', wanted=self.wanted))
            self.assertFalse(mover.export(data, 'mật khẩu dài')[3])
            self.assertEqual((made[1], mover.frozen()), ({}, True))
            self.settle()  # Windows does not delete a file that is being read.
            mover.cancel()
            mover.export(data, 'mật khẩu dài')
            self.assertNotEqual(made[2]['move']['id'], 'i1')
            with self.assertRaises(Invalid):
                mover.export(data, 'ngắn')

    def test_new_vps_notes_who_came(self):
        mover.write(mover.MINE, dict(self.data, role='new', stage='running'))
        self.assertEqual(mover.mover_arrived(), [])
        for ip in ('10.9.9.3', '10.9.9.2', '10.9.9.3'):
            self.assertEqual(mover.instruction(ip), {'moved_here': 'i1'})
        self.assertEqual(mover.mover_arrived(), ['10.9.9.2', '10.9.9.3'])

    def test_ports_are_free_when_closing_returns(self):
        doors = mover.Doors(dict(self.data, wanted=self.wanted))
        self.assertTrue(all(t.is_alive() for t in doors.threads))
        doors.close()
        self.assertFalse(any(t.is_alive() for t in doors.threads))  # Linux frees the port only then.
        for kind, port in ((socket.SOCK_STREAM, self.wanted['port']), (socket.SOCK_DGRAM, self.wanted['udp'])):
            with socket.socket(socket.AF_INET, kind) as s:
                s.bind(('0.0.0.0', port))

    def test_try_again_after_a_failure(self):
        mover.write(mover.MINE, dict(self.data, role='new', stage='running', host='h', wanted=self.wanted))
        with self.assertRaises(Invalid):
            mover.again()
        mover.fail('port')
        self.assertEqual((mover.new_view()['stage'], mover.new_view()['message']), ('failed', 'port'))
        mover.again()
        self.assertEqual((mover.new_view()['stage'], mover.new_view()['message']), ('asking', ''))
        mover.close()
        self.assertFalse(mover.MINE.exists())

    def test_only_one_receiver_goes_on(self):
        mover.write(mover.MINE, dict(self.data, role='new', stage='asking', host='127.0.0.1', port=1, wanted=self.wanted))
        self.addCleanup(setattr, mover.Mover, 'current', None)
        first = mover.Mover(None, None)
        second = mover.Mover(None, None)  # Its ports are free only when the first one let them go.
        self.assertEqual((first.stopping.is_set(), first.doors, second.stopping.is_set(), mover.Mover.current is second), (True, None, False, True))
        second.stop()

    def test_expired_and_refused(self):
        mover.write(mover.MINE, dict(self.data, expires=1))
        self.assertEqual(mover.serve(self.ask('ask', **self.wanted))['answer'], {'state': 'gone'})
        self.assertIsNone(mover.old_view())
        mover.write(mover.MINE, self.data)
        mover.serve(self.ask('ask', **self.wanted))
        self.settle()  # Windows does not delete a file that is being read.
        mover.approve({'approve': False})
        self.assertEqual(mover.serve(self.ask('ask', **self.wanted))['status'], 'error')

    def test_new_address_is_checked(self):
        for host, port, udp in (('a b', 1, 1), ('x', 0, 1), ('x', 1, 70000), ('', 1, 1)):
            with self.assertRaises(Invalid):
                mover.place(host, port, udp)


if __name__ == '__main__':
    unittest.main()
