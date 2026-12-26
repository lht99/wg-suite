import subprocess
import unittest
from unittest.mock import patch

import wg_forward as forward


class Firewall:
    def __init__(self):
        self.rules = {'iptables-nft': [], 'iptables-legacy': [('filter', 'FORWARD', '-i wg5 -j ACCEPT'), ('nat', 'POSTROUTING', '-o eth0 -j MASQUERADE')]}
        self.broken = ()

    def __call__(self, cmd, **options):
        tool, args = cmd[0], list(cmd[3:])
        if tool in self.broken:
            raise subprocess.CalledProcessError(3, cmd)
        rows, table, action = self.rules[tool], args[1], args[2]
        out = ''
        if action == '-S':
            out = '-P FORWARD DROP\n' + ''.join('-A %s %s\n' % r[1:] for r in rows if r[0] == table)
        else:
            row = (table, args[3], ' '.join(args[5:] if action == '-I' else args[4:]))
            if action == '-I':
                rows.insert(int(args[4]) - 1, row)
            elif row not in rows:
                raise subprocess.CalledProcessError(1, cmd)
            elif action == '-D':
                rows.remove(row)
        return subprocess.CompletedProcess(cmd, 0, out, '')


class ForwardTests(unittest.TestCase):
    def setUp(self):
        self.firewall = Firewall()
        self.before = list(self.firewall.rules['iptables-legacy'])
        for item in (patch('subprocess.run', self.firewall), patch.object(forward, '_CHOSEN', [])):
            item.start()
            self.addCleanup(item.stop)

    def test_add_once_and_remove_only_own(self):
        self.assertFalse(forward.complete('wgs0', '10.66.0.0/24'))
        self.assertTrue(forward.ensure('wgs0', '10.66.0.0/24'))
        self.assertFalse(forward.ensure('wgs0', '10.66.0.0/24'))
        self.assertTrue(forward.complete('wgs0', '10.66.0.0/24'))
        legacy = self.firewall.rules['iptables-legacy']  # The variant that already held rules.
        self.assertEqual((len(legacy), self.firewall.rules['iptables-nft']), (5, []))
        self.assertIn(('nat', 'POSTROUTING', '-s 10.66.0.0/24 ! -o wgs0 -j MASQUERADE'), legacy)
        self.assertTrue(all('wgs0' in r[2] and '10.66.0.0/24' in r[2] for r in legacy if r not in self.before))
        legacy.pop(0)  # Firewall reload.
        self.assertTrue(forward.ensure('wgs0', '10.66.0.0/24'))
        forward.remove('wgs0', '10.66.0.0/24')
        self.assertEqual(legacy, self.before)

    def test_relay(self):
        net, legacy = '10.66.0.0/24', self.firewall.rules['iptables-legacy']
        rule = ('nat', 'POSTROUTING', '-s 10.66.0.0/24 -o wgs0 -j MASQUERADE')
        forward.ensure('wgs0', net)
        self.assertNotIn(rule, legacy)
        self.assertFalse(forward.complete('wgs0', net, True))
        self.assertTrue(forward.ensure('wgs0', net, True))
        self.assertIn(rule, legacy)
        forward.remove('wgs0', net, only_relay=True)
        self.assertNotIn(rule, legacy)
        self.assertTrue(forward.complete('wgs0', net))
        forward.ensure('wgs0', net, True)
        forward.remove('wgs0', net)
        self.assertEqual(legacy, self.before)

    def test_unreadable_firewall(self):
        self.firewall.broken = ('iptables-legacy',)
        forward.ensure('wgs0', '10.66.0.0/24')
        self.assertEqual(len(self.firewall.rules['iptables-nft']), 3)
        self.firewall.broken = forward.BACKENDS
        self.assertIsNone(forward.complete('wgs0', '10.66.0.0/24'))
        with self.assertRaises(subprocess.CalledProcessError):
            forward.ensure('wgs0', '10.66.0.0/24')


DSM = """-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-N FORWARD_FIREWALL
-N INPUT_FIREWALL
-A INPUT -j INPUT_FIREWALL
-A FORWARD -j FORWARD_FIREWALL
-A FORWARD -d 10.9.9.0/24 -o wgs0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -s 10.9.9.0/24 -i wgs0 -j ACCEPT
"""
BODY = """-A {0} -i lo -j ACCEPT
-A {0} -m state --state RELATED,ESTABLISHED -j ACCEPT
{1}-A {0} -s 192.168.1.0/24 -j ACCEPT
-A {0} -p tcp -m multiport --dports 80,443 -m comment --comment "a - b" -j ACCEPT
-A {0} -j DROP
"""


class PortTests(unittest.TestCase):
    def ask(self, nft, legacy=None, protocol='udp', port=51000):
        def run(tool, *args):
            text = nft if tool == 'iptables-nft' else legacy
            if text is None:
                raise OSError('none')
            return text
        with patch.object(forward, 'run', run):
            return forward.port_open(protocol, port)

    def test_cloud_image_that_rejects_everything_but_ssh(self):
        image = '-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n%s-A INPUT -j REJECT --reject-with icmp-host-prohibited\n'
        self.assertIs(self.ask(image % ''), False)
        self.assertIs(self.ask(image % '-A INPUT -p udp -m udp --dport 51000 -j ACCEPT\n'), True)
        self.assertIs(self.ask(image % '-A INPUT -p udp -m udp --dport 51000 -j ACCEPT\n', protocol='tcp'), False)
        self.assertIs(self.ask(image % '-A INPUT -p udp -m multiport --dports 53,50000:52000 -j ACCEPT\n'), True)
        self.assertIs(self.ask(image % '-A INPUT -s 203.0.113.7/32 -p udp -m udp --dport 51000 -j ACCEPT\n'), True)  # Open for the chosen source.
        self.assertIs(self.ask('-P INPUT ACCEPT\n', image % ''), False)  # Rules of the older kind count as well.

    def test_ufw_and_ban_lists(self):
        ufw = '-P INPUT DROP\n-N ufw-user-input\n-N f2b\n-A INPUT -p tcp -m multiport --dports 22 -j f2b\n-A INPUT -j ufw-user-input\n-A f2b -s 198.51.100.1/32 -j REJECT\n-A f2b -j RETURN\n%s'
        self.assertIs(self.ask(ufw % ''), False)
        self.assertIs(self.ask(ufw % '-A ufw-user-input -p udp -m udp --dport 51000 -j ACCEPT\n'), True)
        self.assertIs(self.ask('-P INPUT ACCEPT\n-A INPUT -s 198.51.100.1/32 -j DROP\n'), True)

    def test_unknown(self):
        self.assertIsNone(self.ask(None))
        self.assertIs(self.ask('-P INPUT ACCEPT\n'), True)


class RefusedTests(unittest.TestCase):
    def ask(self, text, name='wgs0'):
        with patch.object(forward, 'backend', return_value='x'), patch.object(forward, 'run', return_value=text):
            return forward.refused(name, '10.9.9.0/24')

    def dsm(self, extra):
        return DSM + ''.join(BODY.format(c, extra and extra.format(c)) for c in ('INPUT_FIREWALL', 'FORWARD_FIREWALL'))

    def test_dsm_without_the_network(self):
        self.assertEqual(self.ask(self.dsm('')), {'network': '10.9.9.0/24', 'forward': True, 'input': True})

    def test_allowed_in_dsm(self):
        for rule in ('-s 10.9.9.0/24', '-s 10.0.0.0/8', '-m iprange --src-range 10.9.9.0-10.9.9.255', '-i wgs+', '! -i eth0'):
            self.assertIsNone(self.ask(self.dsm('-A {0} ' + rule + ' -j ACCEPT\n')), rule)
        for rule in ('-s 10.9.9.4/32', '-s 10.9.8.0/24', '-i eth0', '-m iprange --src-range 10.9.9.2-10.9.9.9', '! -s 10.9.9.0/24'):
            self.assertIsNotNone(self.ask(self.dsm('-A {0} ' + rule + ' -j ACCEPT\n')), rule)

    def test_other_firewalls(self):
        self.assertIsNone(self.ask(DSM))
        self.assertIsNone(self.ask(self.dsm('-A {0} -j RETURN\n')))
        self.assertIsNone(self.ask(self.dsm('-A {0} -p tcp -j DROP\n-A {0} -s 10.9.9.0/24 -j ACCEPT\n')))
        own_first = '-P INPUT ACCEPT\n-P FORWARD DROP\n-A FORWARD -s 10.9.9.0/24 -i wgs0 -j ACCEPT\n-A FORWARD -j REJECT --reject-with icmp-port-unreachable\n'
        self.assertIsNone(self.ask(own_first))
        self.assertEqual(self.ask(own_first, 'wgs1')['forward'], True)
        self.assertIsNone(self.ask('-A FORWARD -s nonsense -j DROP\n'))
        loop = '-P FORWARD ACCEPT\n-N A\n-A FORWARD -j A\n-A A -j A\n'
        self.assertIsNone(self.ask(loop))
