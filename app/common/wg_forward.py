"""Forwarding and NAT for the interfaces made by wg_tunnel.

Three iptables rules name the interface and its own network, so nothing else on the machine
matches them. They are checked again and again because a firewall reload or a Docker restart
can drop them. Rules of other programs are never changed. refused() only reads them, to tell the
user when the system firewall drops the traffic before these rules are reached.
"""
import ipaddress
import os
from pathlib import Path
import shlex
import subprocess

RELAY = True  # Devices can reach each other through this machine, see relay_rule().
BACKENDS = ('iptables-nft', 'iptables-legacy')
_CHOSEN = []


def run(backend, *args):
    env = dict(os.environ, XTABLES_LOCKFILE='/tmp/wg-suite-xtables.lock')  # The usual place may be read-only.
    return subprocess.run((backend, '-w', '3') + args, capture_output=True, text=True, timeout=10, check=True, env=env).stdout


def backend():
    """The iptables variant this machine uses: the one that already holds its rules."""
    if not _CHOSEN:
        found = []
        for name in BACKENDS:
            try:
                lines = run(name, '-t', 'filter', '-S') + run(name, '-t', 'nat', '-S')
                found.append((sum(l.startswith('-A') for l in lines.splitlines()), name))
            except (OSError, subprocess.SubprocessError):
                pass
        if not found:
            raise OSError('iptables')
        _CHOSEN.append(max(found, key=lambda item: item[0])[1])
    return _CHOSEN[0]


def rules(name, network):
    network = str(network)
    return ((('-t', 'filter'), 'FORWARD', ('-i', name, '-s', network, '-j', 'ACCEPT')),
            (('-t', 'filter'), 'FORWARD', ('-o', name, '-d', network, '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT')),
            (('-t', 'nat'), 'POSTROUTING', ('-s', network, '!', '-o', name, '-j', 'MASQUERADE')))


def relay_rule(name, network):
    """What goes from one device to another through this machine gets this machine's own VPN address. The other device
    may have the sender as a direct peer, and WireGuard drops a packet that arrives through any peer but that one."""
    return ('-t', 'nat'), 'POSTROUTING', ('-s', str(network), '-o', name, '-j', 'MASQUERADE')


def present(tool, table, chain, rule):
    try:
        run(tool, *table, '-C', chain, *rule)
        return True
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1:  # The rule is not there. Anything else is a real error.
            return False
        raise


def ensure(name, network, relay=False):
    """Add what is missing. True when something was added."""
    tool, added = backend(), False
    for table, chain, rule in rules(name, network) + ((relay_rule(name, network),) if relay else ()):
        if not present(tool, table, chain, rule):
            run(tool, *table, '-I', chain, '1', *rule)
            added = True
    return added


def remove(name, network, only_relay=False):
    tool = backend()
    for table, chain, rule in (() if only_relay else rules(name, network)) + (relay_rule(name, network),):
        for _ in range(5):  # A copy may exist if two programs added it in the same moment.
            if not present(tool, table, chain, rule):
                break
            run(tool, *table, '-D', chain, *rule)


def complete(name, network, relay=False):
    """True, False, or None when the firewall cannot be read."""
    try:
        return all(present(backend(), *rule) for rule in rules(name, network) + ((relay_rule(name, network),) if relay else ()))
    except (OSError, subprocess.SubprocessError):
        return None


def enabled():
    """Whether the machine passes packets between its networks at all. The program never changes this."""
    try:
        return Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'
    except OSError:
        return None


def matches(args, name, network):
    """Whether a new packet from a client on this interface fits the rule: True, False, or None for only some."""
    result, negated, i = True, False, 0
    while i < len(args):
        option, values = args[i], []
        i += 1
        if option == '!':
            negated = True
            continue
        while i < len(args) and args[i] != '!' and not args[i].startswith('-'):
            values.append(args[i])
            i += 1
        value, fits = values[0] if values else '', None
        if option in ('-m', '--comment'):
            continue
        if option in ('-j', '-g'):
            break  # What follows belongs to the target.
        if option == '-i':
            fits = name.startswith(value[:-1]) if value.endswith('+') else name == value
        elif option == '-o':
            fits = False if value == name else None
        elif option in ('--state', '--ctstate'):
            fits = 'NEW' in value.split(',')
        elif option in ('-s', '--src-range'):
            if option == '-s':
                net = ipaddress.ip_network(value, strict=False)
                first, last = net[0], net[-1]
            else:
                first, last = (ipaddress.ip_address(v) for v in (value.split('-') * 2)[:2])
            fits = True if first <= network[0] and network[-1] <= last else False if last < network[0] or network[-1] < first else None
        elif option == '-p' and value == 'all':
            fits = True
        if fits is not None and negated:
            fits = not fits
        negated = False
        if fits is False:
            return False
        if fits is None:
            result = None
    return result


def verdict(chains, chain, name, network, depth=0):
    """What happens to such packets in general: 'ACCEPT', 'DROP', or None at the end of the chain."""
    if depth > 12:
        return None
    for args in chains.get(chain, ()):
        jump = next((o for o in ('-j', '-g') if o in args[:-1]), None)
        if jump is None or matches(args, name, network) is not True:
            continue  # A rule for some packets only, such as one port, does not decide about the rest.
        target = args[args.index(jump) + 1]
        if target in ('ACCEPT', 'DROP', 'REJECT'):
            return 'DROP' if target == 'REJECT' else target
        if target == 'RETURN':
            return None
        if target in chains:
            result = verdict(chains, target, name, network, depth + 1)
            if result or jump == '-g':
                return result
    return None


def in_ports(text, port):
    return any(int(low or 0) <= port <= int(high or 65535) if colon else low.isdigit() and int(low) == port
               for low, colon, high in (part.strip().partition(':') for part in text.split(',')))


def reaches(args, protocol, port):
    """Whether a new packet from the Internet to this port fits the rule: True, False, or None for only some of them."""
    result, negated, i = True, False, 0
    while i < len(args):
        option, values = args[i], []
        i += 1
        if option == '!':
            negated = True
            continue
        while i < len(args) and args[i] != '!' and not args[i].startswith('-'):
            values.append(args[i])
            i += 1
        value, fits = values[0] if values else '', None
        if option in ('-m', '--comment'):
            continue
        if option in ('-j', '-g'):
            break
        if option == '-p':
            fits = value in (protocol, 'all')
        elif option in ('--dport', '--dports', '--ports'):
            fits = in_ports(value, port)
        elif option in ('--state', '--ctstate'):
            fits = 'NEW' in value.split(',')
        elif option == '-i' and value == 'lo':
            fits = False
        elif option == '-s' and value in ('0.0.0.0/0', '0/0'):
            fits = True
        if fits is not None and negated:
            fits = not fits
        negated = False
        if fits is False:
            return False
        if fits is None:
            result = None
    return result


def lets_in(chains, chain, protocol, port, depth=0):
    """'ACCEPT', 'DROP', 'SOME' when only certain sources or interfaces are let in before the rest is dropped, or None at the end."""
    some = False
    for args in chains.get(chain, ()) if depth <= 12 else ():
        jump = next((o for o in ('-j', '-g') if o in args[:-1]), None)
        fits = jump and reaches(args, protocol, port)
        if not jump or fits is False:
            continue
        target = args[args.index(jump) + 1]
        if target in ('DROP', 'REJECT'):
            if fits:
                return 'SOME' if some else 'DROP'
        elif target == 'ACCEPT':
            if fits:
                return 'ACCEPT'
            some = True
        elif target == 'RETURN':
            if fits:
                return 'SOME' if some else None
        elif target in chains:
            found = lets_in(chains, target, protocol, port, depth + 1)
            if fits and found in ('ACCEPT', 'DROP'):
                return 'SOME' if some and found == 'DROP' else found
            some = some or found in ('ACCEPT', 'SOME')
            if fits and jump == '-g':
                return found
    return 'SOME' if some else None


def port_open(protocol, port):
    """True, False when the firewall of this machine drops it, or None when that cannot be read. The firewall of a VPS
    provider is outside this machine and never seen here."""
    answers = []
    for tool in BACKENDS:
        chains, policy = {}, ''
        try:
            for line in run(tool, '-t', 'filter', '-S').splitlines():
                args = shlex.split(line)
                if args[:2] == ['-P', 'INPUT']:
                    policy = args[2]
                if args[:1] in (['-P'], ['-N']):
                    chains.setdefault(args[1], [])
                elif args[:1] == ['-A']:
                    chains.setdefault(args[1], []).append(args[2:])
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            continue
        answers.append((lets_in(chains, 'INPUT', protocol, port) or policy) != 'DROP')
    return all(answers) if answers else None


def refused(name, network):
    """{'network', 'forward', 'input'} when the firewall of this machine drops clients, else None."""
    network, chains, policy = ipaddress.ip_network(str(network)), {}, {}
    try:
        for line in run(backend(), '-t', 'filter', '-S').splitlines():
            args = shlex.split(line)
            if args[:1] == ['-P']:
                policy[args[1]] = args[2]
                chains.setdefault(args[1], [])
            elif args[:1] == ['-N']:
                chains.setdefault(args[1], [])
            elif args[:1] == ['-A']:
                chains.setdefault(args[1], []).append(args[2:])
        blocked = {c: (verdict(chains, c, name, network) or policy.get(c)) == 'DROP' for c in ('FORWARD', 'INPUT')}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None
    return {'network': str(network), 'forward': blocked['FORWARD'], 'input': blocked['INPUT']} if any(blocked.values()) else None
