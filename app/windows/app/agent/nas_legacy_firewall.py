"""Read-only inspection for DSM kernels using iptables legacy."""
import ipaddress
import shlex
import subprocess


def read(execute, iface, address):
    result = {'backend': 'iptables-legacy', 'available': False, 'rules': [], 'errors': []}
    try:
        subnet = ipaddress.IPv4Network(str(address) + '/24', strict=False)
    except ValueError:
        subnet = None
    for table in ('filter', 'nat', 'mangle', 'raw'):
        try:
            output = execute(['iptables-legacy', '-w', '3', '-t', table, '-S'])
            if len(output) > 1000000:
                raise ValueError('Output too large')
            result['available'] = True
            for line in output.splitlines():
                try:
                    args = shlex.split(line)
                except ValueError:
                    continue
                if len(args) < 2 or args[0] not in ('-A', '-P', '-N'):
                    continue
                direct = any(args[i] in ('-i', '-o') and args[i+1] == iface
                             for i in range(len(args)-1))
                related = False
                if subnet:
                    for i in range(len(args)-1):
                        if args[i] in ('-s', '-d'):
                            try:
                                net = ipaddress.IPv4Network(args[i+1], strict=False)
                                related |= net.subnet_of(subnet)
                            except ValueError:
                                pass
                if direct or related:
                    result['rules'].append({'table': table, 'rule': line,
                                            'match': 'interface' if direct else 'subnet'})
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            result['errors'].append({'table': table, 'error': type(exc).__name__})
    return result
