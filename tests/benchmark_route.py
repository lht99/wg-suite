"""Time real job dispatch, worker and SQLite with ten simulated destinations. No network."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import secrets
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / 'next/controller'))
from test_route_diagnostics import RouteTests, agent_registration, diag, route_analysis, route_probe


def simulate():
    source, controller = '10.8.0.2', '10.8.0.1'
    targets = {controller, *('10.8.0.%d' % i for i in range(3, 10)), *route_probe.INTERNET}
    silent = {'10.8.0.3', '10.8.0.4'}
    fixture = RouteTests()
    fixture.setUp()
    fixture.permissions = {source: targets, 'controller': targets - {controller}}
    worker = route_probe.Worker()
    original = route_probe.run

    def execute(args, **kwargs):
        count = int(args[args.index('-c') + 1])
        lost = args[-1] in silent
        delay = float(args[args.index('-W') + 1]) if lost else .018
        time.sleep((count - 1) + delay)
        line = b'icmp_seq=1 ttl=64 time=18 ms\n'
        return SimpleNamespace(stdout=b'' if lost else line * count, returncode=int(lost))

    def probe(target, **options):
        return original(target, windows=False, which=lambda name: name if name == 'ping' else None,
                        execute=execute, **options)

    def send(job, result):
        req = {'cmd': 'agent_route_result_v1', 'gateway_ip': source, 'session_id': fixture.token,
               'timestamp': int(time.time()), 'nonce': secrets.token_hex(16), 'job': job, 'result': result}
        req['signature'] = agent_registration.sign_request(req, fixture.key)
        assert diag.agent_result(req)['status'] == 'ok'

    try:
        with patch.object(route_probe, 'run', side_effect=probe):
            start = time.monotonic()
            fixture.create()
            frames, previous = [], None
            while time.monotonic() - start < 30:
                req = dict(diag_v=1, ping_v=1, ping_live_v=1, nonce=secrets.token_hex(16))
                envelope = diag.response(req, source, fixture.key, fixture.public).get('diagnostics')
                if envelope:
                    assert worker.accept(envelope, fixture.key, source, req['nonce'], send)
                view = diag.round_view(source)
                cells = [c for c in view['cells'] if c['source'] == source]
                route_analysis.annotate(cells, controller, time.time(), view['round']['created'])
                stamp = round((time.monotonic() - start) * 1000)
                if previous != cells:
                    frames.append({'at': stamp, 'cells': cells})
                    previous = cells
                if all(c['state'] == 'done' for c in cells):
                    assert len(cells) == 10
                    assert {c['target'] for c in cells if c['analysis']['loss'] == 100} == silent
                    assert all(c['analysis']['avg'] == 18 for c in cells if c['target'] not in silent)
                    return frames
                time.sleep(.05)
            raise TimeoutError('Missing final results')
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    samples = simulate()
    if '--frames' in sys.argv:
        print(json.dumps(samples))
    else:
        first = next(s['at'] for s in samples if any(
            c.get('preview_ms') is not None or c['analysis']['avg'] is not None for c in s['cells']))
        print('10 targets, 2 silent, 18 ms replies; first %d ms, all source results %d ms' %
              (first, samples[-1]['at']))
