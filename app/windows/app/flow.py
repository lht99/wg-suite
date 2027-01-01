"""Live speeds and totals of WireGuard, pushed to a page once a second for as long as it is open.

The time of a reading is the middle of the one command that reads the counters. Asking for other things in between, or
taking the clock of the browser, made the speeds jump: a second counted as two, or as a half.
"""
import json
import subprocess
import threading
import time

EVERY, FIRST, READINGS, LASTS = 1.0, 0.4, 3, 120  # Seconds, seconds, over how many readings a speed goes, seconds.
FREE = threading.BoundedSemaphore(24)


LINK_WINDOW = 45
TRAFFIC_WINDOW = 15
PING_ONLINE, PING_OFFLINE = 10, 60


def link_recent(now, *stamps):
    """Whether this link has any fresh, positive observation."""
    return any(type(stamp) in (int, float) and stamp > 0 and 0 <= now - stamp <= LINK_WINDOW
               for stamp in stamps)


def traffic_recent(now, last_rx_at=None, last_tx_at=None):
    """Both directions have been observed within the traffic window."""
    return all(type(t) in (int, float) and 0 <= now - t <= TRAFFIC_WINDOW
               for t in (last_rx_at, last_tx_at))


def traffic_delta(prior, pair, marks, stamp):
    """Keep the observation time of each direction; a counter reset clears both."""
    if prior is None or any(a < b for a, b in zip(pair, prior)):
        return (None, None)
    return tuple(stamp if a > b else at for a, b, at in zip(pair, prior, marks))


_samples, _rate_marks = {}, {}
_traffic_lock = threading.Lock()


def traffic_sample(key, stamp, pair):
    """Observe raw counters, returning the last RX and TX change times."""
    with _traffic_lock:
        prior, marks = _samples.get(key, (None, (None, None)))
        marks = traffic_delta(prior, pair, marks, stamp)
        if len(_samples) >= 4096 and key not in _samples:
            _samples.pop(next(iter(_samples)))
        _samples[key] = pair, marks
        return marks


def rate_activity(key, now, rates):
    """Track directions from a rate sample when raw counters are unavailable."""
    with _traffic_lock:
        marks = _rate_marks.get(key, (None, None))
        if isinstance(rates, (list, tuple)) and len(rates) >= 2:
            if all(type(v) in (int, float) and v >= 0 for v in rates[:2]):
                marks = tuple(now if v > 0 else at for v, at in zip(rates, marks))
            else:
                marks = (None, None)
        if len(_rate_marks) >= 4096 and key not in _rate_marks:
            _rate_marks.pop(next(iter(_rate_marks)))
        _rate_marks[key] = marks
        return marks


def link_state(now, evidence, last_rx_at=None, last_tx_at=None):
    """Resolve connection evidence and the latest traffic sample independently."""
    valid = [(stamp, kind) for kind, stamp in evidence.items()
             if type(stamp) in (int, float) and 0 < stamp <= now]
    at, kind = max(valid, default=(None, None))
    connected = link_recent(now, at)
    traffic = traffic_recent(now, last_rx_at, last_tx_at)
    return {'connected': connected, 'last_evidence_at': at, 'evidence_source': kind,
            'traffic_active': traffic, 'ping_interval': PING_ONLINE if connected else PING_OFFLINE}


def handshake_recent(stamp, now):
    return link_recent(now, stamp)


_evidence = {}
_ping_ms = {}
_evidence_lock = threading.Lock()


def note_link(source, target, at, kind='ping', ms=None):
    with _evidence_lock:
        for key, stamp in list(_evidence.items()):
            if not link_recent(at, stamp):
                del _evidence[key]
        if len(_evidence) >= 512:
            _evidence.pop(next(iter(_evidence)))
        _evidence[source, target, kind] = at
        if kind == 'ping' and type(ms) in (int, float) and 0 <= ms <= 60000:
            _ping_ms[source, target] = at, ms
        for key, (stamp, _) in list(_ping_ms.items()):
            if not link_recent(at, stamp):
                del _ping_ms[key]


def link_seen(source, *targets):
    with _evidence_lock:
        return max((stamp for (src, target, _), stamp in _evidence.items()
                    if src == source and target in targets), default=0)


def peer_link(now, handshake, activity, source, *targets, rates=None):
    marks = {'handshake': handshake, 'traffic': activity}
    ping = None
    with _evidence_lock:
        for (src, target, kind), stamp in _evidence.items():
            if src == source and target in targets:
                marks[kind] = max(marks.get(kind) or 0, stamp)
        samples = [value for (src, target), value in _ping_ms.items()
                   if src == source and target in targets and link_recent(now, value[0])]
        if samples:
            ping = max(samples)[1]
    result = link_state(now, marks, *rate_activity((source, targets), now, rates))
    result['ping_ms'] = ping if result['connected'] else None
    return result


def wall_stamp(now, moment, stamp):
    return now - (moment - stamp) if stamp and 0 <= moment - stamp else None


def transfer(interface):
    """{public key: (received, sent)} since the interface or the peer started."""
    text = subprocess.run(['wg', 'show', interface, 'transfer'], check=True, capture_output=True, text=True, timeout=10).stdout
    return {key: (int(received), int(sent)) for key, received, sent in map(str.split, text.splitlines())}


class Meter:
    def __init__(self, read, clock=time.monotonic):
        self.read, self.clock, self.readings = read, clock, []
        self.traffic = {}

    def measure(self):
        """{name: [received, sent, received per second, sent per second]}. The first time there is no speed yet."""
        start = self.clock()
        now = self.read()
        moment = (start + self.clock()) / 2
        self.readings = self.readings[-READINGS:] + [(moment, now)]
        result = {}
        for name, pair in now.items():
            speeds = self.speed(name, moment, pair)
            prior = self.readings[-2][1].get(name) if len(self.readings) > 1 else None
            marks = traffic_delta(prior, pair, self.traffic.get(name, (None, None)), moment)
            self.traffic[name] = marks
            result[name] = [*pair, *speeds, traffic_recent(moment, *marks)]
        self.traffic = {name: self.traffic[name] for name in now}
        return result

    def speed(self, name, moment, pair):
        for before, values in self.readings[:-1]:
            old = values.get(name)
            if old and moment > before and old[0] <= pair[0] and old[1] <= pair[1]:  # Otherwise it started again meanwhile.
                return [round((now - then) / (moment - before)) for now, then in zip(pair, old)]
        return [None, None]


def stream(handler, read, whole=lambda counted: counted):
    """`whole` may add to what was counted here. Answer with events until the page is closed. It connects again by itself, so that a sign-out counts soon."""
    if not FREE.acquire(blocking=False):
        return handler.send_error(503)
    try:
        handler.close_connection = True
        handler.send_response(200)
        for name, value in (('Content-Type', 'text/event-stream; charset=utf-8'), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'), ('X-Accel-Buffering', 'no')):
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(b'retry: 500\n\n')
        meter, end = Meter(read), time.monotonic() + LASTS
        while time.monotonic() < end and not getattr(handler.server, 'leaving', False):
            start, first = time.monotonic(), not meter.readings
            try:
                counted = meter.measure()
            except (OSError, ValueError, subprocess.SubprocessError):  # The interface is off or starts again.
                counted = {}
            handler.wfile.write(('data: %s\n\n' % json.dumps(whole(counted), separators=(',', ':'))).encode())
            handler.wfile.flush()
            time.sleep(max(0.05, (FIRST if first else EVERY) - (time.monotonic() - start)))
    except OSError:
        pass  # The page was closed.
    finally:
        FREE.release()
