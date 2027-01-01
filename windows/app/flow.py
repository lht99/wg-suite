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


def handshake_recent(stamp, now):
    """Whether the connection light should be on."""
    return type(stamp) is int and stamp > 0 and 0 <= now - stamp <= 30


def transfer(interface):
    """{public key: (received, sent)} since the interface or the peer started."""
    text = subprocess.run(['wg', 'show', interface, 'transfer'], check=True, capture_output=True, text=True, timeout=10).stdout
    return {key: (int(received), int(sent)) for key, received, sent in map(str.split, text.splitlines())}


class Meter:
    def __init__(self, read, clock=time.monotonic):
        self.read, self.clock, self.readings = read, clock, []

    def measure(self):
        """{name: [received, sent, received per second, sent per second]}. The first time there is no speed yet."""
        start = self.clock()
        now = self.read()
        moment = (start + self.clock()) / 2
        self.readings = self.readings[-READINGS:] + [(moment, now)]
        return {name: [*pair, *self.speed(name, moment, pair)] for name, pair in now.items()}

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
