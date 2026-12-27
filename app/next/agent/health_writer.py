"""Atomically publish health, coalescing unchanged updates."""
import json
from pathlib import Path
import threading
import time

import suite


class HealthWriter:
    def __init__(self, directory, clock=time.monotonic, wall=time.time):
        self.directory = Path(directory)
        self.clock = clock
        self.wall = wall
        self.lock = threading.Lock()
        self.fingerprint = None
        self.last_write = None

    def write(self, fields):
        fingerprint = json.dumps(fields, sort_keys=True, separators=(',', ':'))
        max_age = fields.get('max_age', 120)
        interval = min(15, max(0, max_age / 3))
        with self.lock:
            now = self.clock()
            if (fingerprint == self.fingerprint and self.last_write is not None
                    and 0 <= now - self.last_write < interval):
                return False
            data = dict(fields, updated_at=int(self.wall()))
            temp = self.directory / 'health.tmp'
            temp.write_text(json.dumps(data), encoding='utf-8')
            suite.put_in_place(temp, self.directory / 'health.json')
            self.fingerprint, self.last_write = fingerprint, now
            return True
