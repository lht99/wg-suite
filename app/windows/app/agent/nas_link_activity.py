"""Require RX and TX increases in the same sampling interval."""
from flow import link_recent

MIN_BYTES = 128
MAX_GAP = 30


class Bidirectional:
    def __init__(self):
        self.previous = {}
        self.moment = None
        self.activity = {}

    def sample(self, peers, moment):
        gap = None if self.moment is None else moment - self.moment
        valid = gap is not None and 0 < gap <= MAX_GAP
        online, current = set(), {}
        for key, peer in peers.items():
            rx, tx = peer['transfer_rx'], peer['transfer_tx']
            current[key] = (rx, tx)
            old = self.previous.get(key) if valid else None
            if old is not None and rx > old[0] and tx > old[1]:
                self.activity[key] = moment
            elif old is None or rx < old[0] or tx < old[1]:
                self.activity.pop(key, None)
            if old is not None and rx - old[0] >= MIN_BYTES and tx - old[1] >= MIN_BYTES:
                online.add(key)
        self.previous, self.moment = current, moment
        self.activity = {key: stamp for key, stamp in self.activity.items()
                         if key in current and link_recent(moment, stamp)}
        return online
