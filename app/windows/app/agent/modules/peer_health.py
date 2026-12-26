"""Observe inbound peer traffic without probing or changing WireGuard."""

import time


class RxActivity:
    """Track time since each peer's received-byte counter last changed.

    A fresh agent process intentionally waits for an observation window
    before calling a peer unreachable. This avoids resetting roaming peers
    just because their last handshake is old during idle periods.
    """

    def __init__(self):
        self._seen = {}

    def annotate(self, peers, now=None):
        moment = time.monotonic() if now is None else now
        for key, peer in peers.items():
            total = peer.get("transfer_rx")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                continue
            previous = self._seen.get(key)
            if previous is None or total != previous[0]:
                self._seen[key] = (total, moment)
            peer["rx_idle_for"] = max(0, moment - self._seen[key][1])
        for key in list(self._seen):
            if key not in peers:
                del self._seen[key]
        return peers
