"""Two computers with the same configuration take the connection from each other.

WireGuard answers wherever the last packet of a key came from. A phone that changes its network moves on; with two
computers the address goes to and fro all the time. That coming back is what is counted here.
"""
WINDOW, TIMES = 600, 4  # Seconds; how often an address has to come back in them.


class Watch:
    def __init__(self):
        self.last, self.seen, self.returns = {}, {}, {}

    def look(self, endpoints, now):
        """`endpoints`: {public key: address}. Call it for every change."""
        for key, address in endpoints.items():
            if ':' not in address or self.last.get(key) == address:
                continue
            seen = self.seen.setdefault(key, {})
            if key in self.last:
                seen[self.last[key]] = now  # It was there until this moment.
            if now - seen.get(address, float('-inf')) <= WINDOW:
                self.returns.setdefault(key, []).append(now)
            self.last[key] = address
            self.seen[key] = {a: t for a, t in seen.items() if now - t <= WINDOW}

    def found(self, now):
        """The public keys that at least two computers seem to use now."""
        self.returns = {k: kept for k, times in self.returns.items() if (kept := [t for t in times if now - t <= WINDOW][-20:])}
        return sorted(k for k, times in self.returns.items() if len(times) >= TIMES)


def parse(text):
    return dict(line.split('\t', 1) for line in text.splitlines() if '\t' in line)
