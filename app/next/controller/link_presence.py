"""Read-only bidirectional presence estimates from consecutive snapshots."""
import threading
from flow import link_recent, traffic_delta, traffic_recent

MIN_BYTES = 128


class Presence:
    def __init__(self):
        self.lock = threading.Lock()
        self.sources = {}

    def observe(self, source, stamp, peers, max_gap):
        if type(stamp) is not int or stamp <= 0 or not isinstance(peers, list):
            return
        counters = {}
        for p in peers[:256]:
            if not isinstance(p, dict) or not isinstance(p.get("wg_ip"), str):
                continue
            rx, tx = p.get("rx_bytes"), p.get("tx_bytes")
            if all(type(v) is int and 0 <= v < 2**64 for v in (rx, tx)):
                counters[p["wg_ip"]] = (rx, tx)
        with self.lock:
            old = self.sources.get(source)
            if old and stamp <= old[0]:
                return
            consecutive = old and 0 < stamp - old[0] <= max_gap
            states, rates, directions = {}, {}, {}
            activity = dict(old[4]) if old else {}
            for ip, (rx, tx) in counters.items():
                prior = old[1].get(ip) if consecutive else None
                marks = old[5].get(ip, (None, None)) if consecutive else (None, None)
                directions[ip] = traffic_delta(prior, (rx, tx), marks, stamp)
                states[ip] = None if prior is None else traffic_recent(stamp, *directions[ip])
                rates[ip] = (None if prior is None or rx < prior[0] or tx < prior[1] else
                             tuple(round((value - before) / (stamp - old[0]), 2)
                                   for value, before in zip((rx, tx), prior)))
                if rates[ip] and min(rates[ip]) > 0:
                    activity[ip] = stamp
                elif rates[ip] is None:
                    activity.pop(ip, None)
            activity = {ip: at for ip, at in activity.items() if ip in counters and link_recent(stamp, at)}
            self.sources[source] = (stamp, counters, states, rates, activity, directions)

    def traffic_at(self, source, ip):
        with self.lock:
            row = self.sources.get(source)
            return row[5].get(ip, (None, None)) if row else (None, None)

    def activity_at(self, source, ip):
        with self.lock:
            row = self.sources.get(source)
            return row[4].get(ip) if row else None

    def get(self, source, stamp, ip, max_age, now):
        if type(stamp) is not int or not 0 <= now - stamp <= max_age:
            return None
        with self.lock:
            row = self.sources.get(source)
            return row[2].get(ip) if row and row[0] == stamp else None

    def rate(self, source, stamp, ip, max_age, now):
        if type(stamp) is not int or not 0 <= now - stamp <= max_age:
            return None
        with self.lock:
            row = self.sources.get(source)
            return row[3].get(ip) if row and row[0] == stamp else None


def poll(presence, runtime_path, ack_path, stop):
    import json
    from pathlib import Path

    def read(path):
        try:
            with Path(path).open("rb") as f:
                raw = f.read(1048577)
            if len(raw) > 1048576:
                return {}
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    while not stop.is_set():
        runtime, ack = read(runtime_path), read(ack_path)
        if runtime.get("version") == 1:
            presence.observe("vps", runtime.get("updated_at"), runtime.get("peers"), 90)
        reports = ack.get("reports")
        if ack.get("version") == 2 and isinstance(reports, dict):
            for ip, report in list(reports.items())[:256]:
                if isinstance(report, dict):
                    presence.observe("gateway:" + ip, report.get("peer_reported_at"), report.get("peers"), 45)
        stop.wait(2)
