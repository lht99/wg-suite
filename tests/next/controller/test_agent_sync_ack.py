"""Reports from agents."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "app/next/controller"))
from modules import agent_sync_ack as ack
from modules import agent_registration as reg

SECRET, IP = "x" * 40, "100.100.100.100"
P5, P6 = "100.100.100.5", "100.100.100.6"


class AckTests(unittest.TestCase):
    def setUp(self):
        self.token = self.id()  # Used nonces are remembered per session.
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "ack.json"; self.n = 0
        for p in (patch.dict(os.environ, {"WG_AGENT_REGISTRATION_KEY": SECRET, "WG_AGENT_ACK_FILE": str(self.path)}),
                  patch.dict(reg._SESSIONS, {self.token: (IP, "key", int(time.time()) + 300, SECRET, SECRET, True)}),
                  patch.object(ack, "_session_identity_current", return_value=True),
                  patch.dict(ack._reports, {}, clear=True)):
            p.start(); self.addCleanup(p.stop)

    def test_deleted_or_rekeyed_gateway_rejects_ack(self):
        with patch.object(ack, "_session_identity_current", return_value=False):
            self.assertEqual(self.send([self.peer(P5)]), "error")

    def send(self, peers, **extra):
        self.n += 1
        req = {"cmd": "agent_peer_status_v1", "state": "peer_status", "gateway_ip": IP, "session_id": self.token,
               "timestamp": int(time.time()), "nonce": f"{self.n:032x}", "peers": peers, **extra}
        req["signature"] = reg.sign_request(req, reg.session_key(SECRET, self.token))
        return ack.handle_ack(req)["status"]

    def peer(self, ip, routes=None):
        row = {"wg_ip": ip, "handshake": 0, "rx_bytes": 1, "tx_bytes": 1}
        return row if routes is None else {**row, "allowed_ips": routes}

    def routes(self):
        return json.loads(self.path.read_text())["reports"][IP].get("routes")

    def test_stores_canonical_routes_and_change(self):
        self.assertEqual(self.send([self.peer(P5, "100.100.100.5/32, 10.0.0.0/8")]), "ok")
        self.assertEqual(self.routes()[P5]["allowed_ips"], "10.0.0.0/8,100.100.100.5/32")
        self.assertIsNone(self.routes()[P5]["previous"])
        self.send([self.peer(P5, "100.100.100.5/32")])
        self.assertEqual(self.routes()[P5]["previous"], "10.0.0.0/8,100.100.100.5/32")

    def test_speeds_by_the_clock_of_the_agent(self):
        def say(rx, tx, **extra):
            self.assertEqual(self.send([{"wg_ip": P5, "handshake": 0, "rx_bytes": rx, "tx_bytes": tx}], **extra), "ok")
            row = json.loads(self.path.read_text())["reports"][IP]["peers"][0]
            return row.get("rx_speed"), row.get("tx_speed")
        self.assertEqual(say(1000, 2000, measured=5000), (None, None))
        self.assertEqual(say(4000, 2600, measured=6500), (2000, 400))
        self.assertEqual(say(4000, 2600, measured=6500), (2000, 400))  # The same reading, said again.
        self.assertEqual(say(10, 10, measured=7500), (None, None))  # The interface started again.
        self.assertEqual(say(1010, 10, measured=8500), (1000, 0))
        self.assertEqual(say(5000, 5000, measured=20), (None, None))  # The computer started again.
        self.assertEqual(say(6000, 6000), (None, None))  # An agent of version 114.
        for bad in ("1", -1, 1.5, True, 2 ** 53):
            self.assertNotEqual(self.send([self.peer(P5)], measured=bad), "ok")

    def test_a_watched_page_hurries_the_reports(self):
        import traffic
        with patch.object(traffic, "RUNTIME", self.path.parent), patch.object(traffic, "DATA", self.path.parent):
            self.assertFalse(traffic.somebody_looks())
            self.path.with_name("controller-agent-acks.json").write_text(json.dumps({"reports": {IP: {"peer_reported_at": int(time.time()), "peers": [{"wg_ip": P5, "rx_bytes": 5, "tx_bytes": 6, "rx_speed": 7, "tx_speed": 8}]},
                                                                                                   "100.100.100.9": {"peer_reported_at": 5, "peers": [{"wg_ip": P5, "rx_bytes": 5, "tx_bytes": 6, "rx_speed": 7, "tx_speed": 8}, {"wg_ip": P6}]}}}))
            self.assertEqual(traffic.watched({"K": [1, 2, 3, 4]}), {"vps": {"K": [1, 2, 3, 4]}, "gateways": {IP: {P5: [5, 6, 7, 8, True]}, "100.100.100.9": {P5: [5, 6, 0, 0, False]}}})
            self.assertTrue(traffic.somebody_looks())

    def test_relay_is_remembered(self):
        import peer_issue
        for given, said in ((True, {IP}), ("yes", set()), (True, {IP}), (None, set())):
            self.send([self.peer(P5)], **({} if given is None else {"relay": given}))
            self.assertEqual({ip for ip, r in json.loads(self.path.read_text())["reports"].items() if r["relay"]}, said)
        self.send([self.peer(P5)], relay=True)
        with patch.object(peer_issue, "DATA", self.path.parent):
            self.path.replace(self.path.with_name("controller-agent-acks.json"))
            self.assertEqual(peer_issue.relays(), {IP})

    def test_udp_port_is_remembered(self):
        good = {"port": 51820, "order": "a" * 16, "problem": ""}
        self.assertEqual(self.send([self.peer(P5)], udp=good), "ok")
        self.assertEqual(json.loads(self.path.read_text())["reports"][IP]["udp"], good)
        for bad in (5, {}, dict(good, port="1"), dict(good, port=70000), dict(good, problem="x" * 301), dict(good, order="a\nb"), dict(good, more=1)):
            self.assertNotEqual(self.send([self.peer(P5)], udp=bad), "ok", bad)

    def test_errors_and_results_reach_the_journal(self):
        import sqlite3
        from modules import applied, gateway_db
        path = self.path.with_name("gateway.db")
        gateway_db.init_db(path)
        con = sqlite3.connect(path)
        con.execute("INSERT INTO gateways(wg_ip,role,public_key) VALUES(?,'client','k')", (P5,))
        con.execute("INSERT INTO wg_peer_registry(public_key,wg_ip,active,last_seen) VALUES('k',?,1,1)", (P5,))
        con.execute("INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated,allowed_ips) VALUES(?,?,1,1,?)", (IP, P5, P5 + "/32,10.0.0.0/8"))
        con.commit(); con.close()
        connect = lambda: sqlite3.connect(path)
        with patch.object(applied, "db", connect), patch.object(applied, "db_readonly", connect), patch.dict(applied._LOOKED, clear=True), patch.dict(applied._LATE, clear=True), patch("builtins.print") as said:
            self.assertEqual(self.send([self.peer(P5, P5 + "/32")], problems={P5: "wg nói không"}), "ok")
            self.assertEqual(self.send([self.peer(P5, P5 + "/32,10.0.0.0/8")]), "ok")
            for bad in ("x", {"a": "b"}, {P5: 5}, {P5: "a\nb"}):
                self.assertEqual(self.send([self.peer(P5, P5 + "/32")], problems=bad), "error")
        self.assertNotIn("APPLIED ERROR", str(said.call_args_list))
        con = connect()
        lines = [json.loads(r[0])["text"] for r in con.execute("SELECT after_json FROM admin_api_audit WHERE operation='agent_apply' ORDER BY id")]
        con.close()
        self.assertEqual(len(lines), 3)
        self.assertIn("LỖI", lines[0]); self.assertIn("wg nói không", lines[0])
        self.assertIn("THÀNH CÔNG", lines[1]); self.assertIn("10.0.0.0/8", lines[1])

    def test_remembers_after_restart_and_after_peer_leaves(self):
        self.send([self.peer(P5, "100.100.100.5/32,10.0.0.0/8"), self.peer(P6, "100.100.100.6/32")])
        ack._reports.clear()  # Controller restarted
        self.send([self.peer(P6, "100.100.100.6/32")])
        self.assertEqual(self.routes()[P5]["allowed_ips"], "10.0.0.0/8,100.100.100.5/32")
        self.assertFalse(self.routes()[P5]["present"]); self.assertTrue(self.routes()[P6]["present"])
        self.send([])
        self.assertFalse(self.routes()[P6]["present"])

    def test_old_agents_still_accepted(self):
        self.assertEqual(self.send([self.peer(P5)]), "ok")
        self.assertIsNone(self.routes())

    def test_old_format_and_sync_ack_keep_memory(self):
        self.send([self.peer(P5, "100.100.100.5/32")]); before = self.routes()
        self.send([self.peer(P5)]); self.assertEqual(self.routes(), before)

    def test_networks_set_by_hand(self):
        row = {"network": "11.11.11.11/32", "peer": P5, "state": "other", "wanted": P6, "detail": ""}
        self.assertEqual(self.send([self.peer(P5)], manual=[row]), "ok")
        kept = lambda: json.loads(self.path.read_text())["reports"][IP]["manual"]
        self.assertEqual(kept(), [row])
        for bad in ({}, [5], [row] * 65, [{**row, "state": "x"}], [{**row, "network": "11.11.11.11/8"}], [{**row, "peer": "x"}], [{**row, "wanted": "x"}], [{**row, "detail": "a\nb"}], [{**row, "more": ""}], [{**row, "detail": 5}]):
            self.assertEqual(self.send([self.peer(P5)], manual=bad), "error", bad)
        self.assertEqual(kept(), [row])
        self.assertEqual(self.send([self.peer(P5)]), "ok")  # An agent before 114.
        self.assertEqual(kept(), [])

    def test_rejects_invalid_routes(self):
        for bad in ("", "x", "10.0.0.1/8", 5, None, ["10.0.0.0/8"], "1.1.1.1/32," * 200, ",".join(f"10.{i}.0.0/16" for i in range(65))):
            row = {**self.peer(P5), "allowed_ips": bad}
            self.assertEqual(self.send([row]), "error", bad)
        self.assertFalse(self.path.exists())

    def test_memory_is_bounded(self):
        old = {f"10.0.{i // 200}.{i % 200}": {"allowed_ips": "x", "present": True, "seen_at": i} for i in range(300)}
        kept = ack.remember_routes(old, {P5: "100.100.100.5/32"}, 1000)
        self.assertEqual(len(kept), 256); self.assertIn(P5, kept)


if __name__ == "__main__":
    unittest.main()
