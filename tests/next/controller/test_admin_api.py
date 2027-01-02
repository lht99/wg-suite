import base64
from contextlib import closing
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from http.client import HTTPConnection
from http.server import HTTPServer

spec = importlib.util.spec_from_file_location("admin_api", Path(__file__).resolve().parents[3] / "app/next/controller/admin_api.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class StoreTests(unittest.TestCase):
    def test_audit_export_redacts_secret_fields(self):
        con = sqlite3.connect(self.db)
        api.Store.audit(con, "test", self.gw, {"token": "hidden", "label": "before"},
                        {"password": "hidden", "label": "after"})
        con.commit()
        con.close()
        exported = json.loads(self.store.audit_export())
        row = exported["audit"][0]
        self.assertNotIn("token", row["before"])
        self.assertNotIn("password", row["after"])
        self.assertEqual(row["after"]["label"], "after")

    def test_agent_connections_report_observations(self):
        now = int(time.time())
        (self.db.parent / "controller-sync-status.json").write_text(json.dumps({
            "version": 1, "updated_at": now, "gateways": [
                {"wg_ip": self.gw, "last_register_ok": now - 5, "last_export_ok": now - 2},
                {"wg_ip": self.peer, "last_export_ok": now - 601}]}))
        rows = {r["wg_ip"]: r for r in self.store.agent_connections()["agents"]}
        self.assertEqual(rows[self.gw]["state"], "recent")
        self.assertEqual(rows[self.peer]["state"], "idle")
        self.assertEqual(rows[self.gw]["last_export_ok"], now - 2)

    def test_gateway_role_management_clears_legacy_and_audits(self):
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO gateway_peers(gateway_ip,client_ip,enabled) VALUES(?,?,1)", (self.peer, self.gw))
        con.commit()
        con.close()
        state, rev = self.store.gateway_admin_get(self.peer)
        self.assertEqual(state["outgoing_count"], 1)
        with patch.dict("os.environ", {"ADMIN_GATEWAY_ROLES_ENABLED": "1"}):
            state, new_rev = self.store.gateway_admin_role(self.peer, "gateway", '"' + rev + '"')
            self.assertEqual(state["outgoing_count"], 0)
            self.assertEqual(state["role"], "gateway")
            with self.assertRaises(api.Problem):
                self.store.gateway_admin_role(self.peer, "client", '"' + rev + '"')
            self.store.gateway_admin_role(self.peer, "client", '"' + new_rev + '"')
        con = sqlite3.connect(self.db)
        self.assertEqual(con.execute("SELECT role FROM admin_gateway_roles WHERE wg_ip=?", (self.peer,)).fetchone()[0], "client")
        con.close()
        self.assertEqual(self.store.audit_rows()[0]["operation"], "gateway_role")

    def test_gateway_role_writes_disabled_by_default(self):
        _, rev = self.store.gateway_admin_get(self.peer)
        with patch.dict("os.environ", {"ADMIN_GATEWAY_ROLES_ENABLED": "0"}):
            with self.assertRaises(api.Problem):
                self.store.gateway_admin_role(self.peer, "gateway", '"' + rev + '"')

    def test_client_cannot_appear_as_gateway_source(self):
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO gateway_peers(gateway_ip,client_ip,enabled) VALUES(?,?,1)", (self.peer, self.gw))
        con.commit()
        con.close()
        presence = self.store.health()["peer_presence"]
        self.assertNotIn(self.peer, presence[self.gw]["gateways"])
        self.assertNotIn(self.peer, presence[self.gw]["gateway_states"])

    def test_controller_clients_without_agent(self):
        now = int(time.time())
        with patch.dict("os.environ", {"ADMIN_RUNTIME_DIR": self.tmp.name}):
            (Path(self.tmp.name) / "wg-runtime-status.json").write_text(json.dumps({
                "version": 1, "updated_at": now,
                "peers": [{"wg_ip": "100.100.100.5", "handshake": 0, "last_activity_at": now - 40,
                           "rx_bytes": 500, "tx_bytes": 500},
                          {"wg_ip": "100.100.100.3", "handshake": now}]}))
            self.store.presence.observe("vps", now - 30, [{"wg_ip": self.peer, "rx_bytes": 100, "tx_bytes": 100}], 90)
            self.store.presence.observe("vps", now, [{"wg_ip": self.peer, "rx_bytes": 500, "tx_bytes": 500}], 90)
            self.assertEqual(self.store.health()["controller_online_clients"], ["100.100.100.5"])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "gateway.db"
        con = sqlite3.connect(self.db)
        con.executescript("""
            CREATE TABLE gateways(wg_ip TEXT UNIQUE, public_key TEXT UNIQUE, role TEXT);
            CREATE TABLE wg_peer_registry(wg_ip TEXT UNIQUE, public_key TEXT UNIQUE, active INTEGER, last_seen INTEGER);
            CREATE TABLE gateway_peers(gateway_ip TEXT,client_ip TEXT,enabled INTEGER,updated INTEGER,
                allowed_ips TEXT, public_key TEXT, UNIQUE(gateway_ip,client_ip));
            CREATE TABLE gateway_peer_denials(gateway_ip TEXT,peer_public_key TEXT,revoked_at INTEGER,
                reason TEXT, UNIQUE(gateway_ip,peer_public_key));
        """)
        for ip, key, role in (("100.100.100.100", "nas", "gateway"),
                              ("100.100.100.3", "win", "gateway"),
                              ("100.100.100.5", "client", "client")):
            con.execute("INSERT INTO gateways VALUES(?,?,?)", (ip, key, role))
            con.execute("INSERT INTO wg_peer_registry(wg_ip,public_key,active) VALUES(?,?,1)", (ip, key))
        con.commit()
        con.close()
        self.store = api.Store(self.db)
        self.gw, self.peer = "100.100.100.100", "100.100.100.5"

    def test_grant_revoke_revision_and_audit(self):
        state, rev = self.store.get_link(self.gw, self.peer)
        self.assertFalse(state["effective"])
        state, rev2 = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        self.assertTrue(state["effective"])
        with self.assertRaises(api.Problem) as cm:
            self.store.set_link(self.gw, self.peer, False, '"' + rev + '"')
        self.assertEqual(cm.exception.status, 412)
        state, _ = self.store.set_link(self.gw, self.peer, False, '"' + rev2 + '"')
        self.assertTrue(state["denied"])
        self.assertFalse(state["effective"])
        self.assertEqual([r["operation"] for r in self.store.audit_rows()], ["revoke", "grant"])

    def test_gateway_peers_reports_denials_not_allowed_ips(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        row = self.store.gateway_peers(self.gw)[0]
        self.assertEqual(row["allowed_ips"], self.peer + "/32")
        self.assertFalse(row["denied"])
        self.assertTrue(row["effective"])
        self.store.set_link(self.gw, self.peer, False, '"' + rev + '"')
        row = self.store.gateway_peers(self.gw)[0]
        self.assertTrue(row["denied"])
        self.assertFalse(row["effective"])

    def test_ui_config_lists_valid_gateways_only(self):
        with patch.dict("os.environ", {"ADMIN_HOST_ONLY_GATEWAYS": "100.100.100.3, bad,"}):
            self.assertEqual(self.store.ui_config(), {"host_only_gateways": ["100.100.100.3"]})
        with patch.dict("os.environ", {"ADMIN_HOST_ONLY_GATEWAYS": ""}):
            self.assertEqual(self.store.ui_config(), {"host_only_gateways": []})

    def test_audit_filter_accepts_allowed_ips(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"', "10.0.0.0/8")
        self.assertEqual(len(self.store.audit_page(operation="allowed_ips")["audit"]), 1)

    def test_reported_allowed_ips_match_mismatch_and_memory(self):
        import json, time
        now = int(time.time())
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"', "10.0.0.0/8")
        def report(routes, reported_at=now, updated=now - 300):
            con = sqlite3.connect(self.store.path)
            con.execute("UPDATE gateway_peers SET updated=?", (updated,)); con.commit(); con.close()
            (self.store.path.parent / "controller-agent-acks.json").write_text(json.dumps({"version": 2, "updated_at": now,
                "reports": {self.gw: {"peer_reported_at": reported_at, "peers": [], "routes": routes}}}))
            link = next(l for l in self.store.peer_detail(self.peer)["links"] if l["gateway"] == self.gw)
            return link["reported"], self.store.health()["route_mismatches"]
        row = {"present": True, "seen_at": now, "changed_at": now}
        same = {self.peer: {**row, "allowed_ips": "10.0.0.0/8," + self.peer + "/32"}}
        other = {self.peer: {**row, "allowed_ips": self.peer + "/32"}}
        reported, bad = report(same)
        self.assertTrue(reported["matches"]); self.assertEqual(bad, [])
        reported, bad = report(other)
        self.assertFalse(reported["matches"]); self.assertEqual([b["peer"] for b in bad], [self.peer])
        self.assertEqual(report(other, updated=now - 5)[1], [])
        self.assertEqual(report(other, reported_at=now - 60)[1], [])
        reported, bad = report({self.peer: {**other[self.peer], "present": False}})
        self.assertFalse(reported["present"]); self.assertEqual(bad, [])
        for broken in (None, [], {"x": 1}, {self.peer: {"allowed_ips": "junk"}}, {"bad": other[self.peer]}):
            self.assertIsNone(report(broken)[0])

    def test_a_rule_set_by_hand_on_the_agent_is_no_mistake(self):
        import json, time
        now = int(time.time())
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"', "11.11.11.11/32")
        con = sqlite3.connect(self.store.path)
        con.execute("UPDATE gateway_peers SET updated=?", (now - 300,)); con.commit(); con.close()
        def look(manual, using):
            (self.store.path.parent / "controller-agent-acks.json").write_text(json.dumps({"version": 2, "updated_at": now, "reports": {self.gw: {"peer_reported_at": now, "peers": [], "manual": manual,
                "routes": {self.peer: {"present": True, "seen_at": now, "changed_at": now, "allowed_ips": using}}}}}))
            link = next(l for l in self.store.peer_detail(self.peer)["links"] if l["gateway"] == self.gw)
            return link["applied"]["state"], len(link["applied"]["manual"]), link["reported"]["matches"], len(self.store.health()["route_mismatches"])
        row = {"network": "11.11.11.11/32", "peer": "100.100.100.3", "state": "other", "wanted": self.peer, "detail": ""}
        host = self.peer + "/32"
        self.assertEqual(look([row], host), ("manual", 1, True, 0))
        self.assertEqual(look([], host), ("different", 0, False, 1))
        self.assertEqual(look([{**row, "peer": self.peer, "state": "same", "wanted": ""}], "11.11.11.11/32," + host), ("match", 1, True, 0))
        self.assertEqual(look([{**row, "wanted": "100.100.100.77"}], host), ("different", 0, False, 1))

    def test_protect_gateway_and_invalid_input(self):
        _, rev = self.store.get_link(self.gw, "100.100.100.3")
        with self.assertRaises(api.Problem) as cm:
            self.store.set_link(self.gw, "100.100.100.3", False, '"' + rev + '"')
        self.assertEqual(cm.exception.status, 409)
        with self.assertRaises(api.Problem):
            self.store.get_link(self.gw, "192.168.1.2")

    def test_stage_and_label(self):
        key = base64.b64encode(b"x" * 32).decode()
        self.store.stage_peer("100.100.100.9", key, "new")
        data, rev = self.store.get_peer("100.100.100.9")
        self.assertEqual(data["role"], "pending")
        self.store.set_label("100.100.100.9", "renamed", '"' + rev + '"')
        self.assertEqual(self.store.get_peer("100.100.100.9")[0]["label"], "renamed")
        with self.assertRaises(api.Problem):
            self.store.get_link(self.gw, "100.100.100.9")
        with self.assertRaises(api.Problem):
            self.store.stage_peer("100.100.100.9", key, "duplicate")
        _, rev = self.store.get_peer("100.100.100.9")
        self.store.delete_pending("100.100.100.9", '"' + rev + '"')
        self.assertFalse(any(r["wg_ip"] == "100.100.100.9" for r in self.store.peers()))

    def test_live_label_does_not_change_identity(self):
        _, rev = self.store.get_peer(self.peer)
        self.store.set_label(self.peer, "Laptop", '"' + rev + '"')
        self.assertEqual(self.store.get_peer(self.peer)[0]["label"], "Laptop")
        self.assertEqual(next(r for r in self.store.peers() if r["wg_ip"] == self.peer)["label"], "Laptop")

    def test_overview_tracks_effective_permissions(self):
        self.assertEqual(self.store.overview()["active_peers"], 3)
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        def count():
            return next(g["effective_peers"] for g in self.store.overview()["gateways"] if g["wg_ip"] == self.gw)
        self.assertEqual(count(), 1)
        self.store.set_link(self.gw, self.peer, False, '"' + rev + '"')
        self.assertEqual(count(), 0)

    def test_matrix_excludes_self_and_reflects_denials(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        def link():
            return next(c for c in self.store.permission_matrix()["links"]
                        if c["gateway"] == self.gw and c["peer"] == self.peer)
        self.assertTrue(link()["effective"])
        self.store.set_link(self.gw, self.peer, False, '"' + rev + '"')
        self.assertTrue(link()["denied"])
        self.assertFalse(link()["effective"])
        self.assertTrue(all(c["gateway"] != c["peer"] for c in self.store.permission_matrix()["links"]))

    def test_preview_does_not_write_and_protects_gateways(self):
        preview, rev = self.store.preview_link(self.gw, self.peer, True)
        self.assertTrue(preview["after"]["effective"])
        self.assertFalse(self.store.get_link(self.gw, self.peer)[0]["effective"])
        self.assertEqual(self.store.audit_rows(), [])
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        with self.assertRaises(api.Problem):
            self.store.preview_link(self.gw, "100.100.100.3", False)

    def test_audit_restore_preview_does_not_write(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        audit_id = self.store.audit_rows()[0]["id"]
        preview, _ = self.store.audit_restore_preview(audit_id)
        self.assertFalse(preview["after"]["effective"])
        self.assertTrue(self.store.get_link(self.gw, self.peer)[0]["effective"])
        self.assertEqual(len(self.store.audit_rows()), 1)

    def test_sync_snapshot_missing_and_sanitized(self):
        self.assertFalse(self.store.sync_status()["available"])
        (self.db.parent / "controller-sync-status.json").write_text(json.dumps({
            "version": 1, "updated_at": 1, "gateways": [{"wg_ip": self.gw,
            "last_export_ok": 1, "secret": "hidden"}, {"wg_ip": "invalid"}]}))
        result = self.store.sync_status()
        self.assertTrue(result["stale"])
        self.assertEqual(len(result["gateways"]), 1)
        self.assertNotIn("secret", result["gateways"][0])

    def test_networks_of_a_gateway_on_another_gateway(self):
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO gateway_peers(gateway_ip,client_ip,enabled,updated) VALUES(?,?,1,1)", (self.gw, "100.100.100.3"))
        con.commit()
        con.close()
        _, rev = self.store.get_link(self.gw, "100.100.100.3")
        self.store.set_link(self.gw, "100.100.100.3", True, '"' + rev + '"', "192.168.5.0/24")
        links = self.store.peer_detail("100.100.100.3")["links"]
        self.assertEqual([(l["gateway"], l["peer"], l["allowed_ips"], l["applied"]["state"]) for l in links],
                         [(self.gw, "100.100.100.3", "100.100.100.3/32,192.168.5.0/24", "unknown")])

    def test_the_whole_vpn_is_not_a_network_of_one_device(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        _, rev = self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        with self.assertRaises(api.Problem) as cm:
            self.store.set_link(self.gw, self.peer, True, '"' + rev + '"', "100.100.100.0/24, 1.1.1.1/32")
        self.assertIn("mạng VPN", cm.exception.message)
        self.assertEqual(self.store.get_link(self.gw, self.peer)[0]["allowed_ips"], self.peer + "/32")

    def test_what_an_agent_uses_beside_what_was_saved(self):
        def state(using, updated=0, problem="", present=True, seen=990, saved="10.0.0.2/32,192.168.5.0/24"):
            return api.route_state(saved, updated, {"allowed_ips": using, "present": present, "seen_at": seen}, problem, 1000)["state"]
        self.assertEqual(state("192.168.5.0/24,10.0.0.2/32"), "match")
        self.assertEqual(state("10.0.0.2/32"), "different")
        self.assertEqual(state("10.0.0.2/32", updated=980), "waiting")
        self.assertEqual(state("10.0.0.2/32,192.168.5.0/24", problem="route"), "problem")
        self.assertEqual(state("10.0.0.2/32", present=False), "absent")
        self.assertEqual(state("10.0.0.2/32", seen=100), "old")
        self.assertEqual(api.route_state("10.0.0.2/32", 0, None, "", 1000)["state"], "unknown")

    def test_health_shows_where_an_agent_connects_from(self):
        self.assertEqual(api.seen_from("8.8.4.4:51820"), {"ip": "8.8.4.4", "port": 51820, "public": True})
        self.assertEqual(api.seen_from("[2606:4700::1]:7"), {"ip": "2606:4700::1", "port": 7, "public": True})
        self.assertFalse(api.seen_from("100.64.1.2:9")["public"])
        for nothing in ("", None, "(none)", "host:1", "8.8.4.4"):
            self.assertIsNone(api.seen_from(nothing))
        now = int(time.time())
        (Path(self.tmp.name) / "wg-runtime-status.json").write_text(json.dumps({"version": 1, "updated_at": now, "peers": [
            {"wg_ip": self.gw, "handshake": now - 5, "endpoint": "8.8.4.4:51820", "rx_bytes": 1, "tx_bytes": 1}]}))
        row = next(g for g in self.store.health()["gateways"] if g["wg_ip"] == self.gw)
        self.assertEqual(row["seen_from"]["ip"], "8.8.4.4")

    def test_health_missing_sources_are_unknown(self):
        health = self.store.health()
        self.assertIsNone(health["runtime_age_seconds"])
        self.assertIsNone(health["controller_snapshot_age_seconds"])
        self.assertTrue(all(g["ack_age_seconds"] is None for g in health["gateways"]))

    def test_gateway_runtime_online_means_recent_handshake(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        now = int(time.time())
        path = self.db.parent / "controller-agent-acks.json"
        report = {"version": 2, "reports": {self.gw: {"peer_reported_at": now,
            "peers": [{"wg_ip": self.peer, "handshake": now - 300,
                       "last_activity_at": now - 3, "rx_bytes": 500, "tx_bytes": 456}]}}}
        path.write_text(json.dumps(report))
        self.store.presence.observe("gateway:" + self.gw, now - 10,
            [{"wg_ip": self.peer, "rx_bytes": 500, "tx_bytes": 100}], 45)
        self.store.presence.observe("gateway:" + self.gw, now, report["reports"][self.gw]["peers"], 45)
        gateway = self.store.gateway_runtime()["gateways"][0]
        self.assertEqual(gateway["online_count"], 0)
        self.assertEqual(gateway["peers"][0]["reason"], "inactive")
        self.assertEqual(gateway["peers"][0]["rx_bytes"], 500)
        presence = self.store.health()["peer_presence"][self.peer]
        self.assertEqual(presence["state"], "offline")
        self.assertIn(self.gw, presence["gateways"])
        self.assertEqual(presence["gateway_states"][self.gw], "offline")
        self.assertIsNone(presence["controller_state"])
        report["reports"][self.gw]["peers"][0]["handshake"] = now - 29
        path.write_text(json.dumps(report))
        self.assertEqual(self.store.health()["peer_presence"][self.peer]["gateway_states"][self.gw], "online")
        report["reports"][self.gw]["peer_reported_at"] = now + 1
        report["reports"][self.gw]["peers"][0].update(rx_bytes=900, tx_bytes=900)
        self.store.presence.observe("gateway:" + self.gw, now + 1, report["reports"][self.gw]["peers"], 45)
        with patch("time.time", return_value=now + 1):
            path.write_text(json.dumps(report))
            self.assertEqual(self.store.health()["peer_presence"][self.peer]["gateway_states"][self.gw], "online")
        with patch("time.time", return_value=now + 2):
            presence = self.store.health()["peer_presence"][self.peer]
            self.assertEqual(presence["gateway_states"][self.gw], "online")
            self.assertEqual(presence["gateway_rates"][self.gw], (400.0, 444.0))
        report["reports"][self.gw]["peer_reported_at"] = now - 60
        path.write_text(json.dumps(report))
        self.assertIsNone(self.store.gateway_runtime()["gateways"][0]["online_count"])
        self.assertEqual(self.store.health()["peer_presence"][self.peer]["gateway_states"], {})

    def test_device_light_uses_recent_outbound_ping_and_vpn_exit(self):
        from modules import peer_checks_api, route_diagnostics
        _, rev = self.store.get_link(self.gw, self.peer)
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        now = int(time.time())
        report = {"version": 2, "reports": {self.gw: {"peer_reported_at": now, "peers": [
            {"wg_ip": self.peer, "handshake": now - 119, "rx_bytes": 99999, "tx_bytes": 0,
             "persistent_keepalive": 25}]}}}
        path = self.db.parent / "controller-agent-acks.json"
        path.write_text(json.dumps(report))
        def state():
            return self.store.health()["peer_presence"][self.peer]
        with self.store.reading() as con:
            keys = dict(con.execute("SELECT wg_ip,public_key FROM gateways"))
        with closing(sqlite3.connect(self.db)) as con, con:
            con.executescript(peer_checks_api.SCHEMA + route_diagnostics.SCHEMA)
            con.execute("INSERT INTO peer_checks VALUES(?,?,?,?,?,?,?, ?,?)",
                        ("ping", "device", self.peer, keys[self.peer], self.gw, now - 2, now + 8,
                         "done", json.dumps({"status": "ok", "times": [12]})))
        with patch("time.time", return_value=now):
            self.assertEqual(state()["gateway_states"][self.gw], "online")
            self.assertEqual(state()["gateway_ping_ms"][self.gw], 12)
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute("UPDATE peer_checks SET created=?", (now - 46,))
        with patch("time.time", return_value=now):
            self.assertEqual(state()["gateway_states"][self.gw], "offline")
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute("INSERT INTO route_jobs VALUES(?,?,?,?,?,?,?,?,?)",
                        ("internet", "round", self.peer, "1.1.1.1", now+10, keys[self.peer], "done", now-3,
                         json.dumps({"exit_peer": keys[self.gw], "ping": {"status": "ok", "ms": [32]}})))
        with patch("time.time", return_value=now):
            self.assertEqual(state()["gateway_states"][self.gw], "online")
            self.assertIsNone(state()["gateway_ping_ms"][self.gw])

    def test_alerts_use_fresh_sources_only(self):
        health = {"observed_at": 123, "runtime_age_seconds": 10,
                  "controller_snapshot_age_seconds": 10, "gateways": [
                      {"wg_ip": self.gw, "export_error_streak": 3,
                       "export_age_seconds": 901, "ack_age_seconds": 1201}]}
        with patch.object(self.store, "health", return_value=health):
            self.assertEqual({a["code"] for a in self.store.alerts()["alerts"]},
                             {"export_errors", "export_old", "ack_old"})
        health["runtime_age_seconds"] = 121
        health["controller_snapshot_age_seconds"] = None
        with patch.object(self.store, "health", return_value=health):
            self.assertEqual({a["code"] for a in self.store.alerts()["alerts"]},
                             {"source_stale", "source_unknown"})

    def test_alerts_missing_ack_stays_unknown(self):
        with patch.object(self.store, "health", return_value={
            "observed_at": 123, "runtime_age_seconds": 1, "controller_snapshot_age_seconds": 1,
            "gateways": [{"wg_ip": self.gw, "export_error_streak": None,
                          "export_age_seconds": None, "ack_age_seconds": None}]}):
            self.assertEqual(self.store.alerts()["alerts"], [])

    def test_peer_detail_contains_only_related_links(self):
        _, rev = self.store.get_link(self.gw, self.peer)
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        detail = self.store.peer_detail(self.peer)
        self.assertEqual(detail["peer"]["wg_ip"], self.peer)
        self.assertTrue(detail["registry"]["active"])
        self.assertIsNone(detail["runtime"])
        self.assertIsNone(detail["ack_at"])
        self.assertTrue(all(self.peer in (link["gateway"], link["peer"]) for link in detail["links"]))
        self.assertTrue(next(link for link in detail["links"] if link["gateway"] == self.gw)["effective"])
        with self.assertRaises(api.Problem):
            self.store.peer_detail("192.168.1.1")

    def test_pending_peer_detail(self):
        key = base64.b64encode(b"z" * 32).decode()
        self.store.stage_peer("100.100.100.9", key, "pending")
        detail = self.store.peer_detail("100.100.100.9")
        self.assertEqual(detail["peer"]["role"], "pending")
        self.assertIsNone(detail["registry"])
        self.assertEqual(detail["links"], [])

    def test_audit_pagination_and_filters(self):
        for label in ("One", "Two", "Three"):
            _, rev = self.store.get_peer(self.peer)
            self.store.set_label(self.peer, label, '"' + rev + '"')
        _, rev = self.store.get_link(self.gw, self.peer)
        self.store.set_link(self.gw, self.peer, True, '"' + rev + '"')
        page = self.store.audit_page(limit=2)
        self.assertEqual([a["operation"] for a in page["audit"]], ["grant", "label"])
        older = self.store.audit_page(limit=2, before=page["next_before"])
        self.assertEqual(len(older["audit"]), 2)
        self.assertIsNone(older["next_before"])
        self.assertEqual(len(self.store.audit_page(operation="grant", target=self.gw)["audit"]), 1)
        self.assertEqual(len(self.store.audit_page(operation="label", target=self.gw)["audit"]), 0)
        for kwargs in ({"limit": 0}, {"limit": 101}, {"before": 0}, {"operation": "bad"}, {"target": "%"}):
            with self.assertRaises(api.Problem):
                self.store.audit_page(**kwargs)

    def test_http_auth_origin_and_etag(self):
        server = HTTPServer(("127.0.0.1", 0), api.Handler)
        server.token, server.store = "x" * 40, self.store
        server.allowed_hosts = {f"127.0.0.1:{server.server_port}"}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            thread.join()
            server.server_close()
        self.addCleanup(stop)
        def request(method, path, headers=None):
            con = HTTPConnection(*server.server_address, timeout=3)
            try:
                con.request(method, path, headers=headers or {})
                res = con.getresponse()
                if res.getheader("ETag"):
                    self.assertEqual(res.getheader("X-Admin-Revision"), res.getheader("ETag"))
                return res.status, res.getheader("ETag"), json.loads(res.read())
            finally:
                con.close()
        path = f"/admin/v1/links/{self.gw}/{self.peer}"
        auth = {"Authorization": "Bearer " + server.token}
        self.assertEqual(request("GET", path)[0], 401)
        self.assertEqual(request("GET", "/admin/v1/alerts", auth)[0], 200)
        self.assertEqual(request("GET", "/admin/v1/audit-page?limit=2", auth)[0], 200)
        self.assertEqual(request("GET", f"/admin/v1/peers/{self.peer}/detail", auth)[0], 200)
        self.assertEqual(request("GET", "/admin/v1/audit-page?limit=2&limit=3", auth)[0], 400)
        self.assertEqual(request("GET", "/admin/v1/audit-page?limit=0", auth)[0], 400)
        self.assertEqual(request("GET", path, {**auth, "Origin": "https://example.com"})[0], 403)
        basic = {"Authorization": "Basic " + base64.b64encode(("admin:" + server.token).encode()).decode()}
        self.assertEqual(request("GET", path, basic)[0], 200)
        self.assertEqual(request("PUT", path, basic)[0], 403)
        self.assertEqual(request("GET", path, {**auth, "Host": "evil.example"})[0], 403)
        self.assertEqual(request("PUT", path, auth)[0], 428)
        status, etag, _ = request("GET", path, auth)
        self.assertEqual(status, 200)
        self.assertEqual(request("PUT", path, {**auth, "If-Match": etag})[0], 200)


if __name__ == "__main__":
    unittest.main()
