#!/usr/bin/env python3
"""OPS4 peer registry writer. Run only after daemon migration."""

import argparse
import ipaddress
import sqlite3
import time

import peer_removal
from peer_registry_v2 import DB, read_managed, wg_field


def apply():

    con = sqlite3.connect(str(DB), timeout=30)
    con.execute("PRAGMA busy_timeout=30000")

    try:
        con.execute("BEGIN IMMEDIATE")

        # Read while nobody else can write: the web page changes WireGuard and the database together.
        # A failed or empty WireGuard snapshot must never remove records.
        live, skipped = read_managed()

        # Endpoints of peers with an authenticated handshake.
        endpoints, handshakes = wg_field("endpoints"), wg_field("latest-handshakes")
        live_endpoints = {key: (endpoints[key], int(handshakes.get(key, "0"))) for key in endpoints
                          if endpoints[key] not in ("", "(none)") and int(handshakes.get(key, "0")) > 0}
        now = int(time.time())

        required = {
            "gateways",
            "gateway_peers",
            "wg_peer_registry",
            "gateway_peer_denials",
        }

        tables = {
            row[0]
            for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

        if not required.issubset(tables):
            raise RuntimeError("Registry V2 schema incomplete")

        # A deleted peer may still be in the list read just before. Later it means the peer was made again.
        for key, moment in peer_removal.removed(con).items():
            if key in live.values():
                if now - moment <= peer_removal.SETTLE:
                    live = {ip: k for ip, k in live.items() if k != key}
                else:
                    con.execute("DELETE FROM removed_peers WHERE public_key=?", (key,))

        nodes = {
            ip: (key, role)
            for ip, key, role in con.execute(
                "SELECT wg_ip,public_key,role FROM gateways"
            )
        }

        keys_to_ips = {
            key: ip for ip, (key, _) in nodes.items()
            if key
        }

        registry_rows = {
            key: (ip, active)
            for key, ip, active in con.execute(
                "SELECT public_key,wg_ip,active FROM wg_peer_registry"
            )
        }

        registry_ips = {
            ip: key for key, (ip, _) in registry_rows.items()
        }

        # Leave out identity changes rather than silently inheriting rights. The others go on; what is
        # stored about the machines in question stays as it is until the administrator decides.
        conflicts, untouched = [], set()
        for ip, key in sorted(live.items()):
            stored = {nodes[ip][0] if ip in nodes else key, registry_ips.get(ip, key)}
            places = {keys_to_ips.get(key, ip), registry_rows.get(key, (ip,))[0]}
            if stored != {key} or places != {ip}:
                conflicts.append(ip)
                untouched |= stored | {key}
                del live[ip]

        registry_added = 0
        registry_reactivated = 0
        registry_deactivated = 0
        nodes_added = 0
        grants_added = 0

        for ip, key in live.items():
            if ip not in nodes:
                con.execute(
                    "INSERT INTO gateways "
                    "(wg_ip,role,public_key,endpoint,updated) "
                    "VALUES (?,'client',?,NULL,?)",
                    (ip, key, now),
                )
                nodes_added += 1

            if key not in registry_rows:
                con.execute(
                    "INSERT INTO wg_peer_registry "
                    "(public_key,wg_ip,endpoint,active,last_seen,removed_at) "
                    "VALUES (?,?,NULL,1,?,NULL)",
                    (key, ip, now),
                )
                registry_added += 1
            else:
                if registry_rows[key][1] != 1:
                    registry_reactivated += 1

                con.execute(
                    "UPDATE wg_peer_registry "
                    "SET active=1,last_seen=?,removed_at=NULL "
                    "WHERE public_key=?",
                    (now, key),
                )


        # WG0_ENDPOINT_SYNC_V1: refresh endpoint only for matching
        # identities with a recent authenticated handshake.
        moved = []
        for peer_ip, peer_key in live.items():
            observation = live_endpoints.get(peer_key)
            if observation is None:
                continue

            endpoint, handshake = observation
            if handshake > now or now - handshake > 180:
                continue

            before = con.execute("SELECT endpoint FROM gateways WHERE wg_ip=? AND public_key=?", (peer_ip, peer_key)).fetchone()
            cursor = con.execute(
                "UPDATE gateways SET endpoint=?, updated=? "
                "WHERE wg_ip=? AND public_key=? "
                "AND (endpoint IS NULL OR endpoint<>?)",
                (endpoint, now, peer_ip, peer_key, endpoint),
            )
            if cursor.rowcount and before and before[0]:
                moved.append((peer_ip, before[0], endpoint))

            con.execute(
                "UPDATE wg_peer_registry SET endpoint=? "
                "WHERE wg_ip=? AND public_key=? "
                "AND (endpoint IS NULL OR endpoint<>?)",
                (endpoint, peer_ip, peer_key, endpoint),
            )

        if moved:
            named = {}
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_api_labels'").fetchone():
                named = dict(con.execute("SELECT wg_ip,label FROM admin_api_labels"))
            for ip, old, new in moved:
                print("%s đổi địa chỉ: %s → %s" % ("%s (%s)" % (named[ip], ip) if named.get(ip) else ip, old, new), flush=True)

        # Deactivate absent peers, preserving identities and audit data.
        live_keys = set(live.values())

        for key, (ip, active) in registry_rows.items():
            if key not in live_keys and key not in untouched and active == 1:
                con.execute(
                    "UPDATE wg_peer_registry "
                    "SET active=0,removed_at=? "
                    "WHERE public_key=? AND active=1",
                    (now, key),
                )
                registry_deactivated += 1

        # Explicit gateway or dual role only.
        # Existing relationships from historical client-role nodes
        # are deliberately left untouched.
        gateways = [
            ip
            for ip, role in con.execute(
                "SELECT wg_ip,role FROM gateways "
                "WHERE role IN ('gateway','dual')"
            )
            if ip in live
        ]

        assignments = {
            (gateway, peer): enabled
            for gateway, peer, enabled in con.execute(
                "SELECT gateway_ip,client_ip,enabled "
                "FROM gateway_peers"
            )
        }

        denials = set(con.execute(
            "SELECT gateway_ip,peer_public_key "
            "FROM gateway_peer_denials"
        ).fetchall())

        managed_admin_gateways = set()
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_gateway_roles'").fetchone():
            managed_admin_gateways = {row[0] for row in con.execute("""
                SELECT g.wg_ip FROM gateways g JOIN admin_gateway_roles a
                ON a.wg_ip=g.wg_ip AND a.public_key=g.public_key
            """)}
        for gateway in gateways:
            if gateway in managed_admin_gateways:
                continue
            for peer_ip, peer_key in live.items():
                if peer_ip == gateway:
                    continue

                if (gateway, peer_key) in denials:
                    continue

                if (gateway, peer_ip) in assignments:
                    # Preserve all existing records, including disabled.
                    continue

                con.execute(
                    "INSERT INTO gateway_peers "
                    "(gateway_ip,client_ip,enabled,updated,allowed_ips) "
                    "VALUES (?,?,1,?,?)",
                    (gateway, peer_ip, now, peer_ip + "/32"),
                )
                grants_added += 1

        if con.execute(
            "PRAGMA integrity_check"
        ).fetchone() != ("ok",):
            raise RuntimeError("SQLite integrity failure")

        con.commit()

        return {
            "status": "ok",
            "live": len(live),
            "skipped": skipped,
            "conflicts": conflicts,
            "nodes_added": nodes_added,
            "registry_added": registry_added,
            "registry_reactivated": registry_reactivated,
            "registry_deactivated": registry_deactivated,
            "grants_added": grants_added,
        }

    except BaseException:
        con.rollback()
        raise

    finally:
        con.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    if not args.apply:
        parser.error("Use --apply explicitly")

    print(apply())


if __name__ == "__main__":
    main()
