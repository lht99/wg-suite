#!/usr/bin/env python3
"""OPS4 Controller-owned peer permissions.

No WireGuard, NAT, routing, or service mutations.
"""

import ipaddress
import sqlite3
import time

from wgenv import DB, NETWORK


def valid_ip(value):
    ip = ipaddress.IPv4Address(value)
    if ip not in NETWORK:
        raise ValueError("IP outside managed network")
    return str(ip)


def change_permission(action, peer_ip, gateway_ip=None, *, gateway_only=False):
    if action not in ("register", "unregister"):
        raise ValueError("Unsupported action")

    peer_ip = valid_ip(peer_ip)

    if gateway_ip is not None:
        gateway_ip = valid_ip(gateway_ip)

    if action == "unregister" and gateway_ip is None:
        raise ValueError("Unregister requires explicit gateway")

    con = sqlite3.connect(str(DB), timeout=30)
    con.execute("PRAGMA busy_timeout=30000")

    try:
        con.execute("BEGIN IMMEDIATE")

        peer = con.execute("""
            SELECT public_key
            FROM wg_peer_registry
            WHERE wg_ip=? AND active=1
        """, (peer_ip,)).fetchone()

        if peer is None:
            raise ValueError("Peer not active in WG registry")

        peer_key = peer[0]

        identity = con.execute("""
            SELECT public_key
            FROM gateways
            WHERE wg_ip=?
        """, (peer_ip,)).fetchone()

        if identity is None or identity[0] != peer_key:
            raise ValueError("Peer identity mismatch")

        if gateway_ip is None:
            gateways = [
                row[0] for row in con.execute("""
                    SELECT g.wg_ip
                    FROM gateways g
                    JOIN wg_peer_registry r
                      ON r.wg_ip=g.wg_ip
                     AND r.public_key=g.public_key
                    WHERE r.active=1
                      AND g.role IN ('gateway','dual')
                    ORDER BY g.wg_ip
                """).fetchall()
            ]
        else:
            gateways = [gateway_ip]

        if not gateways:
            raise ValueError("No active gateways available")

        now = int(time.time())
        changes = []

        for gateway in gateways:
            row = con.execute("""
                SELECT g.role
                FROM gateways g
                JOIN wg_peer_registry r
                  ON r.wg_ip=g.wg_ip
                 AND r.public_key=g.public_key
                WHERE g.wg_ip=? AND r.active=1
            """, (gateway,)).fetchone()

            roles = ("gateway",) if gateway_only else ("gateway", "dual")
            if row is None or row[0] not in roles:
                raise ValueError(
                    "Target is not an active gateway: " + gateway
                )

            if gateway == peer_ip:
                changes.append({
                    "gateway": gateway,
                    "action": "skip_self"
                })
                continue

            if action == "register":
                # Explicit register also clears a previous denial.
                con.execute("""
                    DELETE FROM gateway_peer_denials
                    WHERE gateway_ip=? AND peer_public_key=?
                """, (gateway, peer_key))

                con.execute("""
                    INSERT INTO gateway_peers
                    (gateway_ip,client_ip,enabled,updated,
                     allowed_ips,public_key)
                    VALUES (?,?,1,?,?,?)
                    ON CONFLICT(gateway_ip,client_ip)
                    DO UPDATE SET
                        enabled=1,
                        updated=excluded.updated,
                        allowed_ips=excluded.allowed_ips,
                        public_key=excluded.public_key
                """, (
                    gateway, peer_ip, now,
                    peer_ip + "/32", peer_key
                ))

                changes.append({
                    "gateway": gateway,
                    "action": "granted"
                })

            else:
                # Tombstone is authoritative even if relationship is absent.
                con.execute("""
                    INSERT INTO gateway_peer_denials
                    (gateway_ip,peer_public_key,revoked_at,reason)
                    VALUES (?, ?, ?, 'manual_unregister')
                    ON CONFLICT(gateway_ip,peer_public_key)
                    DO UPDATE SET
                        revoked_at=excluded.revoked_at,
                        reason=excluded.reason
                """, (gateway, peer_key, now))

                con.execute("""
                    UPDATE gateway_peers
                    SET enabled=0,updated=?
                    WHERE gateway_ip=? AND client_ip=?
                """, (now, gateway, peer_ip))

                changes.append({
                    "gateway": gateway,
                    "action": "revoked"
                })

        con.commit()

        return {
            "status": "ok",
            "peer": peer_ip,
            "operation": action,
            "changes": changes
        }

    except BaseException:
        con.rollback()
        raise

    finally:
        con.close()
