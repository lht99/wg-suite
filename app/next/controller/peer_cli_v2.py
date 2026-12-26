#!/usr/bin/env python3
"""OPS4 peer management CLI v2 - read-only staging."""

import argparse
import ipaddress
import json
import sqlite3

from wgenv import DB, NETWORK


def validate_ip(value):
    ip = ipaddress.ip_address(value)

    if ip.version != 4 or ip not in NETWORK:
        raise ValueError("IP outside managed WG subnet")

    return str(ip)


def connect():
    return sqlite3.connect(
        DB.resolve().as_uri() + "?mode=ro",
        uri=True,
        timeout=10,
    )


def peer_list():
    with connect() as con:
        rows = con.execute("""
            SELECT
                r.wg_ip,
                r.active,
                COALESCE(g.role, 'unknown'),
                (
                    SELECT COUNT(*)
                    FROM gateway_peers gp
                    WHERE gp.client_ip=r.wg_ip
                      AND gp.enabled=1
                      AND NOT EXISTS (
                          SELECT 1
                          FROM gateway_peer_denials d
                          WHERE d.gateway_ip=gp.gateway_ip
                            AND d.peer_public_key=r.public_key
                      )
                )
            FROM wg_peer_registry r
            LEFT JOIN gateways g
              ON g.wg_ip=r.wg_ip
             AND g.public_key=r.public_key
            ORDER BY r.wg_ip
        """).fetchall()

    return {
        "status": "ok",
        "peers": [
            {
                "wg_ip": ip,
                "active": bool(active),
                "role": role,
                "authorized_gateways": count if active else 0,
            }
            for ip, active, role, count in rows
        ],
    }


def peer_gateways(peer_ip):
    peer_ip = validate_ip(peer_ip)

    with connect() as con:
        identity = con.execute("""
            SELECT public_key, active
            FROM wg_peer_registry
            WHERE wg_ip=?
        """, (peer_ip,)).fetchone()

        if identity is None:
            return {
                "status": "error",
                "message": "peer not found",
                "peer": peer_ip,
            }

        key, active = identity

        rows = con.execute("""
            SELECT
                gp.gateway_ip,
                gp.enabled,
                EXISTS (
                    SELECT 1
                    FROM gateway_peer_denials d
                    WHERE d.gateway_ip=gp.gateway_ip
                      AND d.peer_public_key=?
                )
            FROM gateway_peers gp
            WHERE gp.client_ip=?
            ORDER BY gp.gateway_ip
        """, (key, peer_ip)).fetchall()

    return {
        "status": "ok",
        "peer": peer_ip,
        "active": bool(active),
        "gateways": [
            {
                "gateway": gateway,
                "enabled": bool(enabled),
                "denied": bool(denied),
                "effective": bool(active and enabled and not denied),
            }
            for gateway, enabled, denied in rows
        ],
    }


def gateway_peers(gateway_ip):
    gateway_ip = validate_ip(gateway_ip)

    with connect() as con:
        rows = con.execute("""
            SELECT
                gp.client_ip,
                COALESCE(r.active, 0),
                gp.enabled,
                EXISTS (
                    SELECT 1
                    FROM gateway_peer_denials d
                    WHERE d.gateway_ip=gp.gateway_ip
                      AND d.peer_public_key=g.public_key
                )
            FROM gateway_peers gp
            LEFT JOIN gateways g
              ON g.wg_ip=gp.client_ip
            LEFT JOIN wg_peer_registry r
              ON r.wg_ip=g.wg_ip
             AND r.public_key=g.public_key
            WHERE gp.gateway_ip=?
            ORDER BY gp.client_ip
        """, (gateway_ip,)).fetchall()

    return {
        "status": "ok",
        "gateway": gateway_ip,
        "peers": [
            {
                "wg_ip": ip,
                "active": bool(active),
                "enabled": bool(enabled),
                "denied": bool(denied),
                "effective": bool(
                    active and enabled and not denied
                    and ip != gateway_ip
                ),
            }
            for ip, active, enabled, denied in rows
        ],
    }


def main():
    parser = argparse.ArgumentParser(
        description="OPS4 Peer CLI v2"
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True,
    )

    sub.add_parser("list")

    gateways = sub.add_parser("gateways")
    gateways.add_argument("peer_ip")

    peers = sub.add_parser("gateway-peers")
    peers.add_argument("gateway_ip")

    args = parser.parse_args()

    if args.command == "list":
        result = peer_list()
    elif args.command == "gateways":
        result = peer_gateways(args.peer_ip)
    else:
        result = gateway_peers(args.gateway_ip)

    print(json.dumps(result, indent=2, ensure_ascii=False))

    if result["status"] != "ok":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
