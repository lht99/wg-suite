# Base image pinned by its multi-arch digest for reproducible builds (Dependabot proposes digest bumps).
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iproute2 iptables nftables && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir 'cryptography>=42,<47'
# Runs as root on purpose: the container creates and manages the VPS WireGuard interface (wg-quick, ip, nftables),
# which needs root with NET_ADMIN. It listens only on the sync port and (optionally) the admin web port.
COPY app/ /app/
# The oldest NAS stacks mount their settings at /app/config.json.
RUN for edition in /app/current /app/next; do [ ! -d "$edition" ] || ln -s /app/config.json "$edition/agent/config.json"; done
WORKDIR /state
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8
HEALTHCHECK --interval=20s --timeout=8s --start-period=45s --retries=4 CMD ["python","-B","/app/healthcheck.py"]
ENTRYPOINT ["python","-B","-u","/app/launch.py"]
