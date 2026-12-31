# Base image pinned by its multi-arch digest for reproducible builds (Dependabot proposes digest bumps).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update && apt-get install -y --no-install-recommends \
    wireguard-tools iproute2 iptables nftables iputils-ping traceroute \
    && ping -V && traceroute --version && rm -rf /var/lib/apt/lists/*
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
