FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iproute2 iptables nftables && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir 'cryptography>=42,<47'
COPY app/ /app/
# Handed to the NAS, so that it can build the same version.
COPY Dockerfile compose.yml /app/release/
# The oldest NAS stacks mount their settings at /app/config.json.
RUN for edition in /app/current /app/next; do [ ! -d "$edition" ] || ln -s /app/config.json "$edition/agent/config.json"; done
WORKDIR /state
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8
HEALTHCHECK --interval=20s --timeout=8s --start-period=45s --retries=4 CMD ["python","-B","/app/healthcheck.py"]
ENTRYPOINT ["python","-B","-u","/app/launch.py"]
