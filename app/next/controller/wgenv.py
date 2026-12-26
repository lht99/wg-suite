"""Settings that used to be fixed in the code. The web page sets them for each process."""
import ipaddress
import os
from pathlib import Path

STATE = Path(os.environ.get('WG_STATE_DIR', '/state'))
DATA = STATE / 'data'
DB = DATA / 'gateway.db'
RUNTIME = Path(os.environ.get('WG_RUNTIME_DIR') or DATA)  # Files rewritten every few seconds.
INTERFACE = os.environ.get('WG_INTERFACE', 'wg0')
NETWORK = ipaddress.ip_network(os.environ.get('WG_NETWORK', '100.100.100.0/24'))
