import json
import os
from pathlib import Path
import urllib.request

port = os.environ.get('VPS_WEB_PORT', '').strip() or json.loads((Path(os.environ.get('WG_STATE_DIR', '/state')) / 'web.json').read_text())['port']
urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:%s/controller/ready' % port, timeout=4).close()
