"""Same-origin tab shell for the existing authenticated pages."""
from html import escape
import json
from urllib.parse import parse_qs, urlsplit

import version

TABS = {'dashboard': ('Tổng quan', '/console'), 'database': ('Cài đặt', '/database'),
        'gateway': ('Internet và firewall', '/gateway'), 'install': ('Chọn interface', '/install')}


def render(query, install_enabled=False, interface='wg5', database=False, siblings=()):
    tabs = {k: v for k, v in TABS.items() if (database or k != 'database') and (install_enabled or k != 'install')}
    selected = parse_qs(urlsplit(query).query).get('tab', ['dashboard'])[0]
    if selected == 'rules':  # Now part of the gateway page.
        selected = 'gateway'
    if selected in ('status', 'interfaces'):
        selected = 'dashboard'
    if selected not in tabs:
        selected = 'dashboard'
    src = tabs[selected][1]
    notice = ('<div role="status" style="padding:8px 16px;background:#163b32;color:#9ff2c6">'
              'Cài đặt đã hoàn tất.</div>' if selected == 'dashboard' and
              parse_qs(urlsplit(query).query).get('notice') == ['installed'] else '')
    def link(key):
        label = tabs[key][0]
        return ('<a data-tab="' + key + '" class="' + ('active' if key == selected else '') + '" href="/?tab=' + key +
                '">' + escape(label) + '</a>')
    links = ''.join(map(link, tabs))
    if siblings:  # Only wizard installs have a manager to reach; the guide now lives on this same port, so it does not jump.
        links += '<a target="_blank" rel="noopener" href="/guide">Hướng dẫn</a>'  # New tab so the current page and its login stay.
    ports = '' if len(siblings) < 2 else ('<nav id="ports" aria-label="Interface">' + ''.join(
        '<a data-port="%d" class="%s" href="#">%s</a>' % (port, 'active' if current else '', escape(name))
        for name, port, current in siblings) + '</nav>')
    paths = json.dumps({key: path for key, (_, path) in tabs.items()})
    return ('''<!doctype html><html lang="vi"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><title>NAS Agent</title>
    <style>*{box-sizing:border-box}html,body{margin:0;height:100%;background:#0b1220;color:#e4eaf4;font:15px system-ui}
    body{display:flex;flex-direction:column}
    header{background:#131f32;border-bottom:1px solid #304057}
    header>.bar{max-width:1120px;margin:auto;padding:10px 18px;display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px}
    strong{margin:0;font-weight:600;white-space:nowrap}
    nav{display:flex;align-items:center;gap:6px;overflow:auto}nav[aria-label="Menu chính"]{margin-left:auto}
    nav a{white-space:nowrap;color:#c4d3e7;text-decoration:none;padding:6px 10px;border:1px solid #304057;border-radius:9px}
    #ports a.active{background:#1d3b63;border-color:#4c79b0}nav a.active{background:#12664f;color:white;border-color:#24876c}
    @media(max-width:820px){nav,nav[aria-label="Menu chính"]{flex-wrap:wrap;overflow:visible;margin-left:0}}
    iframe{border:0;width:100%;flex:1;min-height:0;background:#0b1220}</style></head><body>
    <header><div class="bar"><strong>NAS Agent <small style="font-weight:400;color:#9baac0">bản ''' + escape(version.VERSION.replace('-win', '')) + '''</small></strong>''' + ports + '''<nav aria-label="Menu chính">''' + links + '''</nav></div></header>''' + notice + '''
    <iframe id="panel" title="Nội dung tab" src="''' + escape(src, quote=True) + '''"></iframe>
    <script>const paths=''' + paths + ''';
    document.querySelectorAll('[data-port]').forEach(a=>{const u=new URL(location.origin);u.port=a.dataset.port;u.pathname=a.dataset.path||'/';a.href=u.href});
    const frame=document.getElementById('panel'), links=[...document.querySelectorAll('[data-tab]')];
    function mark(key){links.forEach(a=>{a.classList.toggle('active',a.dataset.tab===key);
      if(a.dataset.tab===key)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')})}
    function go(key,push){if(!paths[key])key='dashboard';mark(key);frame.src=paths[key];
      if(push)history.pushState({tab:key},'', '/?tab='+key)}
    links.forEach(a=>a.addEventListener('click',e=>{if(e.ctrlKey||e.metaKey||e.shiftKey)return;
      e.preventDefault();go(a.dataset.tab,true)}));
    addEventListener('popstate',()=>go(new URLSearchParams(location.search).get('tab')||'dashboard',false));
    frame.addEventListener('load',()=>{try{const u=new URL(frame.contentWindow.location.href);
      if(u.origin!==location.origin)return;
      const key=Object.keys(paths).find(k=>new URL(paths[k],location.origin).pathname===u.pathname);
      if(key){mark(key);history.replaceState({tab:key},'', '/?tab='+key)}
    }catch(e){}});
    </script></body></html>''').encode()
