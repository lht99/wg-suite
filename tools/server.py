#!/usr/bin/env python3
"""MCP stdio server: truy xuất ngữ cảnh wg-suite gọn token cho Claude.
Chỉ đọc repo, không chạy code trong repo, mọi kết quả đều bị cắt ngắn."""
import json, os, re, subprocess, sys
ROOT=os.environ.get('WG_SUITE_REPO', os.getcwd())
MAX=6000
def run(*args):
    return subprocess.run(args,cwd=ROOT,capture_output=True,text=True,timeout=30).stdout
def cut(s,n=MAX):
    return s if len(s)<=n else s[:n]+f'\n...[cắt {len(s)-n} ký tự, thu hẹp truy vấn]'
def tool_search(a):
    q=a['query']; paths=a.get('paths',['app','tests'])
    out=run('git','grep','-n','-I','-e',q,'origin/main','--',*paths)
    lines=out.splitlines()[:int(a.get('limit',40))]
    return cut('\n'.join(lines) or 'Không tìm thấy')
def tool_read(a):
    path=a['path']; start=int(a.get('start',1)); count=min(int(a.get('lines',80)),200)
    text=run('git','show',f'origin/main:{path}')
    ls=text.splitlines()
    return cut('\n'.join(f'{i+1}: {ls[i]}' for i in range(start-1,min(len(ls),start-1+count))))
def tool_files(a):
    pat=a.get('pattern','')
    files=run('git','ls-tree','-r','--name-only','origin/main').splitlines()
    if pat: files=[f for f in files if re.search(pat,f)]
    return cut('\n'.join(files[:200])+f'\nTổng: {len(files)} file')
def tool_diff(a):
    base=a.get('base','origin/main~1'); head=a.get('head','origin/main')
    stat=run('git','diff','--stat',f'{base}..{head}')
    names=run('git','diff','--name-only',f'{base}..{head}')
    return cut(stat+'\nFile đổi:\n'+names)
def tool_log(a):
    return cut(run('git','log','--oneline',f"-{int(a.get('limit',10))}",'origin/main'))
def tool_tests_for(a):
    path=a['path']; stem=os.path.basename(path).replace('.py','')
    out=run('git','grep','-l','-I','-e',stem,'origin/main','--','tests')
    return cut(out or 'Không thấy test nhắc trực tiếp; tìm theo tên module bằng repo_search')
TOOLS={
 'repo_search':('Tìm chuỗi trong repo, trả tối đa 40 dòng khớp kèm file:dòng',tool_search,{'query':{'type':'string'},'paths':{'type':'array','items':{'type':'string'}},'limit':{'type':'integer'}},['query']),
 'read_range':('Đọc một đoạn file theo dòng, tối đa 200 dòng',tool_read,{'path':{'type':'string'},'start':{'type':'integer'},'lines':{'type':'integer'}},['path']),
 'list_files':('Liệt kê file theo mẫu regex',tool_files,{'pattern':{'type':'string'}},[]),
 'diff_summary':('Tóm tắt diff giữa hai mốc, chỉ stat và tên file',tool_diff,{'base':{'type':'string'},'head':{'type':'string'}},[]),
 'recent_log':('Commit gần nhất',tool_log,{'limit':{'type':'integer'}},[]),
 'tests_for':('Tìm test liên quan một file nguồn',tool_tests_for,{'path':{'type':'string'}},['path']),
}
def reply(i,result): print(json.dumps({'jsonrpc':'2.0','id':i,'result':result}),flush=True)
for line in sys.stdin:
    try: msg=json.loads(line)
    except Exception: continue
    method=msg.get('method'); i=msg.get('id')
    if method=='initialize':
        reply(i,{'protocolVersion':'2024-11-05','capabilities':{'tools':{}},'serverInfo':{'name':'wg-suite-context','version':'1.0.0'}})
    elif method=='tools/list':
        reply(i,{'tools':[{'name':n,'description':d,'inputSchema':{'type':'object','properties':p,'required':r}} for n,(d,_,p,r) in TOOLS.items()]})
    elif method=='tools/call':
        name=msg['params']['name']; args=msg['params'].get('arguments',{})
        try: text=TOOLS[name][1](args)
        except Exception as e: text=f'Lỗi: {e}'
        reply(i,{'content':[{'type':'text','text':text}]})
    elif i is not None:
        reply(i,{})
