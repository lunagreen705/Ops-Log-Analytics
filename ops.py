"""Offline operations log analysis. Standard library only."""
import argparse, csv, datetime as dt, hashlib, html, io, ipaddress, json, math, re, sqlite3
from collections import Counter
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

UTC=dt.timezone.utc
MAX_FILE=20*1024*1024
MAX_LINE=16384
MAX_ROWS=100000
ACCESS=re.compile(r'^(\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')
METHOD=re.compile(r'^[A-Z][A-Z0-9-]{0,19}$')
REQUEST_ID=re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
MONTHS={m:i+1 for i,m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split())}
APP_KEYS={'timestamp','level','method','path','status','duration_ms','request_id'}
SCHEMA='''
CREATE TABLE IF NOT EXISTS batches(digest TEXT PRIMARY KEY, source TEXT NOT NULL, format TEXT NOT NULL, accepted INTEGER NOT NULL, rejected INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(digest), line INTEGER NOT NULL, ts TEXT NOT NULL, method TEXT NOT NULL, endpoint TEXT NOT NULL, status INTEGER NOT NULL CHECK(status BETWEEN 100 AND 599), duration_ms REAL, request_id TEXT, level TEXT, UNIQUE(batch,line));
CREATE TABLE IF NOT EXISTS rejects(batch TEXT NOT NULL REFERENCES batches(digest), line INTEGER NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(batch,line));
CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS logs_endpoint ON logs(endpoint,ts);
CREATE INDEX IF NOT EXISTS logs_status ON logs(status,ts);
CREATE INDEX IF NOT EXISTS logs_request ON logs(request_id,ts);
'''
def connect(db):
    c=sqlite3.connect(db,timeout=10);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON');c.executescript(SCHEMA);return c

def stamp(value):
    if not isinstance(value,str) or len(value)>64: raise ValueError('時間格式錯誤')
    try: v=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError: raise ValueError('時間格式錯誤') from None
    if v.tzinfo is None: raise ValueError('時間必須含時區')
    try: return v.astimezone(UTC).isoformat(timespec='milliseconds').replace('+00:00','Z')
    except (ValueError,OverflowError): raise ValueError('時間超界') from None

def access_stamp(value):
    m=re.fullmatch(r'(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})',value)
    if not m or m[2] not in MONTHS or int(m[8])>23 or int(m[9])>59: raise ValueError('Access 時間格式錯誤')
    try:
        zone=dt.timezone(dt.timedelta(minutes=(int(m[8])*60+int(m[9]))*(1 if m[7]=='+' else -1)))
        v=dt.datetime(int(m[3]),MONTHS[m[2]],int(m[1]),int(m[4]),int(m[5]),int(m[6]),tzinfo=zone)
    except ValueError: raise ValueError('Access 時間超界') from None
    return stamp(v.isoformat())

def endpoint(value):
    # Never store query/fragment or authorization headers.
    if not isinstance(value,str) or not value.startswith('/') or value.startswith('//') or len(value)>2048 or any(ord(x)<33 or ord(x)==127 for x in value): raise ValueError('請求路徑錯誤')
    return value.split('?',1)[0].split('#',1)[0]

def common(ts,method,path,status,duration=None,rid=None,level=None):
    if not isinstance(method,str) or not METHOD.fullmatch(method): raise ValueError('HTTP method 錯誤')
    if type(status) is not int or not 100<=status<=599: raise ValueError('HTTP status 超界')
    if duration is not None and (type(duration) not in (int,float) or not math.isfinite(duration) or not 0<=duration<=3600000): raise ValueError('延遲必須為 0–3600000 ms')
    if rid is not None and (not isinstance(rid,str) or not REQUEST_ID.fullmatch(rid)): raise ValueError('request_id 格式錯誤')
    if level is not None and level not in ('DEBUG','INFO','WARN','ERROR','FATAL'): raise ValueError('level 格式錯誤')
    return ts,method,endpoint(path),status,duration,rid,level

def parse_access(line):
    m=ACCESS.fullmatch(line)
    if not m: raise ValueError('不符合 Combined Log 格式')
    try: ipaddress.ip_address(m[1])
    except ValueError: raise ValueError('來源 IP 格式錯誤') from None
    req=m[4].split(' ')
    if len(req)!=3 or not re.fullmatch(r'HTTP/(?:1\.[01]|2(?:\.0)?|3(?:\.0)?)',req[2]): raise ValueError('Request line 格式錯誤')
    return common(access_stamp(m[3]),req[0],req[1],int(m[5]))

def unique_pairs(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError('JSON 重複鍵')
        result[k]=v
    return result

def parse_app(line):
    try: x=json.loads(line,object_pairs_hook=unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('JSON 非有限數字')))
    except json.JSONDecodeError: raise ValueError('JSON 語法錯誤') from None
    if not isinstance(x,dict) or set(x)!=APP_KEYS: raise ValueError('JSONL 欄位不符合 schema')
    if x['duration_ms'] is None or x['request_id'] is None or x['level'] is None: raise ValueError('JSONL 必填值不可為 null')
    return common(stamp(x['timestamp']),x['method'],x['path'],x['status'],x['duration_ms'],x['request_id'],x['level'])

def ingest(c,path,kind):
    if kind not in ('access','app'): raise ValueError('無效格式')
    with open(path,'rb') as f: raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE: raise ValueError('檔案超過 20 MiB')
    digest=hashlib.sha256(kind.encode()+b'\0'+raw).hexdigest()
    parser=parse_access if kind=='access' else parse_app
    lines=raw.splitlines()
    if len(lines)>MAX_ROWS: raise ValueError('檔案超過 100000 列')
    with c:
        c.execute('BEGIN IMMEDIATE')
        previous=c.execute('SELECT * FROM batches WHERE digest=?',(digest,)).fetchone()
        if previous: return {**dict(previous),'duplicate':True}
        c.execute('INSERT INTO batches VALUES (?,?,?,?,?)',(digest,Path(path).name,kind,0,0))
        accepted=rejected=0
        for i,b in enumerate(lines,1):
            try:
                if len(b)>MAX_LINE: raise ValueError('列超過 16 KiB')
                try: line=b.decode('utf-8')
                except UnicodeError: raise ValueError('非 UTF-8') from None
                if not line: raise ValueError('空白列')
                row=parser(line)
                c.execute('INSERT INTO logs(batch,line,ts,method,endpoint,status,duration_ms,request_id,level) VALUES (?,?,?,?,?,?,?,?,?)',(digest,i,*row));accepted+=1
            except (ValueError,OverflowError,RecursionError) as e:
                c.execute('INSERT INTO rejects VALUES (?,?,?)',(digest,i,str(e)[:160]));rejected+=1
        c.execute('UPDATE batches SET accepted=?,rejected=? WHERE digest=?',(accepted,rejected,digest))
    return {'digest':digest,'source':Path(path).name,'format':kind,'accepted':accepted,'rejected':rejected,'duplicate':False}

def filters(q):
    clauses=[];args=[]
    def get(key):
        v=q.get(key,[''])
        if len(v)!=1: raise ValueError('不可重複篩選欄位')
        return v[0]
    for key,op in [('start','>='),('end','<')]:
        v=get(key)
        if v:
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',v): raise ValueError('日期格式須為 YYYY-MM-DD')
            clauses.append('ts '+op+' ?');args.append(stamp(v+'T00:00:00Z'))
    s=get('status')
    if s:
        if not re.fullmatch(r'[1-5]\d{2}',s): raise ValueError('狀態碼須為 100–599')
        clauses.append('status=?');args.append(int(s))
    e=get('endpoint')
    if e: clauses.append('endpoint=?');args.append(endpoint(e))
    r=get('request_id')
    if r:
        if not REQUEST_ID.fullmatch(r): raise ValueError('request_id 格式錯誤')
        clauses.append('request_id=?');args.append(r)
    return (' WHERE '+' AND '.join(clauses) if clauses else ''),args

def analyze(c,q):
    where,args=filters(q)
    summary=dict(c.execute('SELECT count(*) total,coalesce(sum(status>=400),0) errors,coalesce(sum(status>=500),0) server_errors,count(duration_ms) timed,round(avg(duration_ms),1) avg_ms FROM logs'+where,args).fetchone())
    summary['error_pct']=round(100*summary['errors']/summary['total'],2) if summary['total'] else 0
    trend=[dict(r) for r in c.execute("SELECT substr(ts,1,13)||':00Z' hour,count(*) total,sum(status>=400) errors,round(avg(duration_ms),1) avg_ms FROM logs"+where+" GROUP BY hour ORDER BY hour DESC LIMIT 168",args)]
    # Exact nearest-rank P95 per selected hour, null when no duration samples.
    p95={r['hour']:r['p95'] for r in c.execute("""WITH ranked AS (SELECT substr(ts,1,13)||':00Z' hour,duration_ms,row_number() OVER (PARTITION BY substr(ts,1,13) ORDER BY duration_ms) rn,count(*) OVER (PARTITION BY substr(ts,1,13)) n FROM logs"""+where+(" AND " if where else " WHERE ")+"""duration_ms IS NOT NULL) SELECT hour,duration_ms p95 FROM ranked WHERE rn=(95*n+99)/100 ORDER BY hour DESC LIMIT 168""",args)}
    for t in trend: t['p95_ms']=p95.get(t['hour']);t['error_pct']=round(t['errors']/t['total']*100,2)
    anomaly=[dict(r) for r in c.execute("SELECT endpoint,count(*) total,sum(status>=500) server_error,sum(status=429) rate_limit,sum(status>=400 AND status<500 AND status<>429) client_error,sum(duration_ms>=1000) slow FROM logs"+where+" GROUP BY endpoint HAVING server_error>0 OR rate_limit>0 OR client_error>0 OR slow>0 ORDER BY server_error DESC,rate_limit DESC,slow DESC,endpoint LIMIT 100",args)]
    rows=[dict(r) for r in c.execute('SELECT ts,method,endpoint,status,duration_ms,request_id,level FROM logs'+where+' ORDER BY ts DESC,id DESC LIMIT 200',args)]
    rejects=[dict(r) for r in c.execute('SELECT b.source,r.line,r.reason FROM rejects r JOIN batches b ON b.digest=r.batch ORDER BY b.source,r.line LIMIT 200')]
    batches=[dict(r) for r in c.execute('SELECT source,format,accepted,rejected FROM batches ORDER BY source LIMIT 100')]
    return {'summary':summary,'trend':trend,'anomalies':anomaly,'rows':rows,'rejects':rejects,'batches':batches}

COLS=('ts','method','endpoint','status','duration_ms','request_id','level')
def csv_output(c,q):
    where,args=filters(q)
    out=io.StringIO(newline='');w=csv.writer(out);w.writerow(COLS)
    # Neutralize formula-leading fields in spreadsheets.
    def safe(x): return "'"+x if isinstance(x,str) and x.startswith(('=','+','-','@','\t','\r')) else x
    for i,row in enumerate(c.execute('SELECT '+','.join(COLS)+' FROM logs'+where+' ORDER BY ts DESC,id DESC LIMIT 100001',args)):
        if i>=100000: raise ValueError('CSV 超過十萬列，請縮小範圍')
        w.writerow([safe(x) for x in row])
    return out.getvalue()

CSS="""
*{box-sizing:border-box}body{margin:0;background:#eef3f6;color:#172b36;font:15px system-ui,sans-serif}header{background:#112d38;color:#ebfbff;padding:32px max(20px,calc((100vw - 1120px)/2));border-bottom:5px solid #20c997}header p{color:#bcd4df}main{max-width:1160px;margin:24px auto;padding:0 20px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}article,section{background:white;border:1px solid #d3e0e5;border-radius:10px;padding:18px;margin:12px 0;box-shadow:0 4px 18px #143c4b09}article b{font-size:28px;display:block;color:#126458}small{color:#52707d}form{display:flex;gap:12px;flex-wrap:wrap;align-items:end}label{display:grid;gap:5px;color:#365463}input,button,a.button{font:inherit;border:1px solid #aabec8;border-radius:5px;padding:9px;background:#fff}button,a.button{background:#14695b;color:#fff;border:0;text-decoration:none;cursor:pointer}a{color:#076456}h2{font-size:19px;margin:0 0 12px}h1{margin:0}table{width:100%;border-collapse:collapse;white-space:nowrap;text-align:left}th,td{padding:9px;border-bottom:1px solid #e1e9ed}th{font-size:12px;color:#45656f}td{font-size:13px}.scroll{overflow:auto}.bar{display:inline-block;height:8px;background:#ca554b;border-radius:4px;min-width:2px}.empty{color:#667b83}
"""
def page(report,q):
    from urllib.parse import urlencode
    e=lambda x:html.escape('—' if x is None else str(x),quote=True)
    def table(rows,fields,links=False):
        if not rows:return '<p class="empty">沒有符合資料</p>'
        def cell(r,k):
            val=r.get(k)
            if links and k in ('request_id','endpoint') and val:
                href='/?'+urlencode({k:val})
                return '<a href="'+e(href)+'">'+e(val)+'</a>'
            if k=='error_pct':return e(val)+'% <span class="bar" style="width:'+e(max(2,min(100,val)))+'px"></span>'
            return e(val)
        return '<div class="scroll"><table><thead><tr>'+''.join('<th>'+e(label)+'</th>' for _,label in fields)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+cell(r,k)+'</td>' for k,_ in fields)+'</tr>' for r in rows)+'</tbody></table></div>'
    s=report['summary'];query=urlencode([(k,v[0]) for k,v in q.items() if k in ['start','end','status','endpoint','request_id'] and v[0]])
    controls=''.join('<label>'+e(label)+'<input type="'+kind+'" name="'+key+'" value="'+e(q.get(key,[''])[0])+'"></label>' for key,label,kind in [('start','起始日 UTC','date'),('end','截止日 UTC（不含）','date'),('status','狀態碼','text'),('endpoint','Endpoint（完整）','text'),('request_id','Request ID','text')])
    cards=[('請求數',s['total']),('4xx/5xx 錯誤率',str(s['error_pct'])+'%'),('5xx 伺服器錯誤',s['server_errors']),('平均延遲 ms',s['avg_ms']),('有延遲樣本',s['timed'])]
    sections=[('每小時趨勢（UTC，最近 168 個有資料時段）',report['trend'], [('hour','時段'),('total','請求數'),('errors','錯誤'),('error_pct','錯誤率'),('avg_ms','平均 ms'),('p95_ms','P95 ms')],False),('異常分類（前 100 endpoints）',report['anomalies'], [('endpoint','Endpoint'),('total','總數'),('server_error','5xx'),('rate_limit','429'),('client_error','其他 4xx'),('slow','≥1秒')],True),('事故明細（最近 200 筆）',report['rows'],[(k,k) for k in COLS],True),('匯入記錄（全域）',report['batches'],[(k,k) for k in ['source','format','accepted','rejected']],False),('拒收原因（全域前 200 筆）',report['rejects'],[(k,k) for k in ['source','line','reason']],False)]
    return '<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ops Log Analytics</title><style>'+CSS+'</style><header><small style="color:#75e7c4">LOCAL OPERATIONS / QA WORKBENCH</small><h1>維運日誌分析台</h1><p>以可追溯的請求紀錄定位服務事故，無外部服務依賴。</p></header><main><section><form>'+controls+'<button>查詢</button><a class="button" href="/csv?'+e(query)+'">下載 CSV</a><a href="/">清除</a></form></section><div class="grid">'+''.join('<article><small>'+e(k)+'</small><b>'+e(v)+'</b></article>' for k,v in cards)+'</div>'+''.join('<section><h2>'+e(title)+'</h2>'+table(rows,fields,links)+'</section>' for title,rows,fields,links in sections)+'<p><small>固定分類規則，不是 AI 異常偵測；Combined log 不含延遲與 request ID 時顯示 —。</small></p></main></html>'

def handler(db):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                u=urlsplit(self.path)
                if u.path not in ('/','/csv','/api/report'): return self.send_error(404)
                if len(u.query)>4096: raise ValueError('查詢過長')
                q=parse_qs(u.query,keep_blank_values=True,max_num_fields=10)
                with connect(db) as c:
                    if u.path=='/csv': body=csv_output(c,q);mime='text/csv; charset=utf-8'
                    else:
                        r=analyze(c,q);body=json.dumps(r,ensure_ascii=False) if u.path=='/api/report' else page(r,q);mime='application/json; charset=utf-8' if u.path=='/api/report' else 'text/html; charset=utf-8'
                data=body.encode('utf-8');self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
                if u.path=='/csv':self.send_header('Content-Disposition','attachment; filename="ops-report.csv"')
                self.end_headers();self.wfile.write(data)
            except ValueError as ex:self.send_error(400,'Invalid filters',str(ex))
            except sqlite3.Error:self.send_error(500,'Database unavailable')
        def log_message(self,*args): pass
    return Handler

def main():
    p=argparse.ArgumentParser(description='Offline Ops Log Analytics');p.add_argument('--db',default='ops.sqlite3');sub=p.add_subparsers(dest='command',required=True)
    ingestp=sub.add_parser('import');ingestp.add_argument('kind',choices=['access','app']);ingestp.add_argument('path')
    sub.add_parser('demo');serve=sub.add_parser('serve');serve.add_argument('--port',type=int,default=8080)
    args=p.parse_args()
    if args.command=='serve':
        with connect(args.db): pass
        with ThreadingHTTPServer(('127.0.0.1',args.port),handler(args.db)) as server:
            print(f'http://127.0.0.1:{server.server_port}',flush=True)
            try:server.serve_forever()
            except KeyboardInterrupt:pass
    else:
        with connect(args.db) as c:
            base=Path(__file__).resolve().parent/'samples'
            results=[ingest(c,args.path,args.kind)] if args.command=='import' else [ingest(c,base/'access.log','access'),ingest(c,base/'app.jsonl','app')]
            print(json.dumps(results,ensure_ascii=False,indent=2))
if __name__=='__main__': main()
