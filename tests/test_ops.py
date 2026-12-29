import csv, io, json, subprocess, sys, tempfile, unittest
from pathlib import Path
from urllib.request import urlopen
from urllib.error import HTTPError
import ops

BASE=Path(__file__).resolve().parents[1]
class OpsTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.db=Path(self.temp.name)/'db.sqlite3';self.c=ops.connect(self.db)
 def tearDown(self):
  self.c.close();self.temp.cleanup()
 def demo(self):
  return [ops.ingest(self.c,BASE/'samples'/name,kind) for name,kind in [('access.log','access'),('app.jsonl','app')]]
 def test_parser_strict(self):
  self.assertEqual(ops.parse_access('192.0.2.1 - - [29/Dec/2026:10:00:01 +0800] "GET /health?token=notstored HTTP/1.1" 200 12 "-" "Test"')[:4],('2026-12-29T02:00:01.000Z','GET','/health',200))
  for s in ['{}','{"level":"INFO","level":"ERROR"}','{"duration_ms":NaN}']:
   with self.assertRaises(ValueError):ops.parse_app(s)
  with self.assertRaises(ValueError):ops.parse_access('arbitrary invalid line')
 def test_ingest_dedup_report(self):
  a,b=self.demo();self.assertEqual((a['accepted'],a['rejected'],b['accepted'],b['rejected']),(5,1,36,1));self.assertTrue(all(x['duplicate'] for x in self.demo()))
  r=ops.analyze(self.c,{});self.assertEqual(r['summary']['total'],41);self.assertEqual(r['summary']['errors'],12);self.assertEqual(r['summary']['timed'],36);self.assertEqual(r['trend'][0]['p95_ms'],2140)
  self.assertEqual(len(r['rejects']),2);self.assertTrue(all('line' in x and 'reason' in x for x in r['rejects']))
 def test_filter_and_csv(self):
  self.demo();r=ops.analyze(self.c,{'request_id':['demo-003']});self.assertEqual(r['summary']['total'],1);self.assertEqual(r['rows'][0]['status'],503)
  self.assertEqual(ops.analyze(self.c,{'start':['2026-12-29'],'end':['2026-12-30'],'status':['503']})['summary']['total'],3)
  self.assertEqual(ops.analyze(self.c,{'endpoint':["/x' OR 1=1 --".replace(' ','%20')]})['summary']['total'],0)
  rows=list(csv.DictReader(io.StringIO(ops.csv_output(self.c,{'status':['503']}))));self.assertEqual(len(rows),3)
  with self.assertRaises(ValueError):ops.filters({'status':['503','200']})
 def test_server_entrypoint(self):
  self.demo()
  proc=subprocess.Popen([sys.executable,str(BASE/'ops.py'),'--db',str(self.db),'serve','--port','0'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  try:
   url=proc.stdout.readline().strip();self.assertTrue(url.startswith('http://127.0.0.1:'))
   with urlopen(url,timeout=5) as r:self.assertIn('維運日誌分析台',r.read().decode())
   with urlopen(url+'/api/report?request_id=demo-003',timeout=5) as r:self.assertEqual(json.load(r)['summary']['total'],1)
   with urlopen(url+'/csv?status=503',timeout=5) as r:self.assertIn('attachment',r.headers['Content-Disposition']);self.assertEqual(len(r.read().decode().splitlines()),4)
   with self.assertRaises(HTTPError) as err:urlopen(url+'/?status=wrong',timeout=5)
   self.assertEqual(err.exception.code,400)
  finally:proc.terminate();proc.communicate(timeout=5)
if __name__=='__main__': unittest.main()
