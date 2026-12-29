"""Optional real Chromium browser checks for the local report UI."""
import os, subprocess, sys, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    db=Path(tmp)/'test.sqlite3'
    subprocess.run([sys.executable,str(ROOT/'ops.py'),'--db',str(db),'demo'],check=True,stdout=subprocess.DEVNULL)
    proc=subprocess.Popen([sys.executable,str(ROOT/'ops.py'),'--db',str(db),'serve','--port','0'],stdout=subprocess.PIPE,text=True)
    try:
        url=proc.stdout.readline().strip()
        assert url.startswith('http://127.0.0.1:')
        args={'args':['--no-sandbox']}
        if os.environ.get('CHROMIUM_PATH'):
            args['executable_path']=os.environ['CHROMIUM_PATH']
        browser=pw.chromium.launch(**args)
        page=browser.new_page(viewport={'width':390,'height':844},accept_downloads=True)
        errors=[];outside=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.route('**/*',lambda route: route.continue_() if route.request.url.startswith(url+'/') else (outside.append(route.request.url),route.abort()))
        page.goto(url+'/')
        expect(page.get_by_role('heading',name='維運日誌分析台')).to_be_visible()
        expect(page.locator('.grid article').first).to_contain_text('41')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.get_by_label('狀態碼').fill('503')
        page.get_by_role('button',name='查詢').click()
        expect(page.get_by_label('狀態碼')).to_have_value('503')
        section=page.locator('section').filter(has=page.get_by_role('heading',name='事故明細（最近 200 筆）'))
        rows=section.locator('tbody tr')
        assert rows.count()>0 and all(row.locator('td').nth(3).inner_text()=='503' for row in rows.all())
        with page.expect_download() as download:
            page.get_by_role('link',name='下載 CSV').click()
        import csv
        with open(download.value.path(),encoding='utf8',newline='') as stream:
            data=list(csv.DictReader(stream))
        assert data and all(r['status']=='503' for r in data)
        page.get_by_role('link',name='清除').click()
        expect(page.locator('.grid article').first).to_contain_text('41')
        link=page.get_by_role('link',name='demo-003',exact=True).first
        expect(link).to_be_visible();link.click()
        expect(page.get_by_label('Request ID')).to_have_value('demo-003')
        assert not errors and not outside
        browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
print('PASS Chromium mobile report, status filter, CSV, request-id drill-down, local-only requests')
