# Ops Log Analytics｜維運日誌分析台

面向 MIS、系統維運、QA、初階工程師求職作品。以本機服務日誌重建事故線索，不做即時網路監控或報修。只用 Python 3.11+ 標準函式庫、SQLite 與原生 HTML/CSS，無付費 API、資料庫服務或外部前端 CDN。

## 快速操作
```bash
python ops.py demo
python ops.py serve
```
開啟 http://127.0.0.1:8080 。示範是虛構紀錄，IP 使用文件專用網段，沒有真實帳戶、憑證或外部探測。

1. 看全站錯誤率、每小時延遲均值及 P95。
2. 在異常分類中點選 endpoint，篩選事故紀錄。
3. 點擊 request ID 追蹤同一 ID 的請求，或下載 CSV 交給同事。
4. 查看拒收列行號及原因，不將錯誤列混入指標。
5. 起訖日期採 UTC；截止日不含當日。

匯入自己授權的本機資料：
```bash
python ops.py --db analysis.sqlite3 import access samples/access.log
python ops.py --db analysis.sqlite3 import app samples/app.jsonl
python ops.py --db analysis.sqlite3 serve --port 8088
```

## 架構
```
Local log file → UTF-8/size/schema validation → SQLite transaction
                    ├→ accepted logs / indexed queries
                    └→ rejection line + reason
SQLite → parameterized filters → KPI, hourly P95, incident detail, CSV
                               → loopback HTTP server → responsive dashboard
```
- Combined access log：Apache/Nginx 標準常見格式，不支援自訂欄位、IPv6 以外 host 名稱、quoted escaped UA。統一轉 UTC；缺延遲、request ID 會保留 NULL。
- App JSONL：每列物件必須有 timestamp（ISO 8601 含時區）、level、method、path、status、duration_ms、request_id，拒絕多餘/缺少/重複鍵與非法數字。例：
```json
{"timestamp":"2026-12-29T02:04:00Z","level":"ERROR","method":"GET","path":"/api/orders","status":503,"duration_ms":1600,"request_id":"demo-003"}
```
- SHA-256 判斷同格式、同檔案內容重複匯入，原子交易；旋轉檔案或內容變動的新檔仍可能包含重複紀錄，需由操作者確認。
- 4xx/5xx 為 HTTP 錯誤；429、其他 4xx、5xx、≥1000ms 為固定事故分類，可重疊，非根因判定。P95 為每小時 nearest-rank，僅針對具延遲樣本。Combined 與 app 日誌可能重複描述同一事件，指標是紀錄數，不是唯一請求數。
- 查詢使用 SQLite 參數。CSV 防常見試算表公式注入。拒收資料不保存原始行、IP、UA、referrer 或 query，但路徑/ID 本身仍可能包含敏感資訊，真實資料須先去識別；無使用者登入/加密，僅 localhost、不可公開部署。
- 匯入每檔 20 MiB/10萬列/每列 16 KiB；畫面最多 168 小時、100 endpoint、200 明細，CSV 超過 10 萬列拒絕匯出。總資料庫沒有自動輪替；本工具為小型離線調查，不是企業 SIEM。

## Linux / SQL 面試實戰
```bash
grep -nE '" (5[0-9]{2}) ' samples/access.log
grep -n '"status": 503' samples/app.jsonl
```
可用 SQLite CLI（若已安裝）或 Python sqlite3 來執行：
```sql
SELECT endpoint, COUNT(*) AS failures
FROM logs WHERE status >= 500 GROUP BY endpoint ORDER BY failures DESC;
SELECT ts,status,duration_ms FROM logs WHERE request_id='demo-003' ORDER BY ts;
SELECT source,accepted,rejected FROM batches;
```
練習：解釋錯誤率分母、P95 vs 平均、為何缺失延遲不可當 0、為何 retries 可能重複出現。同一 request ID 不是業務交易的唯一保證。

## 測試
```bash
python -m unittest discover -s tests -v
```
包含嚴格解析／時區、去重、錯誤列、SQL 篩選及 HTTP 啟動入口（真 localhost、CSV／JSON／HTML）的整合測試。本機實測 4 項單元／HTTP 整合測試全部通過；另以 Playwright 真實 Chromium 確認手機寬度、狀態碼篩選、CSV 下載、Request ID 追蹤及零外部請求。

瀏覽器回歸（選用，不是執行依賴）：

```bash
python -m pip install playwright
python -m playwright install chromium
python tests/browser_smoke.py
```

GitHub Actions 設定 Windows/Linux 核心測試及 Chromium 瀏覽器檢查；遠端結果以 Actions 為準。
