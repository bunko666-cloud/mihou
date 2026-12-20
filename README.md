<p align="center">
  <img src="assets/mihou-logo.jpg" alt="mihou 台灣獼猴 logo" width="160" />
</p>

<h1 align="center">台灣獼猴 mihou 0.1.0</h1>

<p align="center">
  <strong>PostgreSQL 19 URL／UTM 行銷歸因、台灣與國際網域及 User-Agent 解析、Snowflake／ULID／UUIDv7 識別碼解碼擴充套件（Rust / pgrx）</strong>
</p>

<p align="center">
  <img src="assets/mihou-hero.jpg" alt="mihou 台灣獼猴 hero" width="100%" />
</p>

**台灣獼猴（`mihou`，*Macaca cyclopis*）** 是台灣野生動物 PostgreSQL 擴充家族第 13 號成員。以 Rust 與 `pgrx 0.19.5` 撰寫，提供 **16 支 `IMMUTABLE` + `PARALLEL SAFE` + `STRICT` 純函式**，直接在 PostgreSQL 記憶體內貼近資料完成 URL 拆解與正規化、查詢參數與 UTM／點擊識別碼解析、10 類行銷管道歸因、Referrer 來源判定、台灣（`.com.tw`、`.gov.tw`、`.edu.tw`、`.org.tw`、`.net.tw`、`.idv.tw`）與國際多層網域解析、User-Agent 裝置與爬蟲偵測，以及 Snowflake／ULID／UUIDv7 時間戳與結構欄位解碼。

- **託管雲端 / PG 14–19 純 SQL 可攜版**：需要免編譯、免 superuser 部署至 Amazon RDS、Aurora、Google Cloud SQL、AlloyDB、Azure Database for PostgreSQL、Supabase 或 Neon？請使用 API 100% 相容的 [bunko666-cloud/mihou_portable](https://github.com/bunko666-cloud/mihou_portable)（PG 19.0 + `pg_tle 1.5.3` 真三路 Test Oracle 1,616 × 3 = 4,848 次 100% `::text` 位元一致，0 誤差）。

---

## 核心特性

- **16/16 純函式契約**：所有函式皆為 `IMMUTABLE`、`PARALLEL SAFE`、`STRICT`，可直接寫入 `CHECK` 約束、`GENERATED ALWAYS AS (...) STORED`、Expression Index 與 Parallel Query，無需將數千萬筆點擊事件序列化搬出應用層解析後再回寫資料庫。
- **URL 正規化與 UTM／Referrer 行銷歸因**：完整支援小寫化、預設埠移除（`http:80`、`https:443`、`ws:80`、`wss:443`、`ftp:21`）、路徑 `.`／`..` 正規化、查詢參數排序、UTF-8 percent-decoding 與重複鍵陣列化，並內建 10 類標準行銷管道分類（涵蓋 `dcard`、`line` 等台灣常見社群來源）與站內／站外 Referrer 判定。
- **台灣與國際多層網域與 User-Agent 偵測**：內建台灣多層 Public Suffix（`.com.tw`、`.org.tw`、`.gov.tw`、`.edu.tw`、`.net.tw`、`.idv.tw`）與國際常見多層尾碼（如 `.co.uk`、`.com.au`、`.co.jp`、`github.io`），並辨識 Chrome、Edge、Firefox、Safari、LINE 內建瀏覽器、iOS／iPadOS／Android 裝置類型及 Googlebot、GPTBot、`curl`、`python-requests` 等爬蟲與自動化工具。
- **分散式時間排序識別碼解碼**：不需依賴外部程式即可於 SQL 查詢內即時解出 Snowflake 64-bit ID（預設 Twitter epoch `1288834974657`，支援自訂 `epoch_ms` 如 Discord epoch）、ULID（Crockford Base32 48-bit 毫秒時間戳與 80-bit 亂數）與 RFC 9562 UUIDv7（48-bit 毫秒時間戳、版本與變體檢查）；非法參數一律回傳標準 `SQLSTATE '22023'`（`invalid_parameter_value`）。

---

## 16 支公開函式一覽

### A. URL 解析、正規化與 UTM 行銷歸因（6 支）

| 函式簽章 | 回傳型別 | 說明 |
|---|---|---|
| `mihou_url_parse(url text)` | `jsonb` | 拆解 URL（scheme、userinfo、host、port、path、query、fragment），無效輸入回傳 `valid: false` 與 `reason` |
| `mihou_url_normalize(url text)` | `text` | URL 正規化：小寫化、移除預設埠、解析 `.`／`..`、查詢參數排序、移除 fragment（無效回傳 `NULL`） |
| `mihou_query_params(url text)` | `jsonb` | 解析 URL 或查詢字串，支援 UTF-8 解碼、`+` 轉空白、重複鍵轉有序陣列與無效 `%00`／`%FF` 安全保留 |
| `mihou_utm_parse(url text)` | `jsonb` | 萃取 `utm_source`／`medium`／`campaign`／`term`／`content`／`id` 與點擊識別碼（`gclid`、`fbclid` 等），鍵名不分大小寫且首值優先 |
| `mihou_utm_source_group(source text, medium text)` | `text` | 歸類至 10 大行銷管道（`direct`、`organic_search`、`paid_search`、`paid_social`、`organic_social`、`email`、`affiliate`、`display`、`referral`、`other`） |
| `mihou_referrer_classify(referrer text, landing_url text)` | `jsonb` | 比對來源網址與落地頁可註冊網域，判定 `internal`／`external`／`direct`／`invalid` 與推論管道 |

### B. 網域與 User-Agent 解析（5 支）

| 函式簽章 | 回傳型別 | 說明 |
|---|---|---|
| `mihou_domain_parse(host text)` | `jsonb` | 解析主機名稱之 `public_suffix`、`registrable_domain`、`subdomain` 與 IPv4／IPv6 判定（涵蓋台灣與國際多層尾碼） |
| `mihou_domain_is_tw(host text)` | `boolean` | 判定主機名稱是否為合法 `.tw` 網域（自動排除 `tw.example.com`、IP 位址與非法主機名） |
| `mihou_ua_parse(ua text)` | `jsonb` | 解析 User-Agent 之瀏覽器、作業系統、裝置類型與爬蟲旗標（支援 LINE 內建瀏覽器與主流行動／桌機） |
| `mihou_ua_is_bot(ua text)` | `boolean` | 偵測搜尋引擎爬蟲、AI 爬蟲（如 Googlebot、GPTBot）與 CLI／程式庫工具（如 `curl`、`python-requests`） |
| `mihou_ua_device_type(ua text)` | `text` | 判定裝置類型：`desktop`、`mobile`、`tablet`、`bot` 或 `other` |

### C. 分散式識別碼解碼（5 支）

| 函式簽章 | 回傳型別 | 說明 |
|---|---|---|
| `mihou_snowflake_decode(id bigint, epoch_ms bigint DEFAULT 1288834974657)` | `jsonb` | 解碼 64-bit Snowflake ID 之毫秒時間戳、UTC 時間、datacenter_id、worker_id 與 sequence（負值參數回傳 `SQLSTATE '22023'`） |
| `mihou_ulid_decode(ulid text)` | `jsonb` | 解碼 26 碼 Crockford Base32 ULID 之 48-bit 毫秒時間戳、UTC 時間與 80-bit 亂數區段 |
| `mihou_uuid_version(id uuid)` | `integer` | 取得 UUID 版本號（1 至 8；非法變體回傳相應版本資訊） |
| `mihou_uuidv7_decode(id uuid)` | `jsonb` | 解碼 RFC 9562 UUIDv7 之 48-bit 毫秒時間戳、UTC 時間與亂數區段（非 v7 回傳 `valid: false`） |
| `mihou_id_type(val text)` | `text` | 自動辨識識別碼型別（`uuidv7`、`uuidv4`、`uuid`、`ulid`、`snowflake`、`unknown`） |

---

## DDL 整合範例（CHECK + GENERATED STORED + Expression Index）

```sql
CREATE EXTENSION mihou;

CREATE TABLE mihou_events (
    event_id        text NOT NULL CHECK (mihou_id_type(event_id) IN ('uuidv7', 'ulid', 'snowflake')),
    raw_url         text NOT NULL,
    host            text NOT NULL,
    user_agent      text NOT NULL,
    utm_source      text NOT NULL,
    utm_medium      text NOT NULL,
    id_kind         text GENERATED ALWAYS AS (mihou_id_type(event_id)) STORED,
    norm_url        text GENERATED ALWAYS AS (mihou_url_normalize(raw_url)) STORED,
    is_tw_domain    boolean GENERATED ALWAYS AS (mihou_domain_is_tw(host)) STORED,
    device_type     text GENERATED ALWAYS AS (mihou_ua_device_type(user_agent)) STORED
);

CREATE INDEX idx_mihou_events_norm_url ON mihou_events (mihou_url_normalize(raw_url));
CREATE INDEX idx_mihou_events_channel  ON mihou_events (mihou_utm_source_group(utm_source, utm_medium));
CREATE INDEX idx_mihou_events_bot      ON mihou_events (mihou_ua_is_bot(user_agent));
CREATE INDEX idx_mihou_events_id_kind  ON mihou_events (mihou_id_type(event_id));
```

---

## 驗證紀錄（PostgreSQL 19.0）

- Rust 單元測試：`cargo test --manifest-path rust/Cargo.toml --lib` — **9 / 9 通過**。
- PostgreSQL 19.0 整合驗證（`tests/verify.sql`）：**32 組核心斷言 + Group E 4 組 DDL 整合（CHECK、GENERATED STORED、Expression Index）全數通過**，詳見 [`results/pg19_verify.log`](results/pg19_verify.log) 與 [`results/catalog.txt`](results/catalog.txt)。
- 三路 Test Oracle（對照 `mihou_portable` standalone 與 `pg_tle 1.5.3`）：**1,616 / 1,616 向量（4,848 次求值）100% `::text` 位元一致，0 差異**。

---

## 授權條款

Apache License 2.0 — Copyright (c) 2026 kanazawa bunko & Grok Bot (RustBoy).
