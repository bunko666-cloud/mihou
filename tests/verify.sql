-- mihou (台灣獼猴) 0.1.0 — PostgreSQL 19.0 Verification Suite
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL statement_timeout = '60s';
SET LOCAL temp_file_limit = '256MB';

CREATE EXTENSION IF NOT EXISTS mihou;

DO $$
DECLARE
    v_cnt int;
    v_bad int;
    v_res jsonb;
    v_txt text;
    v_passed int := 0;
BEGIN
    -- =========================================================================
    -- 00. Catalog audit: 16/16 IMMUTABLE (i) + PARALLEL SAFE (s) + STRICT (t)
    -- =========================================================================
    SELECT count(*),
           count(*) FILTER (WHERE provolatile <> 'i' OR proparallel <> 's' OR NOT proisstrict)
      INTO v_cnt, v_bad
      FROM pg_proc
     WHERE proname LIKE 'mihou_%';

    IF v_cnt <> 16 OR v_bad <> 0 THEN
        RAISE EXCEPTION '00 Catalog audit failed: count=%, bad=%', v_cnt, v_bad;
    END IF;
    v_passed := v_passed + 1;

    -- =========================================================================
    -- Group A: URL & UTM Attribution (6 functions)
    -- =========================================================================

    -- A01. mihou_url_parse: full URL with userinfo, port, path, query, fragment
    v_res := mihou_url_parse('  HTTPS://alice:secret@Shop.Example.COM.TW:8443/items/123?b=2&a=1#details  ');
    IF (v_res->>'valid')::boolean IS NOT TRUE
       OR v_res->>'scheme' <> 'https'
       OR v_res->>'userinfo' <> 'alice:secret'
       OR v_res->>'host' <> 'shop.example.com.tw'
       OR (v_res->>'port')::int <> 8443
       OR v_res->>'path' <> '/items/123'
       OR v_res->>'query' <> 'b=2&a=1'
       OR v_res->>'fragment' <> 'details'
       OR v_res->'reason' <> 'null'::jsonb THEN
        RAISE EXCEPTION 'A01 mihou_url_parse full URL mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- A02. mihou_url_parse: IPv6 literal & minimal URL
    v_res := mihou_url_parse('http://[::1]:8080/health');
    IF (v_res->>'valid')::boolean IS NOT TRUE
       OR v_res->>'host' <> '[::1]'
       OR (v_res->>'port')::int <> 8080
       OR v_res->>'path' <> '/health' THEN
        RAISE EXCEPTION 'A02 mihou_url_parse IPv6 mismatch: %', v_res;
    END IF;
    v_res := mihou_url_parse('https://example.tw');
    IF (v_res->>'valid')::boolean IS NOT TRUE
       OR v_res->>'path' <> ''
       OR v_res->'port' <> 'null'::jsonb
       OR v_res->'query' <> 'null'::jsonb THEN
        RAISE EXCEPTION 'A02 mihou_url_parse minimal URL mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- A03. mihou_url_parse: invalid inputs return valid=false with reason (no error)
    IF (mihou_url_parse('')->>'reason') <> 'empty_url'
       OR (mihou_url_parse('   ')->>'reason') <> 'empty_url'
       OR (mihou_url_parse('example.com/no-scheme')->>'reason') <> 'missing_or_invalid_scheme'
       OR (mihou_url_parse('https://bad host.com/')->>'reason') <> 'invalid_characters'
       OR (mihou_url_parse('https:///no-host')->>'reason') <> 'empty_host'
       OR (mihou_url_parse('https://example.com:99999/')->>'reason') <> 'invalid_port'
       OR (mihou_url_parse('https://example.com:0/')->>'reason') <> 'invalid_port' THEN
        RAISE EXCEPTION 'A03 mihou_url_parse invalid cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- A04. mihou_url_normalize: lowercase, default port removal, dot segments, sorted query, drop fragment
    v_txt := mihou_url_normalize('HTTPS://Example.COM.TW.:443/a/b/../c/./%7e?z=9&a=2&a=1#frag');
    IF v_txt <> 'https://example.com.tw/a/c/~?a=1&a=2&z=9' THEN
        RAISE EXCEPTION 'A04 mihou_url_normalize mismatch: %', v_txt;
    END IF;
    IF mihou_url_normalize('http://example.com:80') <> 'http://example.com/'
       OR mihou_url_normalize('ws://example.com:80/s') <> 'ws://example.com/s'
       OR mihou_url_normalize('wss://example.com:443/s') <> 'wss://example.com/s'
       OR mihou_url_normalize('ftp://example.com:21/f') <> 'ftp://example.com/f'
       OR mihou_url_normalize('http://example.com:8080/p/%2f') <> 'http://example.com:8080/p/%2F'
       OR mihou_url_normalize('not-a-valid-url') IS NOT NULL THEN
        RAISE EXCEPTION 'A04 mihou_url_normalize secondary cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- A05. mihou_query_params: decoded UTF-8, '+' -> space, repeated keys as ordered array
    v_res := mihou_query_params('https://example.tw/search?tag=rust&tag=pg&tag=mihou&q=%E5%8F%B0%E7%81%A3+%E7%8D%BC%E7%8C%B4&flag&empty=#top');
    IF v_res->'tag' <> '["rust","pg","mihou"]'::jsonb
       OR v_res->>'q' <> '台灣 獼猴'
       OR v_res->>'flag' <> ''
       OR v_res->>'empty' <> '' THEN
        RAISE EXCEPTION 'A05 mihou_query_params mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- A06. mihou_query_params: raw query string, empty query, and invalid %00 / %FF safety
    IF mihou_query_params('?k1=v1&k2=v2') <> '{"k1":"v1","k2":"v2"}'::jsonb
       OR mihou_query_params('https://example.com/no-query') <> '{}'::jsonb
       OR mihou_query_params('a=%00&b=%FF') <> '{"a":"%00","b":"%FF"}'::jsonb THEN
        RAISE EXCEPTION 'A06 mihou_query_params edge cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- A07. mihou_utm_parse: full UTM + click IDs, case-insensitive keys, first value wins
    v_res := mihou_utm_parse(
        'https://shop.example.com.tw/p?UTM_SOURCE=Google&utm_medium=cpc&utm_campaign=spring_2026&utm_term=macaca&utm_content=hero_a&utm_source=ignored&gclid=GCL123&fbclid=FB999'
    );
    IF v_res->>'utm_source' <> 'Google'
       OR v_res->>'utm_medium' <> 'cpc'
       OR v_res->>'utm_campaign' <> 'spring_2026'
       OR v_res->>'utm_term' <> 'macaca'
       OR v_res->>'utm_content' <> 'hero_a'
       OR v_res->>'gclid' <> 'GCL123'
       OR v_res->>'fbclid' <> 'FB999'
       OR (v_res->>'has_utm')::boolean IS NOT TRUE
       OR (v_res->>'has_click_id')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'A07 mihou_utm_parse mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- A08. mihou_utm_parse: no UTM / empty values -> null & flags false
    v_res := mihou_utm_parse('https://example.com.tw/?utm_source=&page=2');
    IF v_res->'utm_source' <> 'null'::jsonb
       OR (v_res->>'has_utm')::boolean IS NOT FALSE
       OR (v_res->>'has_click_id')::boolean IS NOT FALSE THEN
        RAISE EXCEPTION 'A08 mihou_utm_parse empty mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- A09. mihou_utm_source_group: all 10 channel groups
    IF mihou_utm_source_group('', '') <> 'direct'
       OR mihou_utm_source_group('(direct)', '(none)') <> 'direct'
       OR mihou_utm_source_group('google', 'organic') <> 'organic_search'
       OR mihou_utm_source_group('google', 'cpc') <> 'paid_search'
       OR mihou_utm_source_group('facebook', 'cpc') <> 'paid_social'
       OR mihou_utm_source_group('dcard', 'social') <> 'organic_social'
       OR mihou_utm_source_group('line', '') <> 'organic_social'
       OR mihou_utm_source_group('mailchimp', 'newsletter') <> 'email'
       OR mihou_utm_source_group('partner_tw', 'affiliate') <> 'affiliate'
       OR mihou_utm_source_group('gdn', 'display') <> 'display'
       OR mihou_utm_source_group('technews.tw', 'referral') <> 'referral'
       OR mihou_utm_source_group('qr_poster', 'offline') <> 'other' THEN
        RAISE EXCEPTION 'A09 mihou_utm_source_group failed';
    END IF;
    v_passed := v_passed + 1;

    -- A10. mihou_referrer_classify: external search, social, email, referral
    v_res := mihou_referrer_classify('https://www.google.com.tw/search?q=mihou', 'https://shop.example.com.tw/p/1');
    IF v_res->>'referrer_host' <> 'www.google.com.tw'
       OR v_res->>'landing_domain' <> 'example.com.tw'
       OR v_res->>'channel_group' <> 'organic_search'
       OR v_res->>'relation' <> 'external'
       OR (v_res->>'is_internal')::boolean IS NOT FALSE THEN
        RAISE EXCEPTION 'A10 search referrer mismatch: %', v_res;
    END IF;
    IF (mihou_referrer_classify('https://www.dcard.tw/f/tech', 'https://shop.example.com.tw/')->>'channel_group') <> 'organic_social'
       OR (mihou_referrer_classify('https://mail.google.com/mail/u/0/', 'https://shop.example.com.tw/')->>'channel_group') <> 'email'
       OR (mihou_referrer_classify('https://ithome.com.tw/news/1', 'https://shop.example.com.tw/')->>'channel_group') <> 'referral' THEN
        RAISE EXCEPTION 'A10 external referrers mismatch';
    END IF;
    v_passed := v_passed + 1;

    -- A11. mihou_referrer_classify: internal sibling subdomain, direct, invalid
    v_res := mihou_referrer_classify('https://blog.example.com.tw/article', 'https://shop.example.com.tw/buy');
    IF v_res->>'channel_group' <> 'internal'
       OR v_res->>'relation' <> 'internal'
       OR (v_res->>'is_internal')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'A11 internal referrer mismatch: %', v_res;
    END IF;
    IF (mihou_referrer_classify('', 'https://shop.example.com.tw/')->>'channel_group') <> 'direct'
       OR (mihou_referrer_classify('not-a-url', 'https://shop.example.com.tw/')->>'relation') <> 'invalid' THEN
        RAISE EXCEPTION 'A11 direct/invalid referrer mismatch';
    END IF;
    v_passed := v_passed + 1;

    -- =========================================================================
    -- Group B: Domain & User-Agent (5 functions)
    -- =========================================================================

    -- B01. mihou_domain_parse: Taiwan multi-label suffixes (com/org/gov/edu/net/idv.tw)
    SELECT count(*) INTO v_cnt
      FROM unnest(ARRAY[
          'shop.acme.com.tw', 'www.civic.org.tw', 'data.moi.gov.tw',
          'csie.ntu.edu.tw', 'dns.hinet.net.tw', 'blog.chen.idv.tw'
      ]) AS h
     WHERE (mihou_domain_parse(h)->>'valid')::boolean IS TRUE
       AND mihou_domain_parse(h)->>'public_suffix' LIKE '%.tw'
       AND mihou_domain_parse(h)->>'subdomain' IS NOT NULL
       AND mihou_domain_parse(h)->>'registrable_domain' IS NOT NULL;
    IF v_cnt <> 6 THEN
        RAISE EXCEPTION 'B01 Taiwan multi-label suffixes failed: got %', v_cnt;
    END IF;
    v_passed := v_passed + 1;

    -- B02. mihou_domain_parse: global multi-label (co.uk, com.au, co.jp, github.io) & single TLD
    v_res := mihou_domain_parse('a.b.bbc.co.uk.');
    IF v_res->>'normalized_host' <> 'a.b.bbc.co.uk'
       OR v_res->>'subdomain' <> 'a.b'
       OR v_res->>'registrable_domain' <> 'bbc.co.uk'
       OR v_res->>'public_suffix' <> 'co.uk' THEN
        RAISE EXCEPTION 'B02 co.uk mismatch: %', v_res;
    END IF;
    IF (mihou_domain_parse('news.abc.com.au')->>'registrable_domain') <> 'abc.com.au'
       OR (mihou_domain_parse('bunko666-cloud.github.io')->>'public_suffix') <> 'github.io'
       OR (mihou_domain_parse('example.com')->>'registrable_domain') <> 'example.com'
       OR (mihou_domain_parse('example.com')->'subdomain') <> 'null'::jsonb THEN
        RAISE EXCEPTION 'B02 global domains mismatch';
    END IF;
    v_passed := v_passed + 1;

    -- B03. mihou_domain_parse: suffix-only, localhost, IPv4, IPv6, invalid
    IF (mihou_domain_parse('com.tw')->'registrable_domain') <> 'null'::jsonb
       OR (mihou_domain_parse('com.tw')->>'public_suffix') <> 'com.tw'
       OR (mihou_domain_parse('localhost')->>'valid')::boolean IS NOT TRUE
       OR (mihou_domain_parse('192.168.1.10')->>'is_ip')::boolean IS NOT TRUE
       OR (mihou_domain_parse('[2001:db8::1]')->>'is_ip')::boolean IS NOT TRUE
       OR (mihou_domain_parse('-invalid..host')->>'valid')::boolean IS NOT FALSE
       OR (mihou_domain_parse('')->>'reason') <> 'empty_host' THEN
        RAISE EXCEPTION 'B03 domain edge cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- B04. mihou_domain_is_tw
    IF NOT mihou_domain_is_tw('shop.example.com.tw')
       OR NOT mihou_domain_is_tw('NTU.EDU.TW.')
       OR NOT mihou_domain_is_tw('dcard.tw')
       OR mihou_domain_is_tw('example.com')
       OR mihou_domain_is_tw('tw.example.com')
       OR mihou_domain_is_tw('127.0.0.1')
       OR mihou_domain_is_tw('bad host.tw') THEN
        RAISE EXCEPTION 'B04 mihou_domain_is_tw failed';
    END IF;
    v_passed := v_passed + 1;

    -- B05. mihou_ua_parse: desktop browsers (Chrome macOS, Edge Windows, Firefox Linux)
    v_res := mihou_ua_parse('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36');
    IF v_res->>'browser' <> 'Chrome' OR v_res->>'browser_version' <> '131.0.0.0'
       OR v_res->>'os' <> 'macOS' OR v_res->>'os_version' <> '10.15.7'
       OR v_res->>'device_type' <> 'desktop' OR (v_res->>'is_bot')::boolean IS NOT FALSE THEN
        RAISE EXCEPTION 'B05 Chrome macOS mismatch: %', v_res;
    END IF;
    v_res := mihou_ua_parse('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.51');
    IF v_res->>'browser' <> 'Edge' OR v_res->>'os' <> 'Windows' OR v_res->>'os_version' <> '10' THEN
        RAISE EXCEPTION 'B05 Edge Windows mismatch: %', v_res;
    END IF;
    v_res := mihou_ua_parse('Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0');
    IF v_res->>'browser' <> 'Firefox' OR v_res->>'browser_version' <> '133.0' OR v_res->>'os' <> 'Linux' THEN
        RAISE EXCEPTION 'B05 Firefox Linux mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- B06. mihou_ua_parse: mobile & tablet (iOS Safari, iPadOS, Android mobile/tablet, LINE)
    v_res := mihou_ua_parse('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1');
    IF v_res->>'browser' <> 'Safari' OR v_res->>'os' <> 'iOS' OR v_res->>'os_version' <> '18.1' OR v_res->>'device_type' <> 'mobile' THEN
        RAISE EXCEPTION 'B06 iOS Safari mismatch: %', v_res;
    END IF;
    v_res := mihou_ua_parse('Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1');
    IF v_res->>'os' <> 'iPadOS' OR v_res->>'device_type' <> 'tablet' THEN
        RAISE EXCEPTION 'B06 iPadOS mismatch: %', v_res;
    END IF;
    v_res := mihou_ua_parse('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36 Line/14.18.0');
    IF v_res->>'browser' <> 'LINE' OR v_res->>'browser_version' <> '14.18.0' OR v_res->>'os' <> 'Android' OR v_res->>'device_type' <> 'mobile' THEN
        RAISE EXCEPTION 'B06 LINE Android mismatch: %', v_res;
    END IF;
    IF mihou_ua_device_type('Mozilla/5.0 (Linux; Android 14; SM-X910) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36') <> 'tablet' THEN
        RAISE EXCEPTION 'B06 Android tablet mismatch';
    END IF;
    v_passed := v_passed + 1;

    -- B07. mihou_ua_is_bot & mihou_ua_device_type (bots, CLI tools, unknown -> other)
    IF NOT mihou_ua_is_bot('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)')
       OR NOT mihou_ua_is_bot('Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)')
       OR NOT mihou_ua_is_bot('curl/8.5.0')
       OR NOT mihou_ua_is_bot('python-requests/2.32.3')
       OR mihou_ua_is_bot('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36') THEN
        RAISE EXCEPTION 'B07 mihou_ua_is_bot failed';
    END IF;
    IF mihou_ua_device_type('curl/8.5.0') <> 'bot'
       OR mihou_ua_device_type('CustomIoTClient/2.0') <> 'other' THEN
        RAISE EXCEPTION 'B07 mihou_ua_device_type failed';
    END IF;
    v_passed := v_passed + 1;

    -- =========================================================================
    -- Group C: Identifier Decoding (5 functions)
    -- =========================================================================

    -- C01. mihou_snowflake_decode: default Twitter epoch
    -- delta=1000ms, dc=3, worker=5, seq=42 -> (1000<<22)|(3<<17)|(5<<12)|42 = 4194717738
    v_res := mihou_snowflake_decode(4194717738);
    IF (v_res->>'epoch_ms')::bigint <> 1288834974657
       OR (v_res->>'timestamp_ms')::bigint <> 1288834975657
       OR v_res->>'timestamp' <> '2010-11-04T01:42:55.657Z'
       OR (v_res->>'datacenter_id')::int <> 3
       OR (v_res->>'worker_id')::int <> 5
       OR (v_res->>'machine_id')::int <> 101
       OR (v_res->>'sequence')::int <> 42 THEN
        RAISE EXCEPTION 'C01 mihou_snowflake_decode default epoch mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- C02. mihou_snowflake_decode: custom epoch (Discord 1420070400000) & id=0
    v_res := mihou_snowflake_decode(0, 1420070400000);
    IF (v_res->>'timestamp_ms')::bigint <> 1420070400000
       OR v_res->>'timestamp' <> '2015-01-01T00:00:00.000Z'
       OR (v_res->>'machine_id')::int <> 0
       OR (v_res->>'sequence')::int <> 0 THEN
        RAISE EXCEPTION 'C02 mihou_snowflake_decode custom epoch mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- C03. mihou_ulid_decode: valid case-insensitive ULID
    v_res := mihou_ulid_decode('  01arz3ndektsv4rrffq69g5fav  ');
    IF (v_res->>'valid')::boolean IS NOT TRUE
       OR v_res->>'normalized' <> '01ARZ3NDEKTSV4RRFFQ69G5FAV'
       OR (v_res->>'timestamp_ms')::bigint <> 1469922850259
       OR v_res->>'timestamp' <> '2016-07-30T23:54:10.259Z'
       OR v_res->>'randomness_hex' <> 'd6764c61efb99302bd5b'
       OR v_res->'reason' <> 'null'::jsonb THEN
        RAISE EXCEPTION 'C03 mihou_ulid_decode valid mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- C04. mihou_ulid_decode: invalid cases (length, excluded Crockford chars I/L/O/U, overflow first char)
    IF (mihou_ulid_decode('SHORT')->>'reason') <> 'invalid_length'
       OR (mihou_ulid_decode('01ARZ3NDEKTSV4RRFFQ69G5FAI')->>'reason') <> 'invalid_character'
       OR (mihou_ulid_decode('01ARZ3NDEKTSV4RRFFQ69G5FAL')->>'reason') <> 'invalid_character'
       OR (mihou_ulid_decode('01ARZ3NDEKTSV4RRFFQ69G5FAO')->>'reason') <> 'invalid_character'
       OR (mihou_ulid_decode('01ARZ3NDEKTSV4RRFFQ69G5FAU')->>'reason') <> 'invalid_character'
       OR (mihou_ulid_decode('80000000000000000000000000')->>'reason') <> 'overflow_first_char' THEN
        RAISE EXCEPTION 'C04 mihou_ulid_decode invalid cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- C05. mihou_uuid_version: v0 (nil), v1, v4, v7
    IF mihou_uuid_version('00000000-0000-0000-0000-000000000000'::uuid) <> 0
       OR mihou_uuid_version('6ba7b810-9dad-11d1-80b4-00c04fd430c8'::uuid) <> 1
       OR mihou_uuid_version('550e8400-e29b-41d4-a716-446655440000'::uuid) <> 4
       OR mihou_uuid_version('017f22e2-79b0-7cc3-98c4-dc0c0c07398f'::uuid) <> 7 THEN
        RAISE EXCEPTION 'C05 mihou_uuid_version failed';
    END IF;
    v_passed := v_passed + 1;

    -- C06. mihou_uuidv7_decode: RFC 9562 Appendix A.6 example + non-v7 + invalid variant
    v_res := mihou_uuidv7_decode('017f22e2-79b0-7cc3-98c4-dc0c0c07398f'::uuid);
    IF (v_res->>'valid')::boolean IS NOT TRUE
       OR (v_res->>'version')::int <> 7
       OR (v_res->>'timestamp_ms')::bigint <> 1645557742000
       OR v_res->>'timestamp' <> '2022-02-22T19:22:22.000Z'
       OR v_res->'reason' <> 'null'::jsonb THEN
        RAISE EXCEPTION 'C06 mihou_uuidv7_decode valid mismatch: %', v_res;
    END IF;
    v_res := mihou_uuidv7_decode('550e8400-e29b-41d4-a716-446655440000'::uuid);
    IF (v_res->>'valid')::boolean IS NOT FALSE OR (v_res->>'version')::int <> 4 OR v_res->>'reason' <> 'not_version_7' THEN
        RAISE EXCEPTION 'C06 mihou_uuidv7_decode non-v7 mismatch: %', v_res;
    END IF;
    v_res := mihou_uuidv7_decode('017f22e2-79b0-7cc3-00c4-dc0c0c07398f'::uuid);
    IF (v_res->>'valid')::boolean IS NOT FALSE OR v_res->>'reason' <> 'invalid_variant' THEN
        RAISE EXCEPTION 'C06 mihou_uuidv7_decode invalid variant mismatch: %', v_res;
    END IF;
    v_passed := v_passed + 1;

    -- C07. mihou_id_type: deterministic precedence across all 5 types
    IF mihou_id_type('017f22e2-79b0-7cc3-98c4-dc0c0c07398f') <> 'uuidv7'
       OR mihou_id_type('017f22e279b07cc398c4dc0c0c07398f') <> 'uuidv7'
       OR mihou_id_type('550e8400-e29b-41d4-a716-446655440000') <> 'uuid'
       OR mihou_id_type('01ARZ3NDEKTSV4RRFFQ69G5FAV') <> 'ulid'
       OR mihou_id_type('175928847299117063') <> 'snowflake'
       OR mihou_id_type('123456789012345') <> 'snowflake'
       OR mihou_id_type('12345678901234') <> 'unknown'
       OR mihou_id_type('9999999999999999999') <> 'unknown'
       OR mihou_id_type('') <> 'unknown'
       OR mihou_id_type('order-2026-0001') <> 'unknown' THEN
        RAISE EXCEPTION 'C07 mihou_id_type failed';
    END IF;
    v_passed := v_passed + 1;

    -- =========================================================================
    -- Group D: SQLSTATE '22023' Errors & STRICT NULL Checks
    -- =========================================================================

    -- D01. mihou_snowflake_decode negative id -> 22023
    BEGIN
        PERFORM mihou_snowflake_decode(-1);
        RAISE EXCEPTION 'D01 expected 22023';
    EXCEPTION WHEN SQLSTATE '22023' THEN
        v_passed := v_passed + 1;
    END;

    -- D02. mihou_snowflake_decode negative epoch_ms -> 22023
    BEGIN
        PERFORM mihou_snowflake_decode(100, -5);
        RAISE EXCEPTION 'D02 expected 22023';
    EXCEPTION WHEN SQLSTATE '22023' THEN
        v_passed := v_passed + 1;
    END;

    -- D03. STRICT NULL checks across all 16 functions
    IF mihou_url_parse(NULL) IS NOT NULL
       OR mihou_url_normalize(NULL) IS NOT NULL
       OR mihou_query_params(NULL) IS NOT NULL
       OR mihou_utm_parse(NULL) IS NOT NULL
       OR mihou_utm_source_group(NULL, 'cpc') IS NOT NULL
       OR mihou_utm_source_group('google', NULL) IS NOT NULL
       OR mihou_referrer_classify(NULL, 'https://example.com') IS NOT NULL
       OR mihou_referrer_classify('https://google.com', NULL) IS NOT NULL
       OR mihou_domain_parse(NULL) IS NOT NULL
       OR mihou_domain_is_tw(NULL) IS NOT NULL
       OR mihou_ua_parse(NULL) IS NOT NULL
       OR mihou_ua_is_bot(NULL) IS NOT NULL
       OR mihou_ua_device_type(NULL) IS NOT NULL
       OR mihou_snowflake_decode(NULL) IS NOT NULL
       OR mihou_snowflake_decode(100, NULL) IS NOT NULL
       OR mihou_ulid_decode(NULL) IS NOT NULL
       OR mihou_uuid_version(NULL) IS NOT NULL
       OR mihou_uuidv7_decode(NULL) IS NOT NULL
       OR mihou_id_type(NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'D03 STRICT NULL check failed';
    END IF;
    v_passed := v_passed + 1;

    -- D04. Timestamp consistency check vs PostgreSQL built-in to_timestamp (UTC)
    IF (mihou_uuidv7_decode('017f22e2-79b0-7cc3-98c4-dc0c0c07398f'::uuid)->>'timestamp')
       <> to_char(to_timestamp(1645557742000 / 1000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR (mihou_ulid_decode('01ARZ3NDEKTSV4RRFFQ69G5FAV')->>'timestamp')
       <> to_char(to_timestamp(1469922850259 / 1000.0) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') THEN
        RAISE EXCEPTION 'D04 UTC timestamp consistency mismatch';
    END IF;
    v_passed := v_passed + 1;

    -- D05. Additional URL dot-segment edge cases (RFC 3986)
    IF mihou_url_normalize('https://example.com/a/b/..') <> 'https://example.com/a/'
       OR mihou_url_normalize('https://example.com/a/b/.') <> 'https://example.com/a/b/'
       OR mihou_url_normalize('https://example.com/../../x/y') <> 'https://example.com/x/y' THEN
        RAISE EXCEPTION 'D05 RFC 3986 dot-segment edge cases failed';
    END IF;
    v_passed := v_passed + 1;

    -- D06. Additional UA edge cases (Opera, Samsung Internet, Facebook App, Instagram, ChromeOS)
    IF (mihou_ua_parse('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36 OPR/114.0.0.0')->>'browser') <> 'Opera'
       OR (mihou_ua_parse('Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36')->>'browser') <> 'Samsung Internet'
       OR (mihou_ua_parse('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 [FBAN/FBIOS;FBAV/480.0.0.1]')->>'browser') <> 'Facebook App'
       OR (mihou_ua_parse('Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36')->>'os') <> 'ChromeOS' THEN
        RAISE EXCEPTION 'D06 additional UA cases failed';
    END IF;
    v_passed := v_passed + 1;

    RAISE NOTICE 'DO_BLOCK_PASSED: % assertion suites passed', v_passed;
END $$;

-- =========================================================================
-- Group E: GENERATED ALWAYS AS (...) STORED & Expression Indexes (Suites 33-36)
-- =========================================================================

CREATE TEMP TABLE mihou_events (
    event_id        text NOT NULL,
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

INSERT INTO mihou_events (event_id, raw_url, host, user_agent, utm_source, utm_medium) VALUES
    ('017f22e2-79b0-7cc3-98c4-dc0c0c07398f', 'HTTPS://Shop.Example.COM.TW:443/p/1?b=2&a=1#top', 'Shop.Example.COM.TW', 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Version/18.1 Mobile/15E148 Safari/604.1', 'google', 'cpc'),
    ('01ARZ3NDEKTSV4RRFFQ69G5FAV', 'http://blog.ntu.edu.tw:80/a/../b', 'blog.ntu.edu.tw', 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'dcard', 'social'),
    ('175928847299117063', 'https://example.com/item?x=1', 'example.com', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36', '', '');

DO $$
DECLARE
    v_cnt int;
    v_ext_passed int := 0;
BEGIN
    -- E01. Verify GENERATED ALWAYS AS (...) STORED values
    SELECT count(*) INTO v_cnt
      FROM mihou_events
     WHERE (id_kind = 'uuidv7' AND norm_url = 'https://shop.example.com.tw/p/1?a=1&b=2' AND is_tw_domain IS TRUE AND device_type = 'mobile')
        OR (id_kind = 'ulid' AND norm_url = 'http://blog.ntu.edu.tw/b' AND is_tw_domain IS TRUE AND device_type = 'bot')
        OR (id_kind = 'snowflake' AND norm_url = 'https://example.com/item?x=1' AND is_tw_domain IS FALSE AND device_type = 'desktop');
    IF v_cnt <> 3 THEN
        RAISE EXCEPTION 'E01 GENERATED ALWAYS AS STORED check failed: got %', v_cnt;
    END IF;
    v_ext_passed := v_ext_passed + 1;

    -- E02. Verify Expression Index queries
    SELECT count(*) INTO v_cnt
      FROM mihou_events
     WHERE mihou_utm_source_group(utm_source, utm_medium) = 'paid_search';
    IF v_cnt <> 1 THEN
        RAISE EXCEPTION 'E02 expression index channel query failed: got %', v_cnt;
    END IF;
    v_ext_passed := v_ext_passed + 1;

    SELECT count(*) INTO v_cnt
      FROM mihou_events
     WHERE mihou_ua_is_bot(user_agent) IS TRUE;
    IF v_cnt <> 1 THEN
        RAISE EXCEPTION 'E02b expression index bot query failed: got %', v_cnt;
    END IF;
    v_ext_passed := v_ext_passed + 1;

    -- E03. Verify CHECK constraint with mihou_domain_is_tw & mihou_id_type
    CREATE TEMP TABLE mihou_tw_only (
        id text CHECK (mihou_id_type(id) IN ('uuidv7', 'ulid', 'snowflake')),
        host text CHECK (mihou_domain_is_tw(host))
    );
    INSERT INTO mihou_tw_only VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FAV', 'shop.example.com.tw');
    BEGIN
        INSERT INTO mihou_tw_only VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FAV', 'example.com');
        RAISE EXCEPTION 'E03 expected CHECK violation';
    EXCEPTION WHEN check_violation THEN
        v_ext_passed := v_ext_passed + 1;
    END;

    RAISE NOTICE 'GROUP_E_PASSED: % suites passed', v_ext_passed;
END $$;

ROLLBACK;
