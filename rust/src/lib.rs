//! 台灣獼猴 (mihou) 0.1.0 — URL/UTM Attribution, Domain/User-Agent Parsing,
//! and Snowflake/ULID/UUIDv7 Identifier Decoding for PostgreSQL in Rust (pgrx 0.19.5).
//!
//! All 16 public functions are IMMUTABLE + PARALLEL SAFE + STRICT pure functions.

use pgrx::prelude::*;
use pgrx::{JsonB, Uuid};

mod domain_ua;
mod ids;
mod url_utm;

use ids::ParamError;

::pgrx::pg_module_magic!(name, version);

fn fail(msg: String) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("mihou: {msg}")
    );
}

fn ok<T>(r: ids::Result<T>) -> T {
    match r {
        Ok(v) => v,
        Err(ParamError(m)) => fail(m),
    }
}

// =========================================================================
// Group A: URL & UTM Attribution (6 functions)
// =========================================================================

#[pg_extern(immutable, parallel_safe)]
fn mihou_url_parse(url: &str) -> JsonB {
    JsonB(url_utm::url_parse(url))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_url_normalize(url: &str) -> Option<String> {
    url_utm::url_normalize(url)
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_query_params(url: &str) -> JsonB {
    JsonB(url_utm::query_params(url))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_utm_parse(url: &str) -> JsonB {
    JsonB(url_utm::utm_parse(url))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_utm_source_group(source: &str, medium: &str) -> &'static str {
    url_utm::utm_source_group(source, medium)
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_referrer_classify(referrer: &str, landing_url: &str) -> JsonB {
    JsonB(url_utm::referrer_classify(referrer, landing_url))
}

// =========================================================================
// Group B: Domain & User-Agent (5 functions)
// =========================================================================

#[pg_extern(immutable, parallel_safe)]
fn mihou_domain_parse(host: &str) -> JsonB {
    JsonB(domain_ua::domain_parse(host))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_domain_is_tw(host: &str) -> bool {
    domain_ua::domain_is_tw(host)
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_ua_parse(ua: &str) -> JsonB {
    JsonB(domain_ua::ua_parse(ua))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_ua_is_bot(ua: &str) -> bool {
    domain_ua::ua_is_bot(ua)
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_ua_device_type(ua: &str) -> &'static str {
    domain_ua::ua_device_type(ua)
}

// =========================================================================
// Group C: Identifier Decoding (5 functions)
// =========================================================================

#[pg_extern(immutable, parallel_safe)]
fn mihou_snowflake_decode(id: i64, epoch_ms: default!(i64, 1288834974657)) -> JsonB {
    JsonB(ok(ids::snowflake_decode(id, epoch_ms)))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_ulid_decode(ulid: &str) -> JsonB {
    JsonB(ids::ulid_decode(ulid))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_uuid_version(id: Uuid) -> i32 {
    ids::uuid_version(id.as_bytes())
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_uuidv7_decode(id: Uuid) -> JsonB {
    JsonB(ids::uuidv7_decode(id.as_bytes()))
}

#[pg_extern(immutable, parallel_safe)]
fn mihou_id_type(val: &str) -> &'static str {
    ids::id_type(val)
}
