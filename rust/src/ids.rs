//! Identifier decoding (Snowflake, ULID, UUID, UUIDv7) for mihou (台灣獼猴).

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamError(pub String);

pub type Result<T> = std::result::Result<T, ParamError>;

/// Format Unix epoch milliseconds (>= 0) as ISO-8601 UTC string: YYYY-MM-DDTHH:MM:SS.mmmZ.
/// Pure integer arithmetic (Howard Hinnant's civil_from_days), matching PostgreSQL UTC output.
pub fn format_utc_ms(ms: i64) -> String {
    let total_secs = ms / 1000;
    let millis = ms % 1000;
    let days = total_secs / 86_400;
    let rem_secs = total_secs % 86_400;
    let hour = rem_secs / 3600;
    let minute = (rem_secs % 3600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant's civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    )
}

/// Twitter Snowflake default epoch: 2010-11-04T01:42:54.657Z
#[cfg(test)]
pub const TWITTER_EPOCH_MS: i64 = 1_288_834_974_657;

/// Decode a 64-bit Snowflake ID using Twitter layout:
/// 1 sign bit (0) | 41 bits delta_ms | 5 bits datacenter_id | 5 bits worker_id | 12 bits sequence.
/// Rejects negative id or negative epoch_ms with SQLSTATE 22023.
pub fn snowflake_decode(id: i64, epoch_ms: i64) -> Result<Value> {
    if id < 0 {
        return Err(ParamError(format!(
            "snowflake id must be non-negative, got {id}"
        )));
    }
    if epoch_ms < 0 {
        return Err(ParamError(format!(
            "snowflake epoch_ms must be non-negative, got {epoch_ms}"
        )));
    }

    let delta_ms = id >> 22;
    let datacenter_id = (id >> 17) & 0x1F;
    let worker_id = (id >> 12) & 0x1F;
    let machine_id = (id >> 12) & 0x3FF;
    let sequence = id & 0xFFF;

    let timestamp_ms = epoch_ms
        .checked_add(delta_ms)
        .ok_or_else(|| ParamError("snowflake timestamp_ms overflow".to_string()))?;

    let timestamp = format_utc_ms(timestamp_ms);

    Ok(json!({
        "id": id,
        "epoch_ms": epoch_ms,
        "timestamp_ms": timestamp_ms,
        "timestamp": timestamp,
        "datacenter_id": datacenter_id,
        "worker_id": worker_id,
        "machine_id": machine_id,
        "sequence": sequence,
    }))
}

fn crockford_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'J'..=b'K' => Some(b - b'J' + 18),
        b'M'..=b'N' => Some(b - b'M' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        _ => None,
    }
}

pub fn ulid_decode(ulid: &str) -> Value {
    let trimmed = ulid.trim();
    if trimmed.len() != 26 {
        return json!({
            "valid": false,
            "normalized": Value::Null,
            "timestamp_ms": Value::Null,
            "timestamp": Value::Null,
            "randomness_hex": Value::Null,
            "reason": "invalid_length",
        });
    }

    let upper = trimmed.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut vals = [0u8; 26];
    for (i, &b) in bytes.iter().enumerate() {
        match crockford_val(b) {
            Some(v) => vals[i] = v,
            None => {
                return json!({
                    "valid": false,
                    "normalized": Value::Null,
                    "timestamp_ms": Value::Null,
                    "timestamp": Value::Null,
                    "randomness_hex": Value::Null,
                    "reason": "invalid_character",
                });
            }
        }
    }

    // First char must be 0..=7 so total 130 bits fits in 128 bits
    if vals[0] > 7 {
        return json!({
            "valid": false,
            "normalized": Value::Null,
            "timestamp_ms": Value::Null,
            "timestamp": Value::Null,
            "randomness_hex": Value::Null,
            "reason": "overflow_first_char",
        });
    }

    // First 10 chars -> 48-bit timestamp_ms
    let mut timestamp_ms: i64 = 0;
    for &v in &vals[0..10] {
        timestamp_ms = (timestamp_ms << 5) | (v as i64);
    }

    // Last 16 chars -> 80-bit randomness (10 bytes = 20 hex chars)
    let mut rand_val: u128 = 0;
    for &v in &vals[10..26] {
        rand_val = (rand_val << 5) | (v as u128);
    }
    let randomness_hex = format!("{rand_val:020x}");
    let timestamp = format_utc_ms(timestamp_ms);

    json!({
        "valid": true,
        "normalized": upper,
        "timestamp_ms": timestamp_ms,
        "timestamp": timestamp,
        "randomness_hex": randomness_hex,
        "reason": Value::Null,
    })
}

pub fn uuid_version(bytes: &[u8; 16]) -> i32 {
    (bytes[6] >> 4) as i32
}

pub fn uuidv7_decode(bytes: &[u8; 16]) -> Value {
    let version = uuid_version(bytes);
    let variant_rfc = (bytes[8] & 0xC0) == 0x80;

    if version != 7 {
        return json!({
            "valid": false,
            "version": version,
            "timestamp_ms": Value::Null,
            "timestamp": Value::Null,
            "reason": "not_version_7",
        });
    }
    if !variant_rfc {
        return json!({
            "valid": false,
            "version": version,
            "timestamp_ms": Value::Null,
            "timestamp": Value::Null,
            "reason": "invalid_variant",
        });
    }

    let timestamp_ms: i64 = ((bytes[0] as i64) << 40)
        | ((bytes[1] as i64) << 32)
        | ((bytes[2] as i64) << 24)
        | ((bytes[3] as i64) << 16)
        | ((bytes[4] as i64) << 8)
        | (bytes[5] as i64);

    let timestamp = format_utc_ms(timestamp_ms);

    json!({
        "valid": true,
        "version": 7,
        "timestamp_ms": timestamp_ms,
        "timestamp": timestamp,
        "reason": Value::Null,
    })
}

fn parse_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex_str: String = if s.len() == 36 {
        let b = s.as_bytes();
        if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
            return None;
        }
        s.chars().filter(|&c| c != '-').collect()
    } else if s.len() == 32 {
        s.to_string()
    } else {
        return None;
    };

    if hex_str.len() != 32 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Deterministic identifier classification:
/// Precedence:
/// 1. uuidv7 (valid 36-char hyphenated or 32-char hex UUID with version == 7 and RFC variant 10xx)
/// 2. uuid   (any other valid 36-char hyphenated or 32-char hex UUID)
/// 3. ulid   (valid 26-char Crockford Base32 ULID with first char 0..=7)
/// 4. snowflake (15..=19 ASCII decimal digits, non-negative i64)
/// 5. unknown
pub fn id_type(val: &str) -> &'static str {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return "unknown";
    }

    if let Some(bytes) = parse_uuid_bytes(trimmed) {
        if uuid_version(&bytes) == 7 && (bytes[8] & 0xC0) == 0x80 {
            return "uuidv7";
        }
        return "uuid";
    }

    if trimmed.len() == 26 {
        let upper = trimmed.to_ascii_uppercase();
        let b = upper.as_bytes();
        if let Some(first) = crockford_val(b[0]) {
            if first <= 7 && b.iter().all(|&c| crockford_val(c).is_some()) {
                return "ulid";
            }
        }
    }

    if (15..=19).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.parse::<i64>().is_ok()
    {
        return "snowflake";
    }

    "unknown"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_utc_ms() {
        assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc_ms(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
        assert_eq!(format_utc_ms(1_469_918_176_385), "2016-07-30T22:36:16.385Z");
        // Leap year 2024-02-29
        assert_eq!(format_utc_ms(1_709_164_800_123), "2024-02-29T00:00:00.123Z");
    }

    #[test]
    fn test_snowflake_decode() {
        // Construct known Twitter snowflake: delta = 1000ms, dc = 3, worker = 5, seq = 42
        let id: i64 = (1000 << 22) | (3 << 17) | (5 << 12) | 42;
        let v = snowflake_decode(id, TWITTER_EPOCH_MS).unwrap();
        assert_eq!(v["timestamp_ms"], TWITTER_EPOCH_MS + 1000);
        assert_eq!(v["datacenter_id"], 3);
        assert_eq!(v["worker_id"], 5);
        assert_eq!(v["machine_id"], (3 << 5) | 5);
        assert_eq!(v["sequence"], 42);

        // Negative id -> error
        assert!(snowflake_decode(-1, TWITTER_EPOCH_MS).is_err());
        // Negative epoch -> error
        assert!(snowflake_decode(id, -1).is_err());
    }

    #[test]
    fn test_ulid_decode() {
        let v = ulid_decode("01arz3ndektsv4rrffq69g5fav");
        assert_eq!(v["valid"], true);
        assert_eq!(v["normalized"], "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(v["timestamp_ms"], 1_469_922_850_259i64);
        assert_eq!(v["timestamp"], "2016-07-30T23:54:10.259Z");
        assert_eq!(v["randomness_hex"], "d6764c61efb99302bd5b");

        assert_eq!(ulid_decode("80000000000000000000000000")["reason"], "overflow_first_char");
        assert_eq!(ulid_decode("01ARZ3NDEKTSV4RRFFQ69G5FAI")["reason"], "invalid_character");
        assert_eq!(ulid_decode("short")["reason"], "invalid_length");
    }

    #[test]
    fn test_uuid_and_id_type() {
        // RFC 9562 Appendix A.6 UUIDv7 example: 017f22e2-79b0-7cc3-98c4-dc0c0c07398f
        let bytes = parse_uuid_bytes("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").unwrap();
        assert_eq!(uuid_version(&bytes), 7);
        let d = uuidv7_decode(&bytes);
        assert_eq!(d["valid"], true);
        assert_eq!(d["timestamp_ms"], 1_645_557_742_000i64);
        assert_eq!(d["timestamp"], "2022-02-22T19:22:22.000Z");

        assert_eq!(id_type("017f22e2-79b0-7cc3-98c4-dc0c0c07398f"), "uuidv7");
        assert_eq!(id_type("550e8400-e29b-41d4-a716-446655440000"), "uuid");
        assert_eq!(id_type("01ARZ3NDEKTSV4RRFFQ69G5FAV"), "ulid");
        assert_eq!(id_type("175928847299117063"), "snowflake");
        assert_eq!(id_type("12345"), "unknown");
        assert_eq!(id_type("hello-world"), "unknown");
    }
}
