use crate::emulator_memory::Bank;
use crate::java::JavaError;
use crate::json::{self, Value};
use crate::live_saved_list;
use crate::live_value;
use std::collections::HashSet;

pub const MAX: usize = 32 * 1024 * 1024;

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

pub fn decode_bytes(val: &Value, n: usize) -> Result<Vec<u8>, JavaError> {
    let arr = val
        .as_arr()
        .ok_or_else(|| io("Profile byte width does not match its type."))?;
    if arr.len() != n {
        return Err(io("Profile byte width does not match its type."));
    }
    let mut b = Vec::with_capacity(n);
    for item in arr {
        let v = item.as_i32().ok_or_else(|| io("Invalid profile byte."))?;
        if !(0..=255).contains(&v) {
            return Err(io("Invalid profile byte."));
        }
        b.push(v as u8);
    }
    Ok(b)
}

pub fn sanitize_filename(name: &str, now_ms: i64) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    format!("{out}-{now_ms}.dsprofile.json")
}

pub fn validate_capture_header(name: &str, entry_count: usize) -> Result<String, JavaError> {
    let trimmed = name.trim_matches(|c: char| c <= ' ');
    if trimmed.is_empty()
        || name.encode_utf16().count() > 64
        || entry_count > live_saved_list::LIMIT
    {
        return Err(io(&format!(
            "Use a profile name up to 64 characters and at most {} saved values.",
            live_saved_list::LIMIT
        )));
    }
    Ok(trimmed.to_owned())
}

// kept-in-java: meta, remember, list, read, save - SharedPreferences, DocumentsContract and atomic Android I/O.
pub struct Profile<'a> {
    pub name: &'a str,
    pub app: &'a str,
    pub pid: &'a str,
    pub token: &'a str,
    pub game_id: &'a str,
    pub game_title: &'a str,
    pub created: Option<i64>,
}

// java: bytes
fn bytes(data: &[u8]) -> Value {
    Value::Arr(data.iter().map(|v| Value::Num(v.to_string())).collect())
}

pub fn capture(
    meta: Profile<'_>,
    entries: &[live_saved_list::Entry],
    bank: Option<&Bank>,
) -> Result<String, JavaError> {
    let name = validate_capture_header(meta.name, entries.len())?;
    let mut root = vec![
        (
            "format".into(),
            Value::Str("RetroShark Saved Profile".into()),
        ),
        ("version".into(), Value::Num("1".into())),
        ("name".into(), Value::Str(name)),
        ("package".into(), Value::Str(meta.app.into())),
        ("pid".into(), Value::Str(meta.pid.into())),
        ("token".into(), Value::Str(meta.token.into())),
    ];
    if let Some(time) = meta.created {
        root.push(("created".into(), Value::Num(time.to_string())));
    }
    for (key, text) in [("gameId", meta.game_id), ("gameTitle", meta.game_title)] {
        if !text.is_empty() {
            root.push((key.into(), Value::Str(text.into())));
        }
    }
    if let Some(bank) = bank {
        root.push(("bankProfile".into(), Value::Str(bank.profile.clone())));
    }
    let mut rows = Vec::with_capacity(entries.len());
    for e in entries {
        let mut row = vec![
            ("name".into(), Value::Str(e.name.clone())),
            ("address".into(), Value::Str((e.address as u64).to_string())),
            ("kind".into(), Value::Num(e.kind.to_string())),
            ("value".into(), bytes(&e.value)),
            ("original".into(), bytes(&e.original)),
            ("signed".into(), Value::Bool(e.signed)),
            (
                "bigEndian".into(),
                Value::Bool(e.byte_order == live_value::BIG),
            ),
            ("byteOrder".into(), Value::Num(e.byte_order.to_string())),
            ("xorKey".into(), Value::Str(e.xor_key.clone())),
            ("interval".into(), Value::Num(e.interval.to_string())),
            ("freezeMode".into(), Value::Num(e.freeze_mode.to_string())),
        ];
        if let Some(v) = &e.low {
            row.push(("low".into(), bytes(v)));
        }
        if let Some(v) = &e.high {
            row.push(("high".into(), bytes(v)));
        }
        if let Some(bank) = bank
            && let Ok(at) = bank.guest_address(e.address, e.value.len() as i32)
        {
            row.push(("guest".into(), Value::Str((at as u64).to_string())));
        }
        rows.push(Value::Obj(row));
    }
    root.push(("entries".into(), Value::Arr(rows)));
    Ok(Value::Obj(root).to_json().replace('/', "\\/"))
}

pub fn decode_entries(
    json_text: &str,
    app: &str,
    pid: &str,
    token: &str,
) -> Result<Vec<live_saved_list::Entry>, JavaError> {
    decode(json_text, app, pid, token, None)
}

pub fn decode(
    json_text: &str,
    app: &str,
    pid: &str,
    token: &str,
    bank: Option<&Bank>,
) -> Result<Vec<live_saved_list::Entry>, JavaError> {
    let root = json::parse(json_text)?;
    let fmt = root.opt_str("format", "");
    if (fmt != "RetroShark Saved Profile" && fmt != "DroidShark Saved Profile")
        || root.opt_i32("version", 0) != 1
    {
        return Err(io("Unsupported saved-profile format."));
    }
    let pkg = root.opt_str("package", "");
    if !pkg.is_empty() && pkg != app {
        return Err(io("This profile belongs to a different app."));
    }
    let same = root.opt_str("pid", "") == pid && root.opt_str("token", "") == token;
    let rows = root
        .get("entries")
        .and_then(Value::as_arr)
        .ok_or_else(|| JavaError::new("JSONException", "Missing entries"))?;
    if rows.len() > live_saved_list::LIMIT {
        return Err(io(&format!(
            "Profile exceeds {} saved values.",
            live_saved_list::LIMIT
        )));
    }
    let mut out = Vec::with_capacity(rows.len());
    let mut unique = HashSet::new();
    for row in rows {
        let kind = row
            .get("kind")
            .and_then(Value::as_i32)
            .ok_or_else(|| io("Invalid profile type."))?;
        let Some(&width) = live_value::WIDTHS.get(kind as usize) else {
            return Err(io("Invalid profile type."));
        };
        let addr_s = row
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| io("Invalid host address."))?;
        let at_u = addr_s
            .parse::<u64>()
            .map_err(|_| JavaError::new("NumberFormatException", addr_s))?;
        let mut at = at_u as i64;
        if !same {
            let Some(bank) = bank.filter(|b| {
                b.verified && b.profile == root.opt_str("bankProfile", "") && row.has("guest")
            }) else {
                return Err(io(
                    "Process changed. Validate a matching guest RAM bank to relocate this profile; raw host addresses cannot be reused.",
                ));
            };
            let guest = row.opt_str("guest", "");
            let parsed = guest
                .parse::<u64>()
                .map_err(|_| JavaError::new("NumberFormatException", &guest))?;
            at = bank.translate(parsed as i64, width as i32)?;
        }
        if at < 0 || at > i64::MAX - width as i64 {
            return Err(io("Invalid host address."));
        }
        let name = row
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| io("Invalid or duplicate saved profile entry."))?
            .to_owned();
        if name.encode_utf16().count() > 64 || !unique.insert(format!("{at}:{kind}")) {
            return Err(io("Invalid or duplicate saved profile entry."));
        }
        let value = decode_bytes(
            row.get("value")
                .ok_or_else(|| io("Profile byte width does not match its type."))?,
            width,
        )?;
        let original = decode_bytes(
            row.get("original")
                .ok_or_else(|| io("Profile byte width does not match its type."))?,
            width,
        )?;
        let byte_order = if row.has("byteOrder") {
            live_value::order(row.opt_i32("byteOrder", 0))
        } else if row.opt_bool("bigEndian", false) {
            live_value::BIG
        } else {
            live_value::LITTLE
        };
        let signed = row.opt_bool("signed", true);
        let xor_key = row.opt_str("xorKey", "");
        if !xor_key.is_empty() {
            let key = xor_key
                .parse::<u128>()
                .map_err(|_| io("Invalid profile XOR key."))?;
            if key > u128::from(u64::MAX) {
                return Err(io("Invalid profile XOR key."));
            }
        }
        let interval = row.opt_i32("interval", 1000);
        if !matches!(interval, 500 | 1000 | 2000 | 5000) {
            return Err(io("Invalid freeze interval."));
        }
        let freeze_mode = row.opt_i32("freezeMode", 0);
        if !(0..=3).contains(&freeze_mode) {
            return Err(io("Invalid freeze mode."));
        }
        let low = if row.has("low") {
            Some(decode_bytes(row.get("low").unwrap(), width)?)
        } else {
            None
        };
        let high = if row.has("high") {
            Some(decode_bytes(row.get("high").unwrap(), width)?)
        } else {
            None
        };
        if freeze_mode == 3 && (low.is_none() || high.is_none()) {
            return Err(io("Missing freeze range."));
        }
        out.push(live_saved_list::Entry {
            name,
            address: at,
            kind,
            original,
            value,
            pinned: false,
            interval,
            xor_key,
            freeze_mode,
            byte_order,
            signed,
            low,
            high,
            pointer_base: String::new(),
            pointer_offsets: None,
            pointer_width: 8,
            hotkey_key_code: 0,
            hotkey_action: 0,
            hotkey_modifiers: 0,
            hotkey_value: String::new(),
            hotkeys: Vec::new(),
            dropdown_spec: String::new(),
            dropdown_read_only: false,
            dropdown_description_only: false,
            display_value_as_item: false,
            table_group_path: String::new(),
            table_activation_hint: false,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_decodes_profile() {
        assert_eq!(sanitize_filename("a/b:c*", 99), "a_b_c_-99.dsprofile.json");
        let text = r#"{"format":"RetroShark Saved Profile","version":1,"package":"app","pid":"10","token":"tok","entries":[{"name":"HP","address":"4096","kind":2,"value":[1,0,0,0],"original":[2,0,0,0],"interval":1000,"freezeMode":0}]}"#;
        let rows = decode_entries(text, "app", "10", "tok").expect("decode");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, 4096);
    }
}
