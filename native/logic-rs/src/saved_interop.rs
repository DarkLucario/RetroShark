use crate::java::JavaError;
use crate::live_value;

pub const GG_FLAGS: [i32; 7] = [1, 2, 4, 32, 16, 64, 8];
pub const GG_FREEZE: [&str; 4] = [
    "gg.FREEZE_NORMAL",
    "gg.FREEZE_MAY_DECREASE",
    "gg.FREEZE_MAY_INCREASE",
    "gg.FREEZE_IN_RANGE",
];
pub const GG_TYPE_CONSTANTS: [&str; 7] = [
    "gg.TYPE_BYTE",
    "gg.TYPE_WORD",
    "gg.TYPE_DWORD",
    "gg.TYPE_QWORD",
    "gg.TYPE_FLOAT",
    "gg.TYPE_DOUBLE",
    "gg.TYPE_XOR",
];
pub const GG_TYPE_NAMES: [&str; 7] = ["Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub address: i64,
    pub kind: i32,
    pub value: Vec<u8>,
    pub freeze: bool,
    pub freeze_mode: i32,
    pub low: Option<String>,
    pub high: Option<String>,
}

pub fn mode_from_gg(gg_type: i32) -> i32 {
    match gg_type {
        1 => 2,
        2 => 1,
        3 => 3,
        _ => 0,
    }
}

pub fn gg_from_mode(mode: i32) -> i32 {
    match mode {
        1 => 2,
        2 => 1,
        3 => 3,
        _ => 0,
    }
}

pub fn kind_from_flags(flags: i32) -> i32 {
    GG_FLAGS
        .iter()
        .position(|&f| f == flags)
        .map(|i| i as i32)
        .unwrap_or(-1)
}

pub fn lua(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
            out.push(c);
        } else if c < ' ' || c == '\x7f' {
            out.push_str(&format!("\\{:03}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

pub fn lua_number(decoded: &str) -> &str {
    match decoded {
        "NaN" => "0/0",
        "Infinity" => "1/0",
        "-Infinity" => "-1/0",
        _ => decoded,
    }
}

pub fn gg_script(app: &str, pid: &str, results: &[Row], saved: &[Row]) -> String {
    gg_script_pairs(app, pid, results.iter().map(|r| (r.address, r.kind)), saved)
}

// helper: disk-backed results need only an address and type, not a million owned Rows.
pub fn gg_script_pairs(
    app: &str,
    pid: &str,
    results: impl Iterator<Item = (i64, i32)>,
    saved: &[Row],
) -> String {
    let mut out = String::new();
    out.push_str("-- RetroShark export for GameGuardian. App: ");
    out.push_str(&app.replace('\n', " "));
    out.push_str(" (PID ");
    out.push_str(pid);
    out.push_str(")\n");
    out.push_str("-- Select the same process in GameGuardian before running. Addresses are only valid for that process instance.\n");
    out.push_str("local r = {}\n");
    for (address, kind) in results {
        out.push_str(&format!(
            "r[#r+1] = {{address = 0x{:X}, flags = {}}}\n",
            address as u64, GG_TYPE_CONSTANTS[kind as usize]
        ));
    }
    out.push_str("gg.clearResults()\nif #r > 0 then gg.loadResults(r) end\n");
    out.push_str("local s = {}\n");
    for row in saved {
        let disp = live_value::display(&row.value, row.kind, row.address as u64, true);
        out.push_str(&format!(
            "s[#s+1] = {{name = {}, address = 0x{:X}, flags = {}, value = {}, freeze = {}, freezeType = {}",
            lua(&row.name),
            row.address as u64,
            GG_TYPE_CONSTANTS[row.kind as usize],
            lua_number(&disp),
            row.freeze,
            GG_FREEZE[row.freeze_mode as usize],
        ));
        if row.freeze_mode == 3
            && let (Some(low), Some(high)) = (&row.low, &row.high)
        {
            out.push_str(&format!(
                ", freezeFrom = {}, freezeTo = {}",
                lua_number(low),
                lua_number(high)
            ));
        }
        out.push_str("}\n");
    }
    out.push_str("if #s > 0 then gg.addListItems(s) end\n");
    out.push_str("gg.toast(\"RetroShark: \" .. #r .. \" results, \" .. #s .. \" saved values\")\n");
    out
}

fn raw_bytes(hex: &str, kind: i32) -> Result<Vec<u8>, JavaError> {
    let bits = if let Some(neg) = hex.strip_prefix('-') {
        u64::from_str_radix(neg, 16)
            .map(|v| v.wrapping_neg())
            .map_err(|_| JavaError::new("NumberFormatException", hex))?
    } else {
        u64::from_str_radix(hex, 16).map_err(|_| JavaError::new("NumberFormatException", hex))?
    };
    let width = live_value::WIDTHS[kind as usize];
    let mut out = vec![0u8; width];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((bits >> (8 * i)) & 255) as u8;
    }
    Ok(out)
}

fn clip(name: &str, address: i64) -> String {
    let units: Vec<u16> = name.encode_utf16().collect();
    let clipped = if units.len() > 64 {
        String::from_utf16_lossy(&units[..64])
    } else {
        name.to_owned()
    };
    if clipped.is_empty() {
        format!("Var #{:X}", address as u64)
    } else {
        clipped
    }
}

fn is_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_signed_hex(s: &str, max: usize) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    is_hex(body, 1, max)
}

fn match_text_item(raw: &str) -> Option<(String, String, String, String)> {
    let s = raw.trim_start();
    let semi1 = s.find(';')?;
    let prefix = &s[..semi1];
    if prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let rest = s[semi1 + 1..].trim_start();
    let semi2 = rest.find(';')?;
    let addr = &rest[..semi2];
    if !is_hex(addr, 1, 16) {
        return None;
    }
    let after2 = &rest[semi2 + 1..];
    let after2 = after2.strip_prefix(' ').unwrap_or(after2);
    // Find last two semicolons (name may contain ';', matching greedy `(.*)` in Java regex).
    let trimmed_end = after2.trim_end();
    let semi4 = trimmed_end.rfind(';')?;
    let kind_str = trimmed_end[semi4 + 1..].trim_start();
    if kind_str.is_empty() || !kind_str.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let before4 = &trimmed_end[..semi4];
    let semi3 = before4.rfind(';')?;
    let name = before4[..semi3].to_owned();
    let value = before4[semi3 + 1..].trim_start().to_owned();
    Some((addr.to_owned(), name, value, kind_str.to_owned()))
}

pub fn parse_gg_list(text: &str, limit: i32) -> Result<Vec<Row>, JavaError> {
    let mut out = Vec::new();
    let mut number = 0i32;
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        number += 1;
        let f: Vec<&str> = raw.split('|').collect();
        if f.len() >= 5 && is_hex(f[1], 1, 16) && is_hex(f[2], 1, 3) && is_signed_hex(f[3], 16) {
            let flags = i32::from_str_radix(f[2], 16)
                .map_err(|_| JavaError::new("NumberFormatException", f[2]))?;
            let kind = kind_from_flags(flags);
            if kind < 0 {
                return Err(JavaError::new(
                    "IOException",
                    &format!(
                        "Line {number}: unsupported GameGuardian type flags 0x{}.",
                        f[2]
                    ),
                ));
            }
            let address = u64::from_str_radix(f[1], 16)
                .map_err(|_| JavaError::new("NumberFormatException", f[1]))?
                as i64;
            let value = raw_bytes(f[3], kind)?;
            let freeze = f[4] == "1";
            let mut mode =
                if f.len() > 5 && f[5].len() == 1 && matches!(f[5].as_bytes()[0], b'0'..=b'3') {
                    mode_from_gg((f[5].as_bytes()[0] - b'0') as i32)
                } else {
                    0
                };
            let (mut low, mut high) = (None, None);
            if mode == 3 {
                if f.len() > 7 && is_signed_hex(f[6], 16) && is_signed_hex(f[7], 16) {
                    low = Some(live_value::display(
                        &raw_bytes(f[6], kind)?,
                        kind,
                        address as u64,
                        true,
                    ));
                    high = Some(live_value::display(
                        &raw_bytes(f[7], kind)?,
                        kind,
                        address as u64,
                        true,
                    ));
                } else {
                    mode = 0;
                }
            }
            out.push(Row {
                name: clip(f[0], address),
                address,
                kind,
                value,
                freeze,
                freeze_mode: mode,
                low,
                high,
            });
        } else if let Some((addr_s, name_s, val_s, kind_s)) = match_text_item(raw) {
            let kind = GG_TYPE_NAMES
                .iter()
                .position(|n| n.eq_ignore_ascii_case(&kind_s))
                .map(|i| i as i32)
                .unwrap_or(-1);
            if kind < 0 {
                return Err(JavaError::new(
                    "IOException",
                    &format!("Line {number}: unsupported GameGuardian type {kind_s}."),
                ));
            }
            let address = u64::from_str_radix(&addr_s, 16)
                .map_err(|_| JavaError::new("NumberFormatException", &addr_s))?
                as i64;
            let clean_val = val_s
                .replace(',', "")
                .trim_matches(|c: char| c <= ' ')
                .to_owned();
            let value = live_value::encode(&clean_val, kind, address as u64).map_err(|_| {
                JavaError::new(
                    "IOException",
                    &format!(
                        "Line {number}: bad {} value {val_s}.",
                        GG_TYPE_NAMES[kind as usize]
                    ),
                )
            })?;
            out.push(Row {
                name: clip(name_s.trim_matches(|c: char| c <= ' '), address),
                address,
                kind,
                value,
                freeze: false,
                freeze_mode: 0,
                low: None,
                high: None,
            });
        } else {
            continue;
        }
        if out.len() as i32 > limit {
            return Err(JavaError::new(
                "IOException",
                &format!("The list has more than {limit} values."),
            ));
        }
    }
    if out.is_empty() {
        return Err(JavaError::new(
            "IOException",
            "No GameGuardian list items were found.",
        ));
    }
    Ok(out)
}

fn raw_hex(value: &[u8]) -> String {
    let mut bits = 0u64;
    for (i, &b) in value.iter().enumerate() {
        bits |= u64::from(b) << (8 * i);
    }
    format!("{bits:x}")
}

fn grouped(decimal: &str) -> String {
    let negative = decimal.starts_with('-');
    let digits = if negative { &decimal[1..] } else { decimal };
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if negative {
        out.push('-');
    }
    for (i, b) in digits.bytes().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub fn gg_list_text(pid: &str, rows: &[Row], as_text: bool) -> String {
    let mut out = String::new();
    if !as_text {
        out.push_str(pid);
        out.push('\n');
    }
    for row in rows {
        let name = row.name.replace(['\n', '\r'], " ");
        if as_text {
            let value = live_value::display(&row.value, row.kind, row.address as u64, true);
            let shown = if row.kind == 4 || row.kind == 5 {
                value
            } else {
                grouped(&value)
            };
            out.push_str(&format!(
                "A; {:X}; {name}; {shown}; {}\n",
                row.address as u64, GG_TYPE_NAMES[row.kind as usize]
            ));
            continue;
        }
        let mut low = "0".to_owned();
        let mut high = "0".to_owned();
        if row.freeze_mode == 3
            && let (Some(l), Some(h)) = (&row.low, &row.high)
            && let (Ok(lb), Ok(hb)) = (
                live_value::encode(l, row.kind, row.address as u64),
                live_value::encode(h, row.kind, row.address as u64),
            )
        {
            low = raw_hex(&lb);
            high = raw_hex(&hb);
        }
        out.push_str(&format!(
            "{}|{:x}|{:x}|{}|{}|{}|{}|{}|||0\n",
            name.replace('|', "/"),
            row.address as u64,
            GG_FLAGS[row.kind as usize],
            raw_hex(&row.value),
            i32::from(row.freeze),
            gg_from_mode(row.freeze_mode),
            low,
            high,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_native_and_text_gg_lists() {
        let native = "1234\nHP|1000|4|64|1|3|28|3c|||0\n";
        let rows = parse_gg_list(native, 100).expect("native parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "HP");
        assert_eq!(rows[0].kind, 2);
        assert!(rows[0].freeze);
        assert_eq!(rows[0].freeze_mode, 3);
        assert_eq!(rows[0].low.as_deref(), Some("40"));
        assert_eq!(rows[0].high.as_deref(), Some("60"));
        assert_eq!(gg_list_text("1234", &rows, false), native);

        let text = "A; 1000; Gold; 1,234,567; Dword\n";
        let trows = parse_gg_list(text, 100).expect("text parse");
        assert_eq!(trows.len(), 1);
        assert_eq!(trows[0].name, "Gold");
        assert_eq!(gg_list_text("1234", &trows, true), text);
    }
}
