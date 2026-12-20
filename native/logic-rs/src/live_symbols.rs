use crate::java::JavaError;
use crate::json::{self, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub address: i64,
    pub sym_type: String,
    pub size: i32,
    pub module_path: String,
    pub module_offset: i64,
    pub module_bias_delta: i64,
}

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

pub fn valid_name(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b'?' | b'$' | b'@')) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'.' | b'$' | b'?' | b'@' | b':' | b'#' | b'[' | b']'
            )
    })
}

fn strip_0x(s: &str) -> &str {
    if s.len() >= 2
        && s.as_bytes()[0] == b'0'
        && (s.as_bytes()[1] == b'x' || s.as_bytes()[1] == b'X')
    {
        &s[2..]
    } else {
        s
    }
}

fn is_address(text: &str) -> bool {
    let hex = strip_0x(text);
    (1..=16).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

// helper: LinkedHashMap.put preserves the position of the first occurrence.
pub fn merge(rows: &mut Vec<Entry>, imported: Vec<Entry>) {
    let mut positions: std::collections::HashMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, e)| (e.name.clone(), i))
        .collect();
    for entry in imported {
        if let Some(&i) = positions.get(&entry.name) {
            rows[i] = entry;
        } else {
            positions.insert(entry.name.clone(), rows.len());
            rows.push(entry);
        }
    }
}

// java: entries
pub fn decode_entries(json_text: &str) -> Vec<Entry> {
    let Ok(Value::Arr(rows)) = json::parse(json_text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for row in rows {
        let string = |v: &Value| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_json());
        let Some(name) = row.get("name").map(string) else {
            break;
        };
        if !valid_name(Some(&name)) {
            continue;
        }
        let Some(addr_s) = row.get("address").map(string) else {
            break;
        };
        let Ok(addr_u) = u64::from_str_radix(&addr_s, 16) else {
            break;
        };
        let sym_type = row.opt_str("type", "byte[]");
        let size = row.opt_i32("size", 1);
        if !(1..=1024 * 1024).contains(&size) {
            continue;
        }
        let module_path = row.opt_str("modulePath", "");
        let Ok(offset) = row.opt_str("moduleOffset", "0").parse::<u64>() else {
            break;
        };
        let module_offset = offset as i64;
        let Ok(module_bias_delta) = row.opt_str("moduleBiasDelta", "0").parse::<i64>() else {
            break;
        };
        out.push(Entry {
            name,
            address: addr_u as i64,
            sym_type,
            size,
            module_path,
            module_offset,
            module_bias_delta,
        });
    }
    let mut rows = Vec::new();
    merge(&mut rows, out);
    rows
}

// java: save
pub fn encode_entries(entries: &[Entry]) -> String {
    let mut rows = Vec::with_capacity(entries.len());
    for e in entries {
        let mut obj = vec![
            ("name".into(), Value::Str(e.name.clone())),
            (
                "address".into(),
                Value::Str(format!("{:X}", e.address as u64)),
            ),
            ("type".into(), Value::Str(e.sym_type.clone())),
            ("size".into(), Value::Num(e.size.to_string())),
        ];
        if !e.module_path.is_empty() {
            obj.push(("modulePath".into(), Value::Str(e.module_path.clone())));
            obj.push((
                "moduleOffset".into(),
                Value::Str((e.module_offset as u64).to_string()),
            ));
            obj.push((
                "moduleBiasDelta".into(),
                Value::Str(e.module_bias_delta.to_string()),
            ));
        }
        rows.push(Value::Obj(obj));
    }
    Value::Arr(rows).to_json().replace('/', "\\/")
}

pub fn put(
    rows: &mut Vec<Entry>,
    name: &str,
    address: i64,
    ty: &str,
    size: i32,
) -> Result<(), JavaError> {
    let name = jtrim(name);
    let ty = jtrim(ty);
    if !valid_name(Some(name)) {
        return Err(io(
            "Use a symbol name with letters, digits, _, ., :: or common linker punctuation.",
        ));
    }
    if ty.is_empty() || ty.encode_utf16().count() > 96 {
        return Err(io("Enter a type label up to 96 characters."));
    }
    if !(1..=1048576).contains(&size) {
        return Err(io("Symbol size must be 1 byte to 1 MiB."));
    }
    merge(
        rows,
        vec![Entry {
            name: name.into(),
            address,
            sym_type: ty.into(),
            size,
            module_path: String::new(),
            module_offset: 0,
            module_bias_delta: 0,
        }],
    );
    Ok(())
}

pub fn remove(rows: &mut Vec<Entry>, name: &str) {
    rows.retain(|e| e.name != name)
}

pub fn put_all(rows: &mut Vec<Entry>, incoming: Vec<Entry>) -> Result<usize, JavaError> {
    let n = incoming.len();
    if n == 0 {
        return Err(io("No symbols were loaded."));
    }
    if rows.len() + n > 50000 {
        return Err(io(
            "Per-process symbol database is limited to 50,000 entries.",
        ));
    }
    if incoming.iter().any(|e| {
        !valid_name(Some(&e.name))
            || e.sym_type.encode_utf16().count() > 96
            || !(1..=1048576).contains(&e.size)
    }) {
        return Err(io("Invalid loaded symbol metadata."));
    }
    merge(rows, incoming);
    Ok(n)
}

pub fn import_text(text: Option<&str>) -> Result<Vec<Entry>, JavaError> {
    let Some(text) = text else {
        return Err(io("Symbol file exceeds 8 MiB."));
    };
    if text.encode_utf16().count() > 8 * 1024 * 1024 {
        return Err(io("Symbol file exceeds 8 MiB."));
    }
    let mut parsed = Vec::new();
    for (idx, raw) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = jtrim(raw.strip_suffix('\r').unwrap_or(raw));
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        let (mut name, mut addr_text): (Option<&str>, Option<&str>) = (None, None);
        if let Some(eq) = line.find('=')
            && eq > 0
        {
            name = Some(jtrim(&line[..eq]));
            addr_text = Some(jtrim(&line[eq + 1..]));
        } else {
            let parts: Vec<&str> = line.split_whitespace().take(3).collect();
            if parts.len() >= 2 && is_address(parts[0]) {
                addr_text = Some(parts[0]);
                if parts.len() == 3
                    && parts[1].len() == 1
                    && (parts[1].as_bytes()[0].is_ascii_alphabetic() || parts[1] == "?")
                {
                    name = Some(jtrim(parts[2]));
                } else {
                    name = Some(jtrim(&line[parts[0].len()..]));
                }
            } else if parts.len() == 2 && is_address(parts[1]) {
                name = Some(parts[0]);
                addr_text = Some(parts[1]);
            }
        }
        let invalid = || {
            io(&format!(
                "Invalid symbol row {line_no}; expected name=hex-address or hex-address name."
            ))
        };
        if !valid_name(name) {
            return Err(invalid());
        }
        let hex = strip_0x(jtrim(addr_text.unwrap_or("")));
        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let address = u64::from_str_radix(hex, 16).map_err(|_| invalid())? as i64;
        parsed.push(Entry {
            name: name.unwrap().to_owned(),
            address,
            sym_type: "symbol".into(),
            size: 1,
            module_path: String::new(),
            module_offset: 0,
            module_bias_delta: 0,
        });
        if parsed.len() > 20_000 {
            return Err(io("Symbol file exceeds 20,000 entries."));
        }
    }
    if parsed.is_empty() {
        return Err(io("The symbol file contains no supported entries."));
    }
    Ok(parsed)
}

pub fn find_module_header(maps: &str, wanted: &str) -> Result<i64, JavaError> {
    for raw in maps.split('\n') {
        let line = jtrim(raw.strip_suffix('\r').unwrap_or(raw));
        let f: Vec<&str> = line.split_whitespace().take(6).collect();
        if f.len() < 6 || f[5] != wanted || !f[1].starts_with('r') {
            continue;
        }
        if let Ok(0) = u64::from_str_radix(f[2], 16)
            && let Some(start) = f[0].split('-').next()
            && let Ok(addr) = u64::from_str_radix(start, 16)
        {
            return Ok(addr as i64);
        }
    }
    Err(io(&format!(
        "The symbol's module is no longer mapped: {wanted}"
    )))
}

pub fn resolve_address(
    entries: &[Entry],
    expression: &str,
    maps: Option<&str>,
) -> Result<i64, JavaError> {
    let text = jtrim(expression);
    if let Ok(addr) = u64::from_str_radix(strip_0x(text), 16) {
        return Ok(addr as i64);
    }
    let split = text
        .char_indices()
        .skip(1)
        .find(|(_, c)| matches!(c, '+' | '-'))
        .map(|(i, _)| i);
    let name = match split {
        Some(i) => &text[..i],
        None => text,
    };
    let entry = entries
        .iter()
        .rev()
        .find(|e| e.name == name)
        .ok_or_else(|| io(&format!("Unknown symbol: {name}")))?;
    let mut symbol_address = entry.address;
    if !entry.module_path.is_empty()
        && let Some(maps) = maps
    {
        let header = find_module_header(maps, &entry.module_path)?;
        symbol_address = header
            .checked_add(entry.module_bias_delta)
            .and_then(|v| v.checked_add(entry.module_offset))
            .ok_or_else(|| io("Relocated symbol address overflow."))?;
    }
    let Some(split) = split else {
        return Ok(symbol_address);
    };
    let offset_text = strip_0x(jtrim(&text[split + 1..]));
    let offset = u64::from_str_radix(offset_text, 16)
        .map_err(|_| io("Symbol offsets must be hexadecimal."))?;
    let op = text.as_bytes()[split];
    let result = if op == b'+' {
        (symbol_address as u64).wrapping_add(offset)
    } else {
        (symbol_address as u64).wrapping_sub(offset)
    };
    if (op == b'+' && result < symbol_address as u64)
        || (op == b'-' && result > symbol_address as u64)
    {
        return Err(io("Symbol address overflow."));
    }
    Ok(result as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_resolves_symbols() {
        let rows = import_text(Some("hp = 0x1000\n2000 T player_ptr\n")).expect("import");
        assert_eq!(rows.len(), 2);
        assert_eq!(resolve_address(&rows, "hp+0x20", None).unwrap(), 0x1020);
        assert_eq!(
            resolve_address(&rows, "player_ptr-10", None).unwrap(),
            0x1ff0
        );
        assert_eq!(
            resolve_address(&rows, "0xdeadbeef", None).unwrap(),
            0xdeadbeef_u64 as i64
        );
    }
}
