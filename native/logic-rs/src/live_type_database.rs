use crate::bitfield_value;
use crate::java::JavaError;
use crate::json::{self, Value};
use crate::live_value;
use crate::structure_text_value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub field_type: String,
    pub offset: i32,
    pub width: i32,
    pub display: String,
    pub child_type: String,
    pub child_start: i32,
    pub bit_start: i32,
    pub bit_size: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeDef {
    pub name: String,
    pub size: i32,
    pub fields: Vec<Field>,
}

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

pub fn valid_name(n: Option<&str>) -> bool {
    let Some(n) = n else { return false };
    !jtrim(n).is_empty() && n.encode_utf16().count() <= 64 && !n.chars().any(char::is_control)
}

pub fn valid_display(d: &str) -> bool {
    d.eq_ignore_ascii_case("unsigned integer")
        || d.eq_ignore_ascii_case("signed integer")
        || d.eq_ignore_ascii_case("hexadecimal")
}

pub fn valid_bits(field_type: &str, width: i32, start: i32, size: i32) -> bool {
    if field_type.eq_ignore_ascii_case("binary") {
        (1..=8).contains(&width)
            && start >= 0
            && (1..=64).contains(&size)
            && i64::from(start) + i64::from(size) <= i64::from(width) * 8
    } else {
        start == 0 && size == 0
    }
}

pub fn field_width(t: &str) -> Result<i32, JavaError> {
    let x = t.to_ascii_lowercase();
    match x.as_str() {
        "bool" | "boolean" | "byte" | "uint8" | "int8" | "char" => return Ok(1),
        "word" | "uint16" | "int16" | "short" | "unsigned short" => return Ok(2),
        "dword" | "uint32" | "int32" | "int" | "integer" | "unsigned int" | "float"
        | "pointer32" => return Ok(4),
        "qword" | "uint64" | "int64" | "long long" | "unsigned long long" | "double"
        | "pointer64" => return Ok(8),
        _ => {}
    }
    if let (Some(a), Some(z)) = (x.find('['), x.find(']'))
        && z > a + 1
    {
        let prefix = &x[..a];
        let inner = &x[a + 1..z];
        let rest = &x[z + 1..];
        if rest.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
            let valid = matches!(prefix, "bytes" | "utf8" | "string")
                && (1..=6).contains(&inner.len())
                && !inner.starts_with('0')
                || matches!(prefix, "utf16" | "wide")
                    && (1..=5).contains(&inner.len())
                    && inner.as_bytes()[0] >= b'2';
            if valid && let Ok(n) = inner.parse::<i32>() {
                return Ok(n);
            }
        }
    }
    Err(io(&format!("Unsupported field type: {t}")))
}

pub fn hex_number(bytes: &[u8], at: usize, width: usize, big_endian: bool) -> String {
    let mut n = 0u64;
    if big_endian {
        for &b in &bytes[at..at + width] {
            n = (n << 8) | u64::from(b);
        }
    } else {
        for i in (0..width).rev() {
            n = (n << 8) | u64::from(bytes[at + i]);
        }
    }
    format!("{n:X}")
}

pub fn hex_bytes(b: &[u8], at: usize, n: usize) -> String {
    let mut out = String::with_capacity(n * 3);
    for i in 0..n {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:02X}", b[at + i]));
    }
    out
}

pub fn parse_json_types(text: Option<&str>) -> Result<Vec<TypeDef>, JavaError> {
    let Some(text) = text else {
        return Err(io("Type schema file exceeds 128 KiB."));
    };
    if text.encode_utf16().count() > 128 * 1024 {
        return Err(io("Type schema file exceeds 128 KiB."));
    }
    parse_definitions(text)
}

// java: types
pub fn types(saved: &str) -> Vec<TypeDef> {
    parse_definitions(&format!("{{\"types\":{saved}}}")).unwrap_or_default()
}

// helper: parse persisted arrays separately from the import size limit.
fn parse_definitions(text: &str) -> Result<Vec<TypeDef>, JavaError> {
    let root = json::parse(text)?;
    let rows = root
        .get("types")
        .and_then(Value::as_arr)
        .ok_or_else(|| io("Invalid type schema JSON: missing types array"))?;
    if rows.is_empty() || rows.len() > 128 {
        return Err(io("Type schema must contain 1 to 128 types."));
    }
    let mut out = Vec::with_capacity(rows.len());
    for o in rows {
        let name = jtrim(
            o.get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| io("Invalid type name, size, or field count."))?,
        )
        .to_owned();
        let size = o
            .get("size")
            .and_then(Value::as_i32)
            .ok_or_else(|| io("Invalid type name, size, or field count."))?;
        let fs = o
            .get("fields")
            .and_then(Value::as_arr)
            .ok_or_else(|| io("Invalid type name, size, or field count."))?;
        if !valid_name(Some(&name))
            || !(1..=1024 * 1024).contains(&size)
            || fs.is_empty()
            || fs.len() > 256
        {
            return Err(io("Invalid type name, size, or field count."));
        }
        let mut fields = Vec::with_capacity(fs.len());
        for f in fs {
            let fn_name = jtrim(
                f.get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| io(&format!("Invalid field in type {name}.")))?,
            )
            .to_owned();
            let ft = jtrim(
                f.get("type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| io(&format!("Invalid field in type {name}.")))?,
            )
            .to_owned();
            let display = jtrim(&f.opt_str("display", "unsigned integer")).to_owned();
            let child = jtrim(&f.opt_str("childType", "")).to_owned();
            let offset = f
                .get("offset")
                .and_then(Value::as_i32)
                .ok_or_else(|| io(&format!("Invalid field in type {name}.")))?;
            let width = if ft.eq_ignore_ascii_case("binary") {
                f.get("width")
                    .and_then(Value::as_i32)
                    .ok_or_else(|| io(&format!("Invalid field in type {name}.")))?
            } else {
                field_width(&ft)?
            };
            let child_start = f.opt_i32("childStart", 0);
            let bit_start = f.opt_i32("bitStart", 0);
            let bit_size = f.opt_i32("bitSize", 0);
            if !valid_name(Some(&fn_name))
                || offset < 0
                || width < 1
                || i64::from(offset) + i64::from(width) > i64::from(size)
                || !valid_display(&display)
                || !(0..=1024 * 1024).contains(&child_start)
                || (!child.is_empty() && !ft.starts_with("pointer"))
                || !valid_bits(&ft, width, bit_start, bit_size)
            {
                return Err(io(&format!("Invalid field in type {name}.")));
            }
            fields.push(Field {
                name: fn_name,
                field_type: ft,
                offset,
                width,
                display,
                child_type: child,
                child_start,
                bit_start,
                bit_size,
            });
        }
        out.push(TypeDef { name, size, fields });
    }
    Ok(out)
}

pub fn render_flat(def: &TypeDef, bytes: &[u8], base: i64, byte_order: i32) -> String {
    render(def, bytes, base, byte_order, &[], &|_| None, None)
}

pub type Reader<'a> = dyn FnMut(i64, i32) -> Result<Vec<u8>, String> + 'a;
struct RenderState<'a, 'b> {
    types: &'a [TypeDef],
    label: &'a dyn Fn(i64) -> Option<String>,
    reader: Option<&'a mut Reader<'b>>,
    visited: std::collections::HashSet<i64>,
    bytes: i32,
    nodes: i32,
    big: bool,
}
pub fn render(
    def: &TypeDef,
    bytes: &[u8],
    base: i64,
    byte_order: i32,
    types: &[TypeDef],
    label: &dyn Fn(i64) -> Option<String>,
    reader: Option<&mut Reader<'_>>,
) -> String {
    let mut state = RenderState {
        types,
        label,
        reader,
        visited: std::collections::HashSet::from([base]),
        bytes: def.size,
        nodes: 0,
        big: byte_order == live_value::BIG,
    };
    state.render(def, bytes, base, 0)
}
impl RenderState<'_, '_> {
    // java: render, renderSequence, parseBound, hex
    fn render(&mut self, def: &TypeDef, bytes: &[u8], base: i64, depth: i32) -> String {
        if bytes.len() < def.size as usize {
            return "Type bytes are unavailable.".into();
        }
        let big = self.big;
        let mut out = format!("{} @ 0x{:X} (size {})\n", def.name, base as u64, def.size);
        for f in &def.fields {
            let at = f.offset as usize;
            let w = f.width as usize;
            let slice = &bytes[at..at + w];
            let t = f.field_type.to_ascii_lowercase();
            let read_u16 = || {
                if big {
                    u16::from_be_bytes([slice[0], slice[1]])
                } else {
                    u16::from_le_bytes([slice[0], slice[1]])
                }
            };
            let read_u32 = || {
                let arr: [u8; 4] = slice.try_into().unwrap();
                if big {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                }
            };
            let read_u64 = || {
                let arr: [u8; 8] = slice.try_into().unwrap();
                if big {
                    u64::from_be_bytes(arr)
                } else {
                    u64::from_le_bytes(arr)
                }
            };
            let mut pointer = 0u64;
            let mut value = match t.as_str() {
                "bool" | "boolean" => if bytes[at] == 0 { "false" } else { "true" }.into(),
                "byte" | "uint8" | "char" => u32::from(bytes[at]).to_string(),
                "int8" => (bytes[at] as i8).to_string(),
                "word" | "uint16" | "unsigned short" => u32::from(read_u16()).to_string(),
                "int16" | "short" => (read_u16() as i16).to_string(),
                "dword" | "uint32" | "unsigned int" => u64::from(read_u32()).to_string(),
                "integer" | "int32" | "int" => (read_u32() as i32).to_string(),
                "qword" | "uint64" | "unsigned long long" => read_u64().to_string(),
                "int64" | "long long" => (read_u64() as i64).to_string(),
                "float" => crate::java::float_to_string(f32::from_bits(read_u32())),
                "double" => crate::java::double_to_string(f64::from_bits(read_u64())),
                "binary" => bitfield_value::extract(
                    Some(bytes),
                    at as i32,
                    f.width,
                    f.bit_start,
                    f.bit_size,
                    big,
                )
                .and_then(|bits| {
                    let method: Vec<u16> = f.display.encode_utf16().collect();
                    bitfield_value::display(bits as i64, f.bit_size, Some(&method))
                })
                .unwrap_or_else(|_| hex_bytes(bytes, at, w)),
                _ if t.starts_with("utf8[") || t.starts_with("string[") => {
                    let end = slice.iter().position(|&b| b == 0).unwrap_or(w);
                    format!("\"{}\"", String::from_utf8_lossy(&slice[..end]))
                }
                _ if t.starts_with("utf16[") || t.starts_with("wide[") => {
                    let n = w & !1;
                    let s = structure_text_value::decode_utf16(
                        Some(bytes),
                        at as i32,
                        n as i32,
                        Some(big),
                    )
                    .unwrap_or_default();
                    format!("\"{s}\"")
                }
                _ if t.starts_with("pointer") => {
                    let ptr = if w == 4 {
                        u64::from(read_u32())
                    } else {
                        read_u64()
                    };
                    pointer = ptr;
                    let label = (self.label)(ptr as i64)
                        .map(|s| format!(" ({s})"))
                        .unwrap_or_default();
                    format!("0x{ptr:X}{label}")
                }
                _ => hex_bytes(bytes, at, w),
            };
            if f.display.eq_ignore_ascii_case("hexadecimal")
                && !matches!(t.as_str(), "float" | "double")
                && !t.starts_with("utf8[")
                && !t.starts_with("utf16[")
                && !t.starts_with("wide[")
                && !t.starts_with("string[")
                && !t.starts_with("bytes[")
            {
                value = format!("0x{}", hex_number(bytes, at, w, big));
            }
            if !f.child_type.is_empty() {
                value.push_str(" -> ");
                value.push_str(&f.child_type);
            }
            out.push_str(&format!(
                "+{:X}  {:<20} {:<12} {}\n",
                f.offset, f.name, f.field_type, value
            ));
            if f.child_type.is_empty() || self.reader.is_none() {
                continue;
            }
            let child_base = pointer.wrapping_sub(f.child_start as u64) as i64;
            let reason = if pointer == 0 {
                "null pointer"
            } else if depth >= 3 {
                "depth limit reached"
            } else if self.nodes >= 32 {
                "nested node limit reached"
            } else if f.child_start > 0 && pointer < f.child_start as u64 {
                "invalid child offset"
            } else if !self.visited.insert(child_base) {
                "cycle already shown"
            } else if let Some(child) = self.types.iter().find(|d| d.name == f.child_type) {
                if self.bytes + child.size > 1048576 {
                    "total read limit reached"
                } else if let Some(read) = &mut self.reader {
                    match read(child_base, child.size) {
                        Ok(data) if data.len() == child.size as usize => {
                            self.bytes += child.size;
                            self.nodes += 1;
                            out.push_str("  ");
                            out.push_str(
                                &self
                                    .render(child, &data, child_base, depth + 1)
                                    .replace('\n', "\n  "),
                            );
                            continue;
                        }
                        Ok(_) => "incomplete guarded read",
                        Err(message) => {
                            out.push_str(&format!("  child: guarded read failed ({message})\n"));
                            continue;
                        }
                    }
                } else {
                    continue;
                }
            } else {
                "type is not loaded"
            };
            out.push_str(&format!("  child: {reason}\n"));
        }
        out
    }
}

// java: importJson, importCheatEngineStructures (Android XML parsing stays in CheatTableXml)
pub fn merge(
    mut existing: Vec<TypeDef>,
    imported: Vec<TypeDef>,
) -> Result<Vec<TypeDef>, JavaError> {
    for def in imported {
        if let Some(slot) = existing.iter_mut().find(|t| t.name == def.name) {
            *slot = def
        } else {
            existing.push(def)
        }
        if existing.len() > 128 {
            return Err(io(
                "Per-target type database is limited to 128 definitions.",
            ));
        }
    }
    for def in &existing {
        for field in &def.fields {
            if !field.child_type.is_empty() && !existing.iter().any(|t| t.name == field.child_type)
            {
                return Err(io(&format!(
                    "Unknown child type {} in {}.",
                    field.child_type, def.name
                )));
            }
        }
    }
    Ok(existing)
}

pub fn save(defs: &[TypeDef]) -> String {
    let num = |x: i32| Value::Num(x.to_string());
    let rows = defs
        .iter()
        .map(|d| {
            let fields = d
                .fields
                .iter()
                .map(|f| {
                    let mut obj = vec![
                        ("name".into(), Value::Str(f.name.clone())),
                        ("offset".into(), num(f.offset)),
                        ("type".into(), Value::Str(f.field_type.clone())),
                        ("display".into(), Value::Str(f.display.clone())),
                    ];
                    if f.field_type.eq_ignore_ascii_case("binary") {
                        obj.extend([
                            ("width".into(), num(f.width)),
                            ("bitStart".into(), num(f.bit_start)),
                            ("bitSize".into(), num(f.bit_size)),
                        ]);
                    }
                    if !f.child_type.is_empty() {
                        obj.extend([
                            ("childType".into(), Value::Str(f.child_type.clone())),
                            ("childStart".into(), num(f.child_start)),
                        ]);
                    }
                    Value::Obj(obj)
                })
                .collect();
            Value::Obj(vec![
                ("name".into(), Value::Str(d.name.clone())),
                ("size".into(), num(d.size)),
                ("fields".into(), Value::Arr(fields)),
            ])
        })
        .collect();
    Value::Arr(rows).to_json().replace('/', "\\/")
}

pub fn import_json(saved: &str, document: &str) -> Result<String, JavaError> {
    let imported = parse_definitions(document)?;
    Ok(save(&merge(types(saved), imported)?))
}

pub fn get<'a>(defs: &'a [TypeDef], name: &str) -> Option<&'a TypeDef> {
    defs.iter().find(|def| def.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders_type_schema() {
        let json = r#"{"types":[{"name":"Actor","size":8,"fields":[{"name":"hp","type":"int32","offset":0},{"name":"flags","type":"binary","offset":4,"width":2,"bitStart":1,"bitSize":3,"display":"unsigned integer"}]}]}"#;
        let defs = parse_json_types(Some(json)).expect("parse");
        assert_eq!(defs.len(), 1);
        let rendered = render_flat(&defs[0], &[100, 0, 0, 0, 0x0a, 0, 0, 0], 0x1000, 0);
        assert!(rendered.contains("Actor @ 0x1000 (size 8)"));
        assert!(rendered.contains("100"));
    }
}
