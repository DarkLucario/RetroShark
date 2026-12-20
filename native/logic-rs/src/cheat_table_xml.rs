use crate::java::JavaError;
use std::collections::HashSet;

mod java {
    pub fn trim(s: &str) -> &str {
        s.trim_matches(|c: char| c <= ' ')
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hotkey {
    pub key_code: i32,
    pub action: i32,
    pub modifiers: i32,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtEntry {
    pub description: String,
    pub variable_type: String,
    pub address: String,
    pub offsets: Option<Vec<i64>>,
    pub show_as_hex: bool,
    pub drop_down_spec: String,
    pub drop_down_read_only: bool,
    pub drop_down_description_only: bool,
    pub display_value_as_item: bool,
    pub hotkey_key_code: i32,
    pub hotkey_action: i32,
    pub hotkey_modifiers: i32,
    pub hotkey_value: String,
    pub hotkeys: Vec<Hotkey>,
    pub hotkey_overflow: bool,
    pub assembler_script: String,
    pub last_value: String,
    pub active: bool,
    pub signed: bool,
    pub group_path: String,
}

impl Default for CtEntry {
    fn default() -> Self {
        Self {
            description: String::new(),
            variable_type: "4 Bytes".into(),
            address: "0".into(),
            offsets: None,
            show_as_hex: false,
            drop_down_spec: String::new(),
            drop_down_read_only: false,
            drop_down_description_only: false,
            display_value_as_item: false,
            hotkey_key_code: 0,
            hotkey_action: 0,
            hotkey_modifiers: 0,
            hotkey_value: String::new(),
            hotkeys: Vec::new(),
            hotkey_overflow: false,
            assembler_script: String::new(),
            last_value: "0".into(),
            active: false,
            signed: true,
            group_path: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtImport {
    pub entries: Vec<CtEntry>,
    pub skipped: i32,
    pub first_skipped: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtStructureField {
    pub name: String,
    pub field_type: String,
    pub display: String,
    pub offset: i32,
    pub width: i32,
    pub child_type: String,
    pub child_start: i32,
    pub bit_start: i32,
    pub bit_size: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtStructure {
    pub name: String,
    pub size: i32,
    pub fields: Vec<CtStructureField>,
}

// --- Minimal safe XML DOM (disallows DOCTYPE and external entities) ---

#[derive(Clone, Debug)]
pub struct XmlElement {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}

#[derive(Clone, Debug)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
}

impl XmlElement {
    fn attr(&self, key: &str) -> &str {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    fn first_child(&self, tag: &str) -> Option<&XmlElement> {
        self.children.iter().find_map(|n| match n {
            XmlNode::Element(el) if el.name == tag => Some(el),
            _ => None,
        })
    }

    fn elements_by_tag<'a>(&'a self, tag: &str, out: &mut Vec<&'a XmlElement>) {
        for n in &self.children {
            if let XmlNode::Element(el) = n {
                if el.name == tag {
                    out.push(el);
                }
                el.elements_by_tag(tag, out);
            }
        }
    }

    fn text_content(&self) -> String {
        let mut out = String::new();
        self.push_text(&mut out);
        out
    }

    fn push_text(&self, out: &mut String) {
        for n in &self.children {
            match n {
                XmlNode::Text(t) => out.push_str(t),
                XmlNode::Element(el) => el.push_text(out),
            }
        }
    }

    fn child_text(&self, tag: &str) -> String {
        self.first_child(tag)
            .map(|el| java::trim(&el.text_content()).to_owned())
            .unwrap_or_default()
    }
}

fn xml_err(msg: &str) -> JavaError {
    JavaError::new("SAXParseException", msg)
}

fn illegal(msg: impl Into<String>) -> JavaError {
    let s = msg.into();
    JavaError::new("IllegalArgumentException", &s)
}

// helper: Android XML pull parser location for a named in-memory input.
// Android production reads a Document directly, keeping the platform's real reader.
fn located_error(message: &str, event: &str, consumed: &str, source: &str) -> JavaError {
    let line = 1 + consumed.bytes().filter(|&b| b == b'\n').count();
    let column = 1 + consumed
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .encode_utf16()
        .count();
    xml_err(&format!(
        "{message} (position:{event}@{line}:{column} in {source}) "
    ))
}

fn parse_xml(input: &str) -> Result<XmlElement, JavaError> {
    let bytes = input.as_bytes();
    let mut p = 0usize;
    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };
    if input.starts_with('\u{feff}') {
        p = 3;
    }
    loop {
        skip_ws(&mut p);
        if bytes[p..].starts_with(b"<?") {
            let end = input[p + 2..]
                .find("?>")
                .ok_or_else(|| xml_err("Unterminated processing instruction"))?;
            p += 2 + end + 2;
        } else if bytes[p..].starts_with(b"<!--") {
            let end = input[p + 4..]
                .find("-->")
                .ok_or_else(|| xml_err("Unterminated comment"))?;
            p += 4 + end + 3;
        } else if bytes[p..].starts_with(b"<!DOCTYPE") || bytes[p..].starts_with(b"<!ENTITY") {
            return Err(xml_err("DOCTYPE is disallowed"));
        } else {
            break;
        }
    }
    if p == input.len() {
        return Err(xml_err("Unexpected end of document"));
    }
    if !input[p..].starts_with('<') {
        let text = input.split('<').next().unwrap_or_default();
        let units: Vec<_> = text.encode_utf16().collect();
        let preview = if units.len() > 16 {
            format!("{}...", String::from_utf16_lossy(&units[..16]))
        } else {
            text.to_owned()
        };
        return Err(located_error(
            "Unexpected token",
            &format!("TEXT {preview}"),
            text,
            "case.xml",
        ));
    }
    if &input[p..] == "<" {
        return Err(located_error(
            "Dangling <",
            "START_DOCUMENT null",
            &input[..p],
            "case.xml",
        ));
    }
    let root = parse_element(input, &mut p, 0)?;
    loop {
        skip_ws(&mut p);
        if bytes[p..].starts_with(b"<!--") {
            let end = input[p + 4..]
                .find("-->")
                .ok_or_else(|| xml_err("Unterminated comment"))?;
            p += 4 + end + 3;
        } else if bytes[p..].starts_with(b"<?") {
            let end = input[p + 2..]
                .find("?>")
                .ok_or_else(|| xml_err("Unterminated processing instruction"))?;
            p += 2 + end + 2;
        } else {
            break;
        }
    }
    if p != bytes.len() {
        return Err(xml_err("Unexpected content after root element"));
    }
    Ok(root)
}

fn is_name_char(b: u8) -> bool {
    !matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>' | b'=' | b'<' | b'"' | b'\''
    )
}

fn decode_entities(raw: &str) -> Result<String, JavaError> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after
            .find(';')
            .ok_or_else(|| xml_err("Unterminated entity reference"))?;
        let ent = &after[..semi];
        match ent {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let code = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| xml_err("Invalid hex character reference"))?;
                let ch =
                    char::from_u32(code).ok_or_else(|| xml_err("Invalid Unicode scalar value"))?;
                out.push(ch);
            }
            _ if ent.starts_with('#') => {
                let code = ent[1..]
                    .parse::<u32>()
                    .map_err(|_| xml_err("Invalid decimal character reference"))?;
                let ch =
                    char::from_u32(code).ok_or_else(|| xml_err("Invalid Unicode scalar value"))?;
                out.push(ch);
            }
            _ => return Err(xml_err("Unknown entity reference")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_element(input: &str, p: &mut usize, depth: usize) -> Result<XmlElement, JavaError> {
    if depth > 256 {
        return Err(xml_err("XML nesting too deep"));
    }
    let bytes = input.as_bytes();
    if bytes.get(*p) != Some(&b'<') {
        return Err(xml_err("Expected '<'"));
    }
    *p += 1;
    let name_start = *p;
    while *p < bytes.len() && is_name_char(bytes[*p]) {
        *p += 1;
    }
    if *p == name_start {
        return Err(xml_err("Empty element name"));
    }
    let name = input[name_start..*p].to_owned();
    let mut attrs = Vec::new();
    loop {
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
        if bytes[*p..].starts_with(b"/>") {
            *p += 2;
            return Ok(XmlElement {
                name,
                attrs,
                children: Vec::new(),
            });
        }
        if bytes.get(*p) == Some(&b'>') {
            *p += 1;
            break;
        }
        let k_start = *p;
        while *p < bytes.len() && is_name_char(bytes[*p]) {
            *p += 1;
        }
        if *p == k_start {
            return Err(xml_err("Invalid attribute name"));
        }
        let key = input[k_start..*p].to_owned();
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
        if bytes.get(*p) != Some(&b'=') {
            return Err(xml_err("Expected '=' in attribute"));
        }
        *p += 1;
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
        let quote = *bytes.get(*p).ok_or_else(|| xml_err("Expected quote"))?;
        if quote != b'"' && quote != b'\'' {
            return Err(xml_err("Attribute value must be quoted"));
        }
        *p += 1;
        let v_start = *p;
        while *p < bytes.len() && bytes[*p] != quote {
            *p += 1;
        }
        if *p >= bytes.len() {
            return Err(xml_err("Unterminated attribute value"));
        }
        let val = decode_entities(&input[v_start..*p])?;
        *p += 1;
        attrs.push((key, val));
    }

    let mut children = Vec::new();
    loop {
        if *p >= bytes.len() {
            return Err(located_error(
                &format!("expected: END_TAG {{}}{name}"),
                "END_DOCUMENT null",
                input,
                "case.xml",
            ));
        }
        if bytes[*p..].starts_with(b"</") {
            *p += 2;
            let end_start = *p;
            while *p < bytes.len() && is_name_char(bytes[*p]) {
                *p += 1;
            }
            let end_name = &input[end_start..*p];
            if end_name != name {
                return Err(xml_err("Mismatched closing tag"));
            }
            while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
                *p += 1;
            }
            if bytes.get(*p) != Some(&b'>') {
                return Err(xml_err("Expected '>' in closing tag"));
            }
            *p += 1;
            return Ok(XmlElement {
                name,
                attrs,
                children,
            });
        } else if bytes[*p..].starts_with(b"<!--") {
            let end = input[*p + 4..]
                .find("-->")
                .ok_or_else(|| xml_err("Unterminated comment"))?;
            *p += 4 + end + 3;
        } else if bytes[*p..].starts_with(b"<![CDATA[") {
            let end = input[*p + 9..]
                .find("]]>")
                .ok_or_else(|| xml_err("Unterminated CDATA"))?;
            children.push(XmlNode::Text(input[*p + 9..*p + 9 + end].to_owned()));
            *p += 9 + end + 3;
        } else if bytes[*p..].starts_with(b"<?") {
            let end = input[*p + 2..]
                .find("?>")
                .ok_or_else(|| xml_err("Unterminated processing instruction"))?;
            *p += 2 + end + 2;
        } else if bytes[*p..].starts_with(b"<!") {
            return Err(xml_err("Disallowed XML declaration inside document"));
        } else if bytes[*p] == b'<' {
            children.push(XmlNode::Element(parse_element(input, p, depth + 1)?));
        } else {
            let t_start = *p;
            while *p < bytes.len() && bytes[*p] != b'<' {
                *p += 1;
            }
            let text = decode_entities(&input[t_start..*p])?;
            children.push(XmlNode::Text(text));
        }
    }
}

// --- Public API mirroring CheatTableXml.java ---

pub fn parse_structures(xml: Option<&str>) -> Result<Vec<CtStructure>, JavaError> {
    let Some(xml) = xml else {
        return Err(illegal("CE structure file exceeds 4 MiB."));
    };
    if xml.encode_utf16().count() > 4 * 1024 * 1024 {
        return Err(illegal("CE structure file exceeds 4 MiB."));
    }
    structures_from_dom(parse_xml(xml)?)
}

// helper: Android supplies its already parsed document so exceptions retain their real reader.
pub fn structures_from_dom(root: XmlElement) -> Result<Vec<CtStructure>, JavaError> {
    let (container, version) = if root.name == "CheatTable" {
        (root.first_child("Structures"), None)
    } else if root.name == "Structures" {
        (Some(&root), None)
    } else if root.name == "Structure" {
        (None, Some(if root.attr("Name").is_empty() { 1 } else { 2 }))
    } else {
        return Err(illegal(
            "Expected CheatTable, Structures, or Structure XML.",
        ));
    };
    let version = if let Some(v) = version {
        v
    } else if let Some(c) = container {
        let s = java::trim(c.attr("StructVersion"));
        if s.is_empty() {
            1
        } else {
            s.parse::<i32>().map_err(|_| {
                JavaError::new(
                    "NumberFormatException",
                    &format!("For input string: \"{s}\""),
                )
            })?
        }
    } else {
        1
    };
    if !(1..=2).contains(&version) {
        return Err(illegal(format!(
            "Unsupported CE structure version: {version}"
        )));
    }
    let mut structures = Vec::new();
    if let Some(c) = container {
        for n in &c.children {
            if let XmlNode::Element(el) = n
                && el.name == "Structure"
            {
                structures.push(el);
            }
        }
    } else {
        structures.push(&root);
    }
    if structures.is_empty() || structures.len() > 128 {
        return Err(illegal("CE structure file must contain 1–128 structures."));
    }
    let mut out = Vec::new();
    let mut names = HashSet::new();
    let mut total_fields = 0usize;
    for s in structures {
        parse_one_structure(s, version, &mut out, &mut names, &mut total_fields)?;
    }
    Ok(out)
}

fn parse_one_structure(
    structure: &XmlElement,
    version: i32,
    all: &mut Vec<CtStructure>,
    names: &mut HashSet<String>,
    total_fields: &mut usize,
) -> Result<String, JavaError> {
    let name = if version >= 2 {
        java::trim(structure.attr("Name")).to_owned()
    } else {
        structure.child_text("Name")
    };
    if !valid_structure_name(&name) || !names.insert(name.clone()) {
        return Err(illegal(
            "CE structure names must be unique printable names of at most 64 characters.",
        ));
    }
    if all.len() >= 128 {
        return Err(illegal("CE structure file is limited to 128 definitions."));
    }
    let elements = structure
        .first_child("Elements")
        .ok_or_else(|| illegal(format!("Structure {name} has no Elements section.")))?;
    let mut fields = Vec::new();
    let mut size = 0i32;
    for n in &elements.children {
        let XmlNode::Element(row) = n else { continue };
        if row.name != "Element" {
            continue;
        }
        let (
            field_name,
            ce_type,
            display,
            offset,
            width,
            repeats,
            child_type,
            child_start,
            bit_start,
            bit_size,
        ) = if version >= 2 {
            let mut field_name = java::trim(row.attr("Description")).to_owned();
            let ce_type = java::trim(row.attr("Vartype")).to_owned();
            let display = java::trim(row.attr("DisplayMethod")).to_owned();
            let offset = parse_nonnegative(row.attr("Offset"), "field offset")?;
            let width = parse_positive(row.attr("Bytesize"), "field byte size")?;
            let repeats = if !row.attr("RLECount").is_empty() {
                parse_positive(row.attr("RLECount"), "repeat count")?
            } else {
                1
            };
            if !row.attr("Customtype").is_empty() {
                return Err(illegal(format!(
                    "CE custom value types are not supported: {}",
                    row.attr("Customtype")
                )));
            }
            let mut child_type = java::trim(row.attr("ChildStruct")).to_owned();
            if let Some(nested) = row.first_child("Structure") {
                if !child_type.is_empty() {
                    return Err(illegal(
                        "A CE field cannot define and reference two child structures.",
                    ));
                }
                child_type = parse_one_structure(nested, 2, all, names, total_fields)?;
            }
            if !child_type.is_empty() && !ce_type.eq_ignore_ascii_case("vtPointer") {
                return Err(illegal(
                    "Only CE pointer fields can reference child structures.",
                ));
            }
            let child_start = if !row.attr("ChildStructStart").is_empty() {
                parse_nonnegative(row.attr("ChildStructStart"), "child structure offset")?
            } else {
                0
            };
            if child_type.is_empty() && child_start != 0 {
                return Err(illegal("A child structure offset requires a child layout."));
            }
            if child_start > 1024 * 1024 {
                return Err(illegal("CE child structure offset exceeds 1 MiB."));
            }
            let mut bit_start = 0i32;
            let mut bit_size = 0i32;
            if ce_type.eq_ignore_ascii_case("vtBinary") || ce_type.eq_ignore_ascii_case("Binary") {
                let bs = if !row.attr("BitStart").is_empty() {
                    row.attr("BitStart").to_owned()
                } else {
                    row.child_text("BitStart")
                };
                let bz = if !row.attr("BitLength").is_empty() {
                    row.attr("BitLength").to_owned()
                } else if !row.attr("BitSize").is_empty() {
                    row.attr("BitSize").to_owned()
                } else {
                    let t = row.child_text("BitLength");
                    if !t.is_empty() {
                        t
                    } else {
                        row.child_text("BitSize")
                    }
                };
                bit_start = parse_nonnegative(if bs.is_empty() { "0" } else { &bs }, "bit start")?;
                bit_size = parse_positive(&bz, "bit length")?;
                if width > 8 || i64::from(bit_start) + i64::from(bit_size) > i64::from(width) * 8 {
                    return Err(illegal("CE binary field bits exceed its byte size."));
                }
            }
            if field_name.is_empty() {
                field_name = format!("field_{:x}", offset as u32);
            }
            (
                field_name,
                ce_type,
                display,
                offset,
                width,
                repeats,
                child_type,
                child_start,
                bit_start,
                bit_size,
            )
        } else {
            let mut field_name = row.child_text("Description");
            let offset = parse_nonnegative(&row.child_text("Offset"), "field offset")?;
            let old_type = parse_signed(&row.child_text("Structurenr"), "legacy CE field type")?;
            let (ce_type, display) = legacy_structure_type(old_type)?;
            let bs = row.child_text("Bytesize");
            let width = if bs.is_empty() {
                default_width(ce_type)?
            } else {
                parse_positive(&bs, "field byte size")?
            };
            if field_name.is_empty() {
                field_name = format!("field_{:x}", offset as u32);
            }
            (
                field_name,
                ce_type.to_owned(),
                display.to_owned(),
                offset,
                width,
                1,
                String::new(),
                0,
                0,
                0,
            )
        };
        if !valid_structure_name(&field_name)
            || repeats > 256
            || fields.len() + repeats as usize > 256
        {
            return Err(illegal(format!(
                "Invalid field name or too many fields in {name}."
            )));
        }
        let mapped = map_ce_structure_type(&ce_type, width, &display)?;
        for repeat in 0..repeats {
            let at = i64::from(offset) + i64::from(width) * i64::from(repeat);
            let end = at + i64::from(width);
            if end > 1024 * 1024 {
                return Err(illegal(format!("Structure {name} exceeds 1 MiB.")));
            }
            let rname = if repeats == 1 {
                field_name.clone()
            } else {
                format!("{field_name}[{repeat}]")
            };
            fields.push(CtStructureField {
                name: rname,
                field_type: mapped.clone(),
                display: display.clone(),
                offset: at as i32,
                width,
                child_type: child_type.clone(),
                child_start,
                bit_start,
                bit_size,
            });
            size = size.max(end as i32);
        }
    }
    if fields.is_empty() || *total_fields + fields.len() > 4096 {
        return Err(illegal(
            "CE structure file must contain fields and no more than 4,096 total fields.",
        ));
    }
    *total_fields += fields.len();
    all.push(CtStructure {
        name: name.clone(),
        size,
        fields,
    });
    Ok(name)
}

fn map_ce_structure_type(ce: &str, size: i32, display: &str) -> Result<String, JavaError> {
    let t = ce.to_ascii_lowercase();
    let (base, fixed): (String, i32) = match t.as_str() {
        "vtbyte" => ("uint8".into(), 1),
        "vtword" => ("uint16".into(), 2),
        "vtdword" => ("uint32".into(), 4),
        "vtqword" => ("uint64".into(), 8),
        "vtsingle" => ("float".into(), 4),
        "vtdouble" => ("double".into(), 8),
        "vtbinary" | "binary" => {
            if !(1..=8).contains(&size) {
                return Err(illegal("CE binary field size must be 1–8 bytes."));
            }
            ("binary".into(), 0)
        }
        "vtpointer" => {
            if size != 4 && size != 8 {
                return Err(illegal("CE pointer size must be 4 or 8 bytes."));
            }
            (format!("pointer{}", size * 8), 0)
        }
        "vtstring" => {
            if size > 65535 {
                return Err(illegal("CE string field is too large."));
            }
            (format!("utf8[{size}]"), 0)
        }
        "vtunicodestring" => {
            if (size & 1) != 0 || size > 65534 {
                return Err(illegal(
                    "CE Unicode string size must be even and at most 65,534 bytes.",
                ));
            }
            (format!("utf16[{size}]"), 0)
        }
        "vtbytearray" => {
            if size > 65535 {
                return Err(illegal("CE byte array field is too large."));
            }
            (format!("bytes[{size}]"), 0)
        }
        _ => {
            return Err(illegal(format!(
                "Unsupported CE structure field type: {ce}"
            )));
        }
    };
    if fixed > 0 && size != fixed {
        return Err(illegal(format!(
            "CE field type {ce} requires {fixed} bytes."
        )));
    }
    if display.eq_ignore_ascii_case("signed integer") {
        match base.as_str() {
            "uint8" => return Ok("int8".into()),
            "uint16" => return Ok("int16".into()),
            "uint32" => return Ok("int32".into()),
            "uint64" => return Ok("int64".into()),
            _ => {}
        }
    }
    if !display.is_empty()
        && !display.eq_ignore_ascii_case("unsigned integer")
        && !display.eq_ignore_ascii_case("signed integer")
        && !display.eq_ignore_ascii_case("hexadecimal")
    {
        return Err(illegal(format!("Unsupported CE display method: {display}")));
    }
    Ok(base)
}

fn legacy_structure_type(code: i32) -> Result<(&'static str, &'static str), JavaError> {
    Ok(match code {
        -1 => ("vtByte", "unsigned integer"),
        -2 => ("vtByte", "signed integer"),
        -3 => ("vtByte", "hexadecimal"),
        -4 => ("vtWord", "unsigned integer"),
        -5 => ("vtWord", "signed integer"),
        -6 => ("vtWord", "hexadecimal"),
        -7 => ("vtDword", "unsigned integer"),
        -8 => ("vtDword", "signed integer"),
        -9 => ("vtDword", "hexadecimal"),
        -10 => ("vtQword", "unsigned integer"),
        -11 => ("vtQword", "hexadecimal"),
        -12 => ("vtSingle", "unsigned integer"),
        -13 => ("vtDouble", "unsigned integer"),
        -14 => ("vtString", "unsigned integer"),
        -15 => ("vtUnicodeString", "unsigned integer"),
        _ => {
            return Err(illegal(format!("Unsupported legacy CE field code: {code}")));
        }
    })
}

fn default_width(t: &str) -> Result<i32, JavaError> {
    match t {
        "vtByte" => Ok(1),
        "vtWord" => Ok(2),
        "vtDword" | "vtSingle" => Ok(4),
        "vtQword" | "vtDouble" => Ok(8),
        _ => Err(illegal("Legacy CE field is missing its byte size.")),
    }
}

fn parse_nonnegative(value: &str, label: &str) -> Result<i32, JavaError> {
    match value.parse::<i32>() {
        Ok(n) if n >= 0 => Ok(n),
        _ => Err(illegal(format!("Invalid {label}."))),
    }
}

fn parse_positive(value: &str, label: &str) -> Result<i32, JavaError> {
    let n = parse_nonnegative(value, label)?;
    if n < 1 {
        return Err(illegal(format!("Invalid {label}.")));
    }
    Ok(n)
}

fn parse_signed(value: &str, label: &str) -> Result<i32, JavaError> {
    value
        .parse::<i32>()
        .map_err(|_| illegal(format!("Invalid {label}.")))
}

fn valid_structure_name(n: &str) -> bool {
    let t = java::trim(n);
    !t.is_empty() && n.encode_utf16().count() <= 64 && !n.chars().any(char::is_control)
}

pub fn parse(xml: Option<&str>) -> Result<Vec<CtEntry>, JavaError> {
    let result = parse_for_import(xml)?;
    if result.skipped > 0 {
        return Err(illegal(format!(
            "Unsupported CE entries: {} (first: {}).",
            result.skipped, result.first_skipped
        )));
    }
    Ok(result.entries)
}

pub fn parse_for_import(xml: Option<&str>) -> Result<CtImport, JavaError> {
    let Some(xml) = xml else {
        return Err(illegal("CE table exceeds 32 MiB."));
    };
    if xml.encode_utf16().count() > 32 * 1024 * 1024 {
        return Err(illegal("CE table exceeds 32 MiB."));
    }
    import_from_dom(parse_xml(xml)?)
}

// helper: Android supplies its already parsed document so exceptions retain their real reader.
pub fn import_from_dom(root: XmlElement) -> Result<CtImport, JavaError> {
    if root.name != "CheatTable" {
        return Err(illegal("Not a Cheat Engine .CT XML file."));
    }
    let mut out = Vec::new();
    let mut skipped = 0i32;
    let mut first_skipped = String::new();
    for n in &root.children {
        if let XmlNode::Element(el) = n
            && el.name == "CheatEntries"
        {
            collect_entries(el, "", &mut out, &mut skipped, &mut first_skipped);
        }
    }
    Ok(CtImport {
        entries: out,
        skipped,
        first_skipped,
    })
}

fn collect_entries(
    container: &XmlElement,
    prefix: &str,
    out: &mut Vec<CtEntry>,
    skipped: &mut i32,
    first_skipped: &mut String,
) {
    for n in &container.children {
        let XmlNode::Element(el) = n else { continue };
        if el.name != "CheatEntry" {
            continue;
        }
        let mut entry = CtEntry::default();
        let desc = strip_quotes(&el.child_text("Description"));
        entry.group_path = prefix.to_owned();
        entry.description = desc.clone();
        let vt = el.child_text("VariableType");
        if !vt.is_empty() {
            entry.variable_type = vt;
        }
        entry.address = el.child_text("Address");
        entry.show_as_hex = el.child_text("ShowAsHex") == "1";
        let signed = el.child_text("ShowAsSigned");
        if !signed.is_empty() {
            entry.signed = signed == "1";
        }
        entry.assembler_script = el.child_text("AssemblerScript");
        if let Some(state) = el.first_child("LastState") {
            let last = state.attr("Value");
            if !last.is_empty() {
                entry.last_value = last.to_owned();
            }
            entry.active = state.attr("Activated") == "1";
        }
        if let Some(dd) = el.first_child("DropDownList") {
            entry.drop_down_spec = normalize_drop_down(Some(&dd.text_content()));
            entry.drop_down_read_only = flag(dd, "ReadOnly", false);
            entry.drop_down_description_only = flag(dd, "DescriptionOnly", false);
            entry.display_value_as_item = flag(dd, "DisplayValueAsItem", false);
        }
        entry.offsets = parse_offsets(el);
        parse_hotkeys(el, &mut entry);
        let mut unsupported = if !entry.assembler_script.is_empty() {
            format!("Auto Assembler entry: {desc}")
        } else if entry.hotkey_overflow {
            format!("Entry has more than 32 hotkeys: {desc}")
        } else {
            String::new()
        };
        if !entry.address.is_empty() {
            let absolute = is_hex_range(&entry.address);
            let pointer = entry.offsets.as_ref().is_some_and(|o| !o.is_empty())
                && is_module_plus_hex(&entry.address);
            if unsupported.is_empty() && !absolute && !pointer {
                unsupported = format!("Unsupported address expression: {}", entry.address);
            }
            if unsupported.is_empty() && map_variable_type(&entry.variable_type) < 0 {
                unsupported = format!("Unsupported CE type {}: {desc}", entry.variable_type);
            }
            if unsupported.is_empty() {
                out.push(entry);
            } else {
                *skipped += 1;
                if first_skipped.is_empty() {
                    *first_skipped = truncate_skipped(&unsupported);
                }
            }
        } else if !unsupported.is_empty() {
            *skipped += 1;
            if first_skipped.is_empty() {
                *first_skipped = truncate_skipped(&unsupported);
            }
        }
        for s in &el.children {
            if let XmlNode::Element(sub) = s
                && sub.name == "CheatEntries"
            {
                let next_prefix = if prefix.is_empty() {
                    desc.clone()
                } else {
                    format!("{prefix} / {desc}")
                };
                collect_entries(sub, &next_prefix, out, skipped, first_skipped);
            }
        }
    }
}

fn truncate_skipped(s: &str) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.len() > 160 {
        format!("{}...", String::from_utf16_lossy(&units[..157]))
    } else {
        s.to_owned()
    }
}

fn is_hex_range(s: &str) -> bool {
    let hex = strip_0x(s);
    (1..=16).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_module_plus_hex(s: &str) -> bool {
    let Some(plus) = s.find('+') else {
        return false;
    };
    let left = &s[..plus];
    let right = &s[plus + 1..];
    !left.is_empty() && !left.contains(['\r', '\n']) && is_hex_range(right)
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

fn flag(e: &XmlElement, name: &str, fallback: bool) -> bool {
    let v = java::trim(e.attr(name));
    if v.is_empty() {
        return fallback;
    }
    v == "1" || v.eq_ignore_ascii_case("true")
}

fn parse_offsets(el: &XmlElement) -> Option<Vec<i64>> {
    let offsets_el = el.first_child("Offsets")?;
    let mut list = Vec::new();
    for n in &offsets_el.children {
        if let XmlNode::Element(kid) = n
            && kid.name == "Offset"
        {
            let raw = kid.text_content();
            let txt = strip_0x(java::trim(&raw));
            let parsed = if let Some(neg) = txt.strip_prefix('-') {
                u64::from_str_radix(neg, 16)
                    .ok()
                    .map(|v| (v as i64).wrapping_neg())
            } else {
                u64::from_str_radix(txt, 16).ok().map(|v| v as i64)
            };
            if let Some(v) = parsed {
                list.push(v);
            }
        }
    }
    if list.is_empty() {
        return None;
    }
    list.reverse();
    Some(list)
}

fn parse_hotkeys(el: &XmlElement, entry: &mut CtEntry) {
    let Some(hotkeys_el) = el.first_child("Hotkeys") else {
        return;
    };
    let mut list = Vec::new();
    hotkeys_el.elements_by_tag("Hotkey", &mut list);
    if list.len() > 32 {
        entry.hotkey_overflow = true;
    }
    for hk in list.into_iter().take(32) {
        let action = hk.child_text("Action").to_ascii_lowercase();
        let hotkey_action = match action.as_str() {
            "set value" => 1,
            "increase value" => 2,
            "decrease value" => 3,
            "toggle activation allow increase" => 4,
            "toggle activation allow decrease" => 5,
            "activate" => 6,
            "deactivate" => 7,
            _ => 0,
        };
        let hotkey_value = hk.child_text("Value");
        let mut hotkey_modifiers = 0i32;
        let mut hotkey_key_code = 0i32;
        if let Some(keys) = hk.first_child("Keys") {
            let mut key_nodes = Vec::new();
            keys.elements_by_tag("Key", &mut key_nodes);
            let mut primary = 0i32;
            let mut valid = true;
            for k in key_nodes {
                let Ok(vk) = java::trim(&k.text_content()).parse::<i32>() else {
                    valid = false;
                    break;
                };
                let m = modifier(vk);
                if m != 0 {
                    hotkey_modifiers |= m;
                    continue;
                }
                let code = android_key(vk);
                if code == 0 || primary != 0 {
                    valid = false;
                    break;
                }
                primary = code;
            }
            hotkey_key_code = if valid { primary } else { 0 };
        }
        if hotkey_key_code > 0 {
            entry.hotkeys.push(Hotkey {
                key_code: hotkey_key_code,
                action: hotkey_action,
                modifiers: hotkey_modifiers,
                value: hotkey_value,
            });
        }
    }
    if let Some(first) = entry.hotkeys.first() {
        entry.hotkey_key_code = first.key_code;
        entry.hotkey_action = first.action;
        entry.hotkey_modifiers = first.modifiers;
        entry.hotkey_value = first.value.clone();
    }
}

fn modifier(vk: i32) -> i32 {
    match vk {
        16 | 160 | 161 => 1,
        17 | 162 | 163 => 2,
        18 | 164 | 165 => 4,
        _ => 0,
    }
}

pub fn android_key(vk: i32) -> i32 {
    if (0x41..=0x5a).contains(&vk) {
        return 29 + (vk - 0x41);
    }
    if (0x30..=0x39).contains(&vk) {
        return 7 + (vk - 0x30);
    }
    if (0x70..=0x7b).contains(&vk) {
        return 131 + (vk - 0x70);
    }
    if (0x7c..=0x87).contains(&vk) {
        return 326 + (vk - 0x7c);
    }
    if (0x60..=0x69).contains(&vk) {
        return 144 + (vk - 0x60);
    }
    match vk {
        8 => 67,
        9 => 61,
        12 => 28,
        13 => 66,
        19 => 121,
        20 => 115,
        27 => 111,
        32 => 62,
        33 => 92,
        34 => 93,
        35 => 123,
        36 => 122,
        37 => 21,
        38 => 19,
        39 => 22,
        40 => 20,
        44 => 120,
        45 => 124,
        46 => 112,
        91 => 117,
        92 => 118,
        93 => 82,
        106 => 155,
        107 => 157,
        109 => 156,
        110 => 158,
        111 => 154,
        144 => 143,
        145 => 116,
        186 => 74,
        187 => 70,
        188 => 55,
        189 => 69,
        190 => 56,
        191 => 76,
        192 => 68,
        219 => 71,
        220 => 73,
        221 => 72,
        222 => 75,
        _ => 0,
    }
}

pub fn virtual_key(key: i32) -> i32 {
    if (29..=54).contains(&key) {
        return 0x41 + (key - 29);
    }
    if (7..=16).contains(&key) {
        return 0x30 + (key - 7);
    }
    if (131..=142).contains(&key) {
        return 0x70 + (key - 131);
    }
    if (326..=337).contains(&key) {
        return 0x7c + (key - 326);
    }
    if (144..=153).contains(&key) {
        return 0x60 + (key - 144);
    }
    match key {
        67 => 8,
        61 => 9,
        28 => 12,
        66 => 13,
        121 => 19,
        115 => 20,
        111 => 27,
        62 => 32,
        92 => 33,
        93 => 34,
        123 => 35,
        122 => 36,
        21 => 37,
        19 => 38,
        22 => 39,
        20 => 40,
        120 => 44,
        124 => 45,
        112 => 46,
        117 => 91,
        118 => 92,
        82 => 93,
        155 => 106,
        157 => 107,
        156 => 109,
        158 => 110,
        154 => 111,
        143 => 144,
        116 => 145,
        74 => 186,
        70 => 187,
        55 => 188,
        69 => 189,
        56 => 190,
        76 => 191,
        68 => 192,
        71 => 219,
        73 => 220,
        72 => 221,
        75 => 222,
        _ => 0,
    }
}

pub fn hotkey_action_name(action: i32) -> &'static str {
    match action {
        1 => "Set Value",
        2 => "Increase Value",
        3 => "Decrease Value",
        4 => "Toggle Activation Allow Increase",
        5 => "Toggle Activation Allow Decrease",
        6 => "Activate",
        7 => "Deactivate",
        _ => "Toggle Activation",
    }
}

pub fn to_saved_entry(ce: &CtEntry) -> Result<crate::live_saved_list::Entry, JavaError> {
    use crate::{live_saved_list, live_value};
    let kind = map_variable_type(&ce.variable_type);
    let base = java::trim(&ce.address);
    let clean = base
        .strip_prefix("0x")
        .or_else(|| base.strip_prefix("0X"))
        .unwrap_or(base);
    let address = if clean.contains('+') || clean.is_empty() {
        0
    } else {
        crate::java::parse_unsigned_long_hex(&clean.encode_utf16().collect::<Vec<_>>()).unwrap_or(0)
    };
    let width = live_value::WIDTHS
        .get(kind as usize)
        .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(kind), live_value::WIDTHS.len()))?;
    let value =
        live_value::encode(&ce.last_value, kind, address).unwrap_or_else(|_| vec![0; *width]);
    let name = if ce.description.is_empty() {
        format!("CT_{address:X}")
    } else {
        String::from_utf16_lossy(&ce.description.encode_utf16().take(64).collect::<Vec<_>>())
    };
    let offsets = ce.offsets.clone().filter(|v| !v.is_empty());
    Ok(live_saved_list::Entry {
        name,
        address: address as i64,
        kind,
        original: value.clone(),
        value,
        pinned: false,
        interval: 1000,
        xor_key: String::new(),
        freeze_mode: 0,
        byte_order: 0,
        signed: ce.signed,
        low: None,
        high: None,
        pointer_base: if offsets.is_some() {
            base.to_owned()
        } else {
            String::new()
        },
        pointer_offsets: offsets,
        pointer_width: 8,
        hotkey_key_code: ce.hotkey_key_code,
        hotkey_action: ce.hotkey_action,
        hotkey_modifiers: 0,
        hotkey_value: ce.hotkey_value.clone(),
        hotkeys: ce
            .hotkeys
            .iter()
            .map(|h| live_saved_list::Hotkey {
                key_code: h.key_code,
                action: h.action,
                modifiers: h.modifiers,
                value: h.value.clone(),
            })
            .collect(),
        dropdown_spec: ce.drop_down_spec.clone(),
        dropdown_read_only: ce.drop_down_read_only,
        dropdown_description_only: ce.drop_down_description_only,
        display_value_as_item: ce.display_value_as_item,
        table_group_path: ce.group_path.clone(),
        table_activation_hint: ce.active,
    })
}

// Live session state (resolved pointer and held value) is not part of the saved list.
pub fn to_xml(
    entries: &[(&crate::live_saved_list::Entry, i64, bool)],
) -> Result<String, JavaError> {
    use std::fmt::Write;
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable CheatEngineTableVersion=\"45\">\n  <CheatEntries>\n",
    );
    let mut id = 1;
    let mut hotkey_id = 0;
    for &(e, resolved, held) in entries {
        let mut groups: Vec<_> = e.table_group_path.split(" / ").collect();
        while groups.last() == Some(&"") {
            groups.pop();
        }
        let mut pad = String::from("        ");
        for group in &groups {
            writeln!(out,"{pad}<CheatEntry>\n{pad}  <ID>{id}</ID>\n{pad}  <Description>\"{}\"</Description>\n{pad}  <GroupHeader>1</GroupHeader>\n{pad}  <CheatEntries>",escape_xml(group)).unwrap();
            id += 1;
            pad.push_str("  ");
        }
        let offsets = e.pointer_offsets.as_deref().unwrap_or_default();
        let address = if !offsets.is_empty() && !e.pointer_base.is_empty() {
            e.pointer_base.clone()
        } else {
            format!("{:X}", e.address)
        };
        let effective = if !offsets.is_empty() && resolved != 0 {
            resolved
        } else {
            e.address
        };
        let key: Vec<u16> = e.xor_key.encode_utf16().collect();
        let display = crate::live_value::display_keyed(
            &e.value,
            e.kind,
            e.address as u64,
            e.signed,
            e.byte_order,
            Some(&key),
        )?;
        writeln!(
            out,
            "{pad}<CheatEntry>\n{pad}  <ID>{id}</ID>\n{pad}  <Description>\"{}\"</Description>",
            escape_xml(&e.name)
        )
        .unwrap();
        id += 1;
        writeln!(out,"{pad}  <VariableType>{}</VariableType>\n{pad}  <Address>{}</Address>\n{pad}  <ShowAsSigned>{}</ShowAsSigned>",ce_variable_type(e.kind),escape_xml(&address),u8::from(e.signed)).unwrap();
        writeln!(
            out,
            "{pad}  <LastState RealAddress=\"{effective:X}\" Value=\"{}\" Activated=\"{}\"/>",
            escape_xml(&display),
            u8::from(held || e.table_activation_hint)
        )
        .unwrap();
        if !offsets.is_empty() {
            writeln!(out, "{pad}  <Offsets>").unwrap();
            for offset in offsets.iter().rev() {
                writeln!(out, "{pad}    <Offset>{offset:X}</Offset>").unwrap();
            }
            writeln!(out, "{pad}  </Offsets>").unwrap();
        }
        if !e.dropdown_spec.is_empty() {
            writeln!(out,"{pad}  <DropDownList ReadOnly=\"{}\" DescriptionOnly=\"{}\" DisplayValueAsItem=\"{}\">{}</DropDownList>",u8::from(e.dropdown_read_only),u8::from(e.dropdown_description_only),u8::from(e.display_value_as_item),escape_xml(&e.dropdown_spec.replace(';',"\n"))).unwrap();
        }
        let mut keys = e.hotkeys.clone();
        if keys.is_empty() && e.hotkey_key_code > 0 {
            keys.push(crate::live_saved_list::Hotkey {
                key_code: e.hotkey_key_code,
                action: e.hotkey_action,
                modifiers: e.hotkey_modifiers,
                value: e.hotkey_value.clone(),
            });
        }
        let mut opened = false;
        for key in keys {
            let vk = virtual_key(key.key_code);
            if vk == 0 {
                continue;
            }
            if !opened {
                writeln!(out, "{pad}  <Hotkeys>").unwrap();
                opened = true;
            }
            write!(
                out,
                "{pad}    <Hotkey><Action>{}</Action><Keys>",
                hotkey_action_name(key.action)
            )
            .unwrap();
            for (mask, k) in [(2, 17), (1, 16), (4, 18)] {
                if key.modifiers & mask != 0 {
                    write!(out, "<Key>{k}</Key>").unwrap();
                }
            }
            write!(out, "<Key>{vk}</Key></Keys>").unwrap();
            if !key.value.is_empty() {
                write!(out, "<Value>{}</Value>", escape_xml(&key.value)).unwrap();
            }
            writeln!(out, "<ID>{hotkey_id}</ID></Hotkey>").unwrap();
            hotkey_id += 1;
        }
        if opened {
            writeln!(out, "{pad}  </Hotkeys>").unwrap();
        }
        writeln!(out, "{pad}</CheatEntry>").unwrap();
        for _ in groups {
            pad.truncate(pad.len() - 2);
            writeln!(out, "{pad}</CheatEntries>\n{pad}</CheatEntry>").unwrap();
        }
    }
    out.push_str("  </CheatEntries>\n</CheatTable>\n");
    Ok(out)
}

pub fn map_variable_type(vt: &str) -> i32 {
    match java::trim(vt).to_ascii_lowercase().as_str() {
        "byte" | "1 byte" | "unsigned byte" | "unsigned char" | "int8" | "int8_t" | "uint8"
        | "uint8_t" | "signed int8" | "unsigned int8" | "signed byte" | "signed char" => 0,
        "2 bytes" | "2 byte" | "word" | "short" | "short int" | "unsigned short"
        | "signed short" | "int16" | "int16_t" | "uint16" | "uint16_t" | "signed int16"
        | "unsigned int16" => 1,
        "4 bytes" | "4 byte" | "dword" | "long" | "signed long" | "unsigned long" | "int"
        | "signed int" | "unsigned int" | "integer" | "signed integer" | "int32" | "int32_t"
        | "uint32" | "uint32_t" | "signed int32" | "unsigned int32" | "unsigned integer" => 2,
        "8 bytes" | "qword" | "long long" | "signed long long" | "unsigned long long" | "int64"
        | "int64_t" | "uint64" | "uint64_t" | "signed int64" | "unsigned int64" => 3,
        "float" => 4,
        "double" => 5,
        _ => -1,
    }
}

pub fn ce_variable_type(kind: i32) -> &'static str {
    match kind {
        0 => "Byte",
        1 => "2 Bytes",
        3 => "8 Bytes",
        4 => "Float",
        5 => "Double",
        _ => "4 Bytes",
    }
}

pub fn normalize_drop_down(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    let t = java::trim(raw);
    if t.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for line in t.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let lt = java::trim(line);
        if lt.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(lt);
    }
    out
}

pub fn strip_quotes(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

pub fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_roundtrip_f1_to_f24() {
        for vk in [
            0x41, 0x5a, 0x30, 0x39, 0x70, 0x7b, 0x7c, 0x87, 0x60, 0x69, 8, 13, 27, 222,
        ] {
            let android = android_key(vk);
            assert_ne!(android, 0);
            assert_eq!(virtual_key(android), vk);
        }
    }

    #[test]
    fn parse_ct_with_nested_group_offsets_and_skip() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Player"</Description>
      <CheatEntries>
        <CheatEntry>
          <Description>"HP"</Description>
          <VariableType>4 Bytes</VariableType>
          <Address>libgame.so+1234</Address>
          <Offsets><Offset>10</Offset><Offset>4</Offset></Offsets>
          <LastState Value="99" Activated="1"/>
          <Hotkeys>
            <Hotkey><Action>Set Value</Action><Keys><Key>17</Key><Key>112</Key></Keys><Value>100</Value></Hotkey>
          </Hotkeys>
        </CheatEntry>
        <CheatEntry>
          <Description>"Script"</Description>
          <Address>0</Address>
          <AssemblerScript>nop</AssemblerScript>
        </CheatEntry>
      </CheatEntries>
    </CheatEntry>
  </CheatEntries>
</CheatTable>"#;
        let res = parse_for_import(Some(xml)).expect("import");
        assert_eq!(res.skipped, 1);
        assert_eq!(res.entries.len(), 1);
        let e = &res.entries[0];
        assert_eq!(e.group_path, "Player");
        assert_eq!(e.description, "HP");
        assert_eq!(e.offsets, Some(vec![4, 16]));
        assert_eq!(e.last_value, "99");
        assert!(e.active);
        assert_eq!(e.hotkey_key_code, 131); // KEYCODE_F1
        assert_eq!(e.hotkey_modifiers, 2); // Ctrl
        assert_eq!(e.hotkey_action, 1); // Set Value
    }
}
