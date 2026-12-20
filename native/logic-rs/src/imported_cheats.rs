use crate::emulator_memory::{self, Bank};
use crate::java::JavaError;
use std::collections::HashMap;

pub const MAX_WRITES: usize = 4096;
pub const ROM_PATCH: &str = "Game Genie / ROM patch: it changes cartridge ROM reads, which RetroShark cannot patch safely. Enable it in the emulator's cheat menu.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub game: String,
    pub source: String,
    pub problem: Option<String>,
    pub format: Option<String>,
    pub profile: bool,
    pub big_endian: bool,
    pub profile_kind: i32,
    pub offset: i64,
    pub value: i64,
    pub codes: Vec<Vec<i64>>,
    pub tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub address: i64,
    pub kind: i32,
    pub value: Vec<u8>,
}

fn illegal(msg: &str) -> JavaError {
    JavaError::new("IllegalArgumentException", msg)
}

fn err_text(err: &JavaError) -> String {
    err.message
        .as_deref()
        .map(String::from_utf16_lossy)
        .unwrap_or_default()
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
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

fn is_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_alnum_4_4(s: &str) -> bool {
    s.len() == 9
        && s.as_bytes()[4] == b'-'
        && s[..4].bytes().all(|b| b.is_ascii_alphanumeric())
        && s[5..].bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_hex_3_3_opt(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts
            .iter()
            .all(|p| p.len() == 3 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_nes_gg(s: &str) -> bool {
    let alpha = b"APZLGITYEOXUKSVN";
    (s.len() == 6 || s.len() == 8) && s.bytes().all(|b| alpha.contains(&b.to_ascii_uppercase()))
}

fn is_hex_4_2(s: &str) -> bool {
    s.len() == 7
        && s.as_bytes()[4] == b'-'
        && s[..4].bytes().all(|b| b.is_ascii_hexdigit())
        && s[5..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_raw_token(s: &str) -> bool {
    let mut parts = s.split([':', '?']);
    let Some(first) = parts.next() else {
        return false;
    };
    if !is_hex(first, 4, 10) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    rest.len() <= 2 && rest.iter().all(|p| is_hex(p, 1, 4))
}

fn is_dolphin_onframe(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return false;
    }
    let a = parts[0]
        .strip_prefix("0x")
        .or_else(|| parts[0].strip_prefix("0X"));
    let t = parts[1].to_ascii_lowercase();
    let v = parts[2]
        .strip_prefix("0x")
        .or_else(|| parts[2].strip_prefix("0X"));
    a.is_some_and(|h| is_hex(h, 8, 8))
        && matches!(t.as_str(), "byte" | "word" | "dword")
        && v.is_some_and(|h| is_hex(h, 1, 8))
}

fn is_valid_token(t: &str) -> bool {
    is_raw_token(t)
        || is_alnum_4_4(t)
        || is_hex_4_2(t)
        || is_hex_3_3_opt(t)
        || is_nes_gg(t)
        || is_dolphin_onframe(t)
}

fn is_encrypted_ar(t: &str) -> bool {
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 4
        && parts[2].len() == 5
        && parts
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn match_pair(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_whitespace();
    let a = strip_0x(parts.next()?);
    let b = strip_0x(parts.next()?);
    if parts.next().is_some() || !is_hex(a, 8, 8) || !is_hex(b, 4, 8) {
        return None;
    }
    Some((
        u64::from_str_radix(a, 16).ok()?,
        u64::from_str_radix(b, 16).ok()?,
    ))
}

pub fn rom_only(t: &str) -> bool {
    if is_nes_gg(t) && !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if is_hex_3_3_opt(t) {
        return true;
    }
    is_alnum_4_4(t)
        && !(t[..4].bytes().all(|b| b.is_ascii_hexdigit())
            && t[5..].bytes().all(|b| b.is_ascii_hexdigit()))
}

fn flag_rom_only(e: &mut Entry) {
    if e.problem.is_some() || !e.codes.is_empty() || e.tokens.is_empty() {
        return;
    }
    if e.tokens.iter().all(|t| rom_only(t)) {
        e.problem = Some(ROM_PATCH.into());
    }
}

fn add_code_line(e: &mut Entry, line: &str) -> Result<(), JavaError> {
    if e.codes.len() + e.tokens.len() >= 512 {
        return Err(illegal("Cheat exceeds 512 code lines."));
    }
    if let Some((a, b)) = match_pair(line) {
        e.codes.push(vec![a as i64, b as i64]);
        return Ok(());
    }
    let token: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if is_encrypted_ar(&token) {
        return Err(illegal(
            "Encrypted Action Replay code: decrypt it in Dolphin first (Dolphin shows the decrypted lines).",
        ));
    }
    if !is_valid_token(&token) {
        let preview = if token.encode_utf16().count() > 24 {
            let u: Vec<u16> = token.encode_utf16().take(24).collect();
            format!("{}…", String::from_utf16_lossy(&u))
        } else {
            token
        };
        return Err(illegal(&format!("Unsupported code syntax: {preview}")));
    }
    let mut upper = token.to_ascii_uppercase();
    if upper.starts_with("0X") {
        upper = format!(
            "0x{}",
            upper[2..]
                .replace(":0X", ":0x")
                .replace(":BYTE:", ":byte:")
                .replace(":WORD:", ":word:")
                .replace(":DWORD:", ":dword:")
        );
    }
    e.tokens.push(upper);
    Ok(())
}

fn has_cheats_eq(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..].starts_with(b"cheats") {
            let before_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut j = i + 6;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if before_ok && bytes.get(j) == Some(&b'=') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_cwcheat_header(text: &str) -> bool {
    text.split('\n').any(|raw| {
        let l = raw.trim_start();
        let b = l.as_bytes();
        b.len() >= 3 && b[0] == b'_' && b[1] == b'C' && b[2].is_ascii_digit()
    })
}

pub fn parse_any(text: &str, source: &str) -> Result<Vec<Entry>, JavaError> {
    let mut entries = if has_cheats_eq(text) {
        parse_profile(text, source)?
    } else if has_cwcheat_header(text) {
        parse_cwcheat(text, source)?
    } else {
        parse_native(text, source)?
    };
    if entries.is_empty() {
        entries.push(Entry {
            id: format!("{source}:file"),
            name: source.to_owned(),
            source: source.to_owned(),
            problem: Some("Blank template or unsupported database/code format. Edit/export with the target emulator; no live writes are available.".into()),
            ..Entry::default()
        });
    }
    Ok(entries)
}

// java: parse
pub fn parse_cwcheat(input: &str, source: &str) -> Result<Vec<Entry>, JavaError> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut current: Option<usize> = None;
    let mut game = String::new();
    let mut number = 0i32;
    let mut data_next = false;
    for raw in input.replace('\u{feff}', "").split('\n') {
        let line = jtrim(raw);
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("_S ") {
            game = jtrim(rest).to_owned();
            current = None;
        } else if let Some(rest) = line.strip_prefix("_G ") {
            if !game.is_empty() {
                game.push_str(" · ");
            }
            game.push_str(jtrim(rest));
        } else if line.len() >= 3
            && line.as_bytes()[0] == b'_'
            && line.as_bytes()[1] == b'C'
            && line.as_bytes()[2].is_ascii_digit()
        {
            if entries.len() >= 4096 {
                return Err(illegal("Cheat file exceeds 4096 entries."));
            }
            let units: Vec<_> = line.encode_utf16().collect();
            let name = if units.len() > 4 {
                jtrim(&String::from_utf16_lossy(&units[4..])).to_owned()
            } else {
                "Unnamed cheat".into()
            };
            entries.push(Entry {
                id: format!("{source}:{number}"),
                source: source.to_owned(),
                game: game.clone(),
                name,
                ..Entry::default()
            });
            number += 1;
            current = Some(entries.len() - 1);
            data_next = false;
        } else if let Some(idx) = current
            && let Some(rest) = line.strip_prefix("_L ")
        {
            let cur = &mut entries[idx];
            let words: Vec<&str> = jtrim(rest).split(' ').filter(|s| !s.is_empty()).collect();
            let parsed = if words.len() == 2 && cur.codes.len() < 128 {
                let a = u64::from_str_radix(strip_0x(words[0]), 16).ok();
                let b = u64::from_str_radix(strip_0x(words[1]), 16).ok();
                match (a, b) {
                    (Some(a), Some(b)) if (a >> 32) == 0 && (b >> 32) == 0 => Some((a, b)),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((a, b)) = parsed {
                cur.codes.push(vec![a as i64, b as i64]);
                if data_next {
                    data_next = false;
                } else {
                    let kind = (a >> 28) as i32;
                    if kind == 4 || kind == 8 {
                        data_next = true;
                    } else if kind > 2 {
                        cur.problem = Some(
                            "Conditional or pointer CWCheat code: it needs the emulator's cheat engine"
                                .into(),
                        );
                    }
                }
            } else {
                cur.problem = Some("Malformed or oversized cheat entry".into());
            }
        } else if let Some(idx) = current {
            entries[idx].problem = Some("Unsupported cheat syntax".into());
        }
    }
    Ok(entries)
}

fn parse_number(input: Option<&str>) -> Result<i64, JavaError> {
    let Some(raw) = input else {
        return Err(illegal("Missing profile number."));
    };
    let t = jtrim(raw);
    let val = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16)
    } else {
        t.parse::<u64>()
    };
    val.map(|v| v as i64)
        .map_err(|_| JavaError::new("NumberFormatException", t))
}

pub fn parse_profile(input: &str, source: &str) -> Result<Vec<Entry>, JavaError> {
    let mut fields: HashMap<String, String> = HashMap::new();
    for raw in input.replace('\u{feff}', "").split('\n') {
        let line = jtrim(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(illegal("Invalid profile line."));
        };
        let mut value = jtrim(&line[eq + 1..]).to_owned();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = value[1..value.len() - 1].to_owned();
        }
        fields.insert(jtrim(&line[..eq]).to_owned(), value);
    }
    let count = parse_number(fields.get("cheats").map(String::as_str))?;
    if !(0..=4096).contains(&count) {
        return Err(illegal("Profile limit 4096 cheats."));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count {
        let prefix = format!("cheat{i}_");
        let name = fields
            .get(&format!("{prefix}desc"))
            .cloned()
            .unwrap_or_else(|| format!("Cheat {}", i + 1));
        let code = fields
            .get(&format!("{prefix}code"))
            .map(|s| jtrim(s))
            .unwrap_or("");
        let handler = match fields.get(&format!("{prefix}handler")) {
            Some(v) => parse_number(Some(v))?,
            None => 0,
        };
        if !code.is_empty() && handler != 1 {
            let mut e = Entry {
                id: format!("{source}:{i}"),
                source: source.to_owned(),
                game: "RetroArch cheats".into(),
                name,
                format: Some("native".into()),
                ..Entry::default()
            };
            for part in code.split('+') {
                let p = jtrim(part);
                if p.is_empty() {
                    continue;
                }
                if let Err(err) = add_code_line(&mut e, p) {
                    let msg = err_text(&err);
                    e.problem = Some(if msg.is_empty() {
                        "Malformed code".into()
                    } else {
                        msg
                    });
                }
            }
            flag_rom_only(&mut e);
            if e.codes.is_empty() && e.tokens.is_empty() && e.problem.is_none() {
                e.problem = Some("Empty cheat".into());
            }
            entries.push(e);
            continue;
        }
        let width = parse_number(
            fields
                .get(&format!("{prefix}memory_search_size"))
                .map(String::as_str)
                .or(Some("3")),
        )? as i32;
        let offset = parse_number(
            fields
                .get(&format!("{prefix}address"))
                .map(String::as_str)
                .or(Some("0")),
        )?;
        let value = parse_number(
            fields
                .get(&format!("{prefix}value"))
                .map(String::as_str)
                .or(Some("0")),
        )?;
        let big_endian = fields
            .get(&format!("{prefix}big_endian"))
            .is_some_and(|s| s == "true" || s == "1");
        let cheat_type = parse_number(
            fields
                .get(&format!("{prefix}cheat_type"))
                .map(String::as_str)
                .or(Some("0")),
        )?;
        let repeat = parse_number(
            fields
                .get(&format!("{prefix}repeat_count"))
                .map(String::as_str)
                .or(Some("1")),
        )?;
        let problem = if handler != 1 || cheat_type != 1 || !(3..=5).contains(&width) || repeat != 1
        {
            Some("Complex/emulator-handled profile rule: it needs RetroArch's cheat engine".into())
        } else {
            None
        };
        entries.push(Entry {
            id: format!("{source}:{i}"),
            source: source.to_owned(),
            game: "RetroArch profile".into(),
            name,
            profile: true,
            profile_kind: width - 3,
            offset,
            value,
            big_endian,
            problem,
            ..Entry::default()
        });
    }
    Ok(entries)
}

fn is_dolphin_section(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    for base in ["actionreplay", "gecko", "onframe"] {
        if low == base
            || low == format!("{base}_enabled")
            || low == format!("{base}_disabled")
            || low == format!("{base}_retroachievements_verified")
        {
            return true;
        }
    }
    matches!(
        low.as_str(),
        "core" | "emustate" | "speedhacks" | "wii" | "dsp" | "controls" | "patches"
    ) || low == "video"
        || low.starts_with("video_")
}

fn is_cheat_section(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "actionreplay" | "gecko" | "onframe"
    )
}

fn is_switch_line(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    (words.len() == 3 || words.len() == 4) && words.iter().all(|w| is_hex(w, 8, 8))
}

fn add_pnach(e: &mut Entry, line: &str) -> Result<(), JavaError> {
    let body = line.split("//").next().unwrap_or(line);
    let f: Vec<&str> = jtrim(&body[6..]).split(',').collect();
    if f.len() != 5 || !matches!(jtrim(f[0]), "0" | "1") || !jtrim(f[1]).eq_ignore_ascii_case("EE")
    {
        return Err(illegal("Only EE patches are supported."));
    }
    let mut address = u64::from_str_radix(jtrim(f[2]), 16)
        .map_err(|_| JavaError::new("NumberFormatException", jtrim(f[2])))?
        as i64;
    let value = u64::from_str_radix(jtrim(f[4]), 16)
        .map_err(|_| JavaError::new("NumberFormatException", jtrim(f[4])))? as i64;
    let kind = jtrim(f[3]).to_ascii_lowercase();
    let width = if kind == "extended" {
        let op = ((address as u64) >> 28) as i32;
        let w = match op {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => {
                return Err(illegal(&format!(
                    "Extended PNACH code type {op:X} is conditional or dynamic."
                )));
            }
        };
        address &= 0x01ff_ffff;
        w
    } else {
        match kind.as_str() {
            "byte" => 1,
            "short" => 2,
            "word" => 4,
            "double" => 8,
            _ => return Err(illegal("Unsupported PNACH patch type.")),
        }
    };
    if e.codes.len() >= 512 {
        return Err(illegal("Entry exceeds 512 lines."));
    }
    e.codes.push(vec![address, value, width]);
    e.format = Some("pnach".into());
    Ok(())
}

pub fn parse_native(input: &str, source: &str) -> Result<Vec<Entry>, JavaError> {
    let mut result: Vec<Entry> = Vec::new();
    let mut current: Option<usize> = None;
    let mut skip_section = false;
    for raw in input.replace('\u{feff}', "").split('\n') {
        let line = jtrim(raw);
        if line.is_empty()
            || line.starts_with("//")
            || line.starts_with('#')
            || line.starts_with(';')
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = jtrim(&line[1..line.len() - 1]);
            if is_dolphin_section(section) {
                skip_section = !is_cheat_section(section);
                current = None;
                continue;
            }
        }
        if skip_section {
            continue;
        }
        if line.starts_with('*') {
            continue;
        }
        if (line.starts_with('[') && line.ends_with(']'))
            || (line.starts_with('{') && line.ends_with('}'))
            || line.starts_with('$')
        {
            let name = if let Some(rest) = line.strip_prefix('$') {
                jtrim(rest)
            } else {
                jtrim(&line[1..line.len() - 1])
            };
            let entry = Entry {
                id: format!("{source}:{}", result.len()),
                source: source.to_owned(),
                name: if name.is_empty() { source } else { name }.to_owned(),
                format: Some("native".into()),
                problem: if line.starts_with('{') {
                    Some("Switch master code: applied by the emulator, not a RAM cheat".into())
                } else {
                    None
                },
                ..Entry::default()
            };
            result.push(entry);
            current = Some(result.len() - 1);
            continue;
        }
        if current.is_none() {
            result.push(Entry {
                id: format!("{source}:{}", result.len()),
                source: source.to_owned(),
                name: source.to_owned(),
                format: Some("native".into()),
                ..Entry::default()
            });
            current = Some(result.len() - 1);
        }
        let idx = current.unwrap();
        if line.starts_with("patch=") {
            if let Err(err) = add_pnach(&mut result[idx], line)
                && result[idx].problem.is_none()
            {
                result[idx].problem = Some(err_text(&err));
            }
        } else if is_switch_line(line) {
            result[idx].problem = Some(
                "Switch (Atmosphère) cheat: it is relative to the game's main/heap base, which RetroShark cannot map yet"
                    .into(),
            );
        } else if let Err(err) = add_code_line(&mut result[idx], line)
            && result[idx].problem.is_none()
        {
            result[idx].problem = Some(err_text(&err));
        }
        if result.len() > 4096 {
            return Err(illegal("Cheat file exceeds 4096 entries."));
        }
    }
    for e in &mut result {
        flag_rom_only(e);
        if e.problem.is_none() && e.codes.is_empty() && e.tokens.is_empty() {
            e.problem = Some("Empty cheat".into());
        }
    }
    Ok(result)
}

fn add_write(
    writes: &mut Vec<Write>,
    bank: &Bank,
    guest: i64,
    width: i32,
    value: i64,
) -> Result<(), JavaError> {
    if writes.len() >= MAX_WRITES {
        return Err(illegal(&format!(
            "Cheat expands to more than {MAX_WRITES} writes."
        )));
    }
    if width < 8 && ((value as u64) >> (width * 8)) != 0 {
        return Err(illegal("Code value exceeds its write width."));
    }
    let at = bank.translate(guest, width)?;
    let mut logical = vec![0u8; width as usize];
    for (i, b) in logical.iter_mut().enumerate() {
        *b = (((value as u64) >> (8 * i)) & 255) as u8;
    }
    let raw = bank.logical_little(&logical);
    let kind = match width {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    };
    for other in writes.iter() {
        if at < other.address + other.value.len() as i64 && other.address < at + i64::from(width) {
            return Err(illegal("Overlapping writes in cheat."));
        }
    }
    writes.push(Write {
        address: at,
        kind,
        value: raw,
    });
    Ok(())
}

pub fn plan_cwcheat(e: &Entry, bank: Option<&Bank>) -> Result<Vec<Write>, JavaError> {
    if let Some(prob) = &e.problem {
        return Err(illegal(prob));
    }
    if e.profile {
        let bank = bank
            .filter(|b| b.verified)
            .ok_or_else(|| illegal("Validate an emulator RAM bank first."))?;
        let bank_big =
            bank.order == emulator_memory::BIG || bank.order == emulator_memory::HALF_SWAPPED;
        if bank.order != emulator_memory::WORD_SWAPPED && e.big_endian != bank_big {
            return Err(illegal(
                "Profile byte order does not match the validated bank.",
            ));
        }
        let width = 1i32 << e.profile_kind;
        if (width < 4 && (e.value as u64) >= (1u64 << (8 * width)))
            || (e.value as u64) > 0xffff_ffff
        {
            return Err(illegal("Profile value exceeds its type."));
        }
        let guest = bank
            .guest
            .checked_add(e.offset)
            .ok_or_else(|| JavaError::new("ArithmeticException", "long overflow"))?;
        let mut writes = Vec::new();
        add_write(&mut writes, bank, guest, width, e.value)?;
        return Ok(writes);
    }
    if e.codes.is_empty() {
        return Err(illegal("Cheat has no writes."));
    }
    let bank = bank
        .filter(|b| b.verified && b.profile == "psp" && b.order == emulator_memory::LITTLE)
        .ok_or_else(|| illegal("Validate a PSP RAM bank for this process first."))?;
    let mut writes = Vec::new();
    let mut i = 0;
    while i < e.codes.len() {
        let code = &e.codes[i];
        let kind = ((code[0] as u64) >> 28) as i32;
        let base = 0x0880_0000i64 + (code[0] & 0x0fff_ffff);
        if kind <= 2 {
            add_write(&mut writes, bank, base, 1 << kind, code[1])?;
        } else if kind == 4 || kind == 8 {
            if i + 1 >= e.codes.len() {
                return Err(illegal("Multi-write code is missing its data line."));
            }
            i += 1;
            let data = &e.codes[i];
            let count = ((code[1] as u64) >> 16) as i32;
            let mut step = code[1] & 0xffff;
            let (width, value, inc) = if kind == 4 {
                step *= 4;
                (4, data[0], data[1])
            } else {
                let half = ((data[0] as u64) >> 28) == 1;
                if half {
                    step *= 2;
                    (2, data[0] & 0xffff, data[1] & 0xffff)
                } else {
                    (1, data[0] & 0xff, data[1] & 0xff)
                }
            };
            if count <= 0 {
                return Err(illegal("Multi-write count is zero."));
            }
            let mask = match width {
                4 => 0xffff_ffffi64,
                2 => 0xffff,
                _ => 0xff,
            };
            for n in 0..i64::from(count) {
                add_write(
                    &mut writes,
                    bank,
                    base + n * step,
                    width,
                    value.wrapping_add(n.wrapping_mul(inc)) & mask,
                )?;
            }
        } else {
            return Err(illegal(&format!("Unsupported CWCheat code type {kind:X}.")));
        }
        i += 1;
    }
    Ok(writes)
}

pub fn editable_codes(e: &Entry) -> String {
    if e.profile {
        return format!("{:X} {:X}", e.offset as u64, e.value as u64);
    }
    let mut out = String::new();
    for code in &e.codes {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("{:08X} {:08X}", code[0] as u64, code[1] as u64));
        if code.len() == 3 {
            out.push(' ');
            out.push_str(&code[2].to_string());
        }
    }
    for t in &e.tokens {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(t);
    }
    out
}

pub fn normalize_codes(text: &str) -> String {
    text.split([';', '\r', '\n'])
        .map(|line| jtrim(line).split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn hex_number(input: &str) -> Result<i64, JavaError> {
    let t = strip_0x(jtrim(input));
    if !is_hex(t, 1, 16) {
        return Err(illegal(&format!(
            "Use hexadecimal digits 0-9 and A-F: {input}"
        )));
    }
    Ok(u64::from_str_radix(t, 16).map_err(|_| illegal("Malformed code."))? as i64)
}

pub fn edited(original: &Entry, name: &str, source: &str) -> Result<Entry, JavaError> {
    let mut edit = original.clone();
    edit.name = name.into();
    let without_prefix = |s: &str| {
        let mut result = String::new();
        let mut iter = s.chars().peekable();
        let mut word = false;
        while let Some(c) = iter.next() {
            if !word && c == '0' && matches!(iter.peek(), Some('x' | 'X')) {
                iter.next();
                word = true;
                continue;
            }
            word = c == '_' || c.is_alphanumeric();
            result.push(c);
        }
        result
    };
    if without_prefix(source) == without_prefix(&editable_codes(original)) {
        return Ok(edit);
    }
    if original.problem.is_some() {
        return Err(illegal(
            "Only the name can be edited for this unsupported cheat.",
        ));
    }
    edit.codes.clear();
    edit.tokens.clear();
    if edit.profile {
        let f: Vec<_> = jtrim(source).split_whitespace().collect();
        if f.len() != 2 {
            return Err(illegal("Enter the RAM offset and value."));
        }
        edit.offset = hex_number(f[0])?;
        edit.value = hex_number(f[1])?;
        let shift = 8u32.wrapping_shl(edit.profile_kind as u32);
        if edit.offset < 0 || edit.value < 0 || (edit.value as u64).wrapping_shr(shift) != 0 {
            return Err(illegal("Offset or value exceeds the supported range."));
        }
    } else {
        let pnach = edit.format.as_deref() == Some("pnach");
        for line in source.split('\n').map(jtrim).filter(|l| !l.is_empty()) {
            let f: Vec<_> = line.split_whitespace().collect();
            if edit.codes.len() + edit.tokens.len() >= 512 {
                return Err(illegal("Use up to 512 code lines."));
            }
            if f.len() == 1 && edit.format.is_some() {
                add_code_line(&mut edit, f[0])?;
                continue;
            }
            if f.len() != if pnach { 3 } else { 2 } {
                return Err(illegal(if pnach {
                    "Use the original columns: address and value and width."
                } else {
                    "Use the original columns: address and value."
                }));
            }
            let a = hex_number(f[0])?;
            let v = hex_number(f[1])?;
            if a as u64 > u32::MAX as u64 || !pnach && v as u64 > u32::MAX as u64 {
                return Err(illegal("Code words must fit in 32 bits."));
            }
            let mut code = vec![a, v];
            if pnach {
                let w = hex_number(f[2])?;
                if !matches!(w, 1 | 2 | 4 | 8) {
                    return Err(illegal("Use a width of 1, 2, 4 or 8 bytes."));
                }
                code.push(w);
            }
            edit.codes.push(code);
        }
        if edit.codes.is_empty() && edit.tokens.is_empty() {
            return Err(illegal("Enter at least one code."));
        }
    }
    Ok(edit)
}

pub fn console_width(p: &str, op: i64) -> i32 {
    match (p, op) {
        ("ps1", 0x30) => 1,
        ("ps1", 0x80) => 2,
        ("ps1", _) => 0,
        (_, 0x80 | 0xa0) => 1,
        (_, 0x81 | 0xa1) => 2,
        _ => 0,
    }
}

pub fn unsupported(a: i64) -> JavaError {
    illegal(&format!(
        "Code {a:08X} is a conditional, pointer or other dynamic type: it needs the emulator's cheat engine."
    ))
}

pub fn hex_of(s: &str) -> Result<i64, JavaError> {
    if s.is_empty() || s.len() > 8 {
        return Err(illegal("Malformed code."));
    }
    i64::from_str_radix(s, 16).map_err(|_| {
        JavaError::new(
            "NumberFormatException",
            &format!("For input string: \"{s}\""),
        )
    })
}

pub fn value_width(value: i64) -> i32 {
    if value > 255 { 2 } else { 1 }
}

pub fn decode_token(
    t: &str,
    p: &str,
    bank: &Bank,
    writes: &mut Vec<Write>,
) -> Result<(), JavaError> {
    let mut add = |addr, width, value| add_write(writes, bank, addr, width, value);
    if t.starts_with("0x") && matches!(p, "gc" | "wii2") {
        let f: Vec<_> = t.split(':').collect();
        if f.len() != 3 {
            return Err(illegal("Malformed code."));
        }
        let width = match f[1] {
            "byte" => 1,
            "word" => 2,
            _ => 4,
        };
        return add(hex_number(f[0])?, width, hex_number(f[2])?);
    }
    if t.contains('?') {
        return Err(illegal(ROM_PATCH));
    }
    if !t.is_ascii() {
        return Err(illegal("Malformed code."));
    }
    let h = t.replace([':', '-'], "");
    let colon = t.split_once(':');
    let pair =
        |(a, b): (&str, &str)| -> Result<(i64, i64), JavaError> { Ok((hex_of(a)?, hex_of(b)?)) };
    let short = h.starts_with("00") && is_hex(&h, 8, 8);
    match p {
        "nes" => {
            if is_nes_gg(t) && !is_hex(t, 1, 8) {
                return Err(illegal(ROM_PATCH));
            }
            let (addr, value) =
                if let Some(ab) = colon.or_else(|| t.split_once('-').filter(|_| is_hex_4_2(t))) {
                    pair(ab)?
                } else if is_hex(&h, 6, 6) {
                    pair(h.split_at(4))?
                } else if short {
                    pair(h[2..].split_at(4))?
                } else {
                    return Err(illegal(ROM_PATCH));
                };
            if (0x6000..0x8000).contains(&addr) {
                return Err(illegal(
                    "Cartridge RAM (6000-7FFF) is outside the 2 KiB NES RAM bank.",
                ));
            }
            if addr >= 0x2000 {
                return Err(illegal(ROM_PATCH));
            }
            add(addr & 0x7ff, 1, value)
        }
        "snes" => {
            if is_alnum_4_4(t) && is_hex(&h, 8, 8) {
                return Err(illegal(ROM_PATCH));
            }
            let (a, v) = if let Some(ab) = colon {
                pair(ab)?
            } else if h.len() == 8 {
                pair(h.split_at(6))?
            } else {
                return Err(illegal("Use Pro Action Replay codes (BBAAAAVV)."));
            };
            let b = a >> 16;
            let low = a & 65535;
            if matches!(b, 0x7e | 0x7f) {
                return add(a, value_width(v), v);
            }
            if (b < 0x40 || (0x80..0xc0).contains(&b)) && low < 0x2000 {
                return add(0x7e0000 | low, value_width(v), v);
            }
            Err(illegal(ROM_PATCH))
        }
        "gb" => {
            if is_hex_3_3_opt(t) {
                return Err(illegal(ROM_PATCH));
            }
            let mut wram = 1;
            let (mut a, v) = if let Some(ab) = colon {
                pair(ab)?
            } else if is_hex(&h, 8, 8) {
                let kind = hex_of(&h[..2])?;
                wram = match kind {
                    0 | 1 => 1,
                    0x80..=0x87 | 0x90..=0x97 => (kind & 7).max(1),
                    _ => return Err(unsupported(hex_of(&h)?)),
                };
                (
                    (hex_of(&h[6..])? << 8) | hex_of(&h[4..6])?,
                    hex_of(&h[2..4])?,
                )
            } else {
                return Err(illegal("Use GameShark codes (01VVAAAA)."));
            };
            if (0xe000..0xfe00).contains(&a) {
                a -= 0x2000
            }
            if !(0xc000..0xe000).contains(&a) {
                return Err(if a < 0x8000 {
                    illegal(ROM_PATCH)
                } else {
                    illegal(&format!("Address {a:X} is outside Game Boy work RAM."))
                });
            }
            add(
                if a < 0xd000 {
                    a
                } else {
                    0xc000 + 0x1000 * wram + (a & 4095)
                },
                1,
                v,
            )
        }
        "genesis" => {
            if is_alnum_4_4(t) {
                return Err(illegal(ROM_PATCH));
            }
            let (a, v) = if let Some(ab) = colon {
                ab
            } else if matches!(h.len(), 8 | 10) {
                h.split_at(6)
            } else {
                return Err(illegal("Use Pro Action Replay codes (FFAAAA:VVVV)."));
            };
            let (addr, value) = pair((a, v))?;
            if addr < 0x400000 {
                return Err(illegal(ROM_PATCH));
            }
            if addr < 0xe00000 {
                return Err(illegal(&format!("Address {a} is outside Genesis 68K RAM.")));
            }
            add(
                0xff0000 | (addr & 65535),
                if v.len() <= 2 { 1 } else { 2 },
                value,
            )
        }
        "sms" => {
            if is_hex_3_3_opt(t) {
                return Err(illegal(ROM_PATCH));
            }
            let (a, v) = if let Some(ab) = colon {
                pair(ab)?
            } else if short {
                pair(h[2..].split_at(4))?
            } else {
                return Err(illegal("Use Pro Action Replay codes (00AA-AAVV)."));
            };
            if a < 0xc000 {
                return Err(illegal(ROM_PATCH));
            }
            add(0xc000 | (a & 8191), 1, v)
        }
        "pce" => {
            let (a, v) = if let Some(ab) = colon {
                pair(ab)?
            } else if h.len() == 8 {
                pair(h.split_at(6))?
            } else {
                return Err(illegal("Use RAM codes (1F0AAA:VV)."));
            };
            let guest = if (0x1f0000..0x1f8000).contains(&a) {
                a
            } else if a >> 16 == 0xf8 || (0x2000..0x4000).contains(&a) {
                0x1f0000 | (a & 8191)
            } else {
                return Err(illegal(ROM_PATCH));
            };
            add(guest, value_width(v), v)
        }
        _ => Err(illegal(&format!(
            "Code {t} is not a supported {} code.",
            p.to_uppercase()
        ))),
    }
}

pub fn plan_native(e: &Entry, bank: Option<&Bank>) -> Result<Vec<Write>, JavaError> {
    if let Some(problem) = &e.problem {
        return Err(illegal(problem));
    }
    let b = bank
        .filter(|b| b.verified)
        .ok_or_else(|| illegal("Validate a console RAM bank first."))?;
    if e.codes.is_empty() && e.tokens.is_empty() {
        return Err(illegal("Cheat has no writes."));
    }
    let p = b.profile.as_str();
    let mut writes = Vec::new();
    let mut codes = e.codes.iter();
    while let Some(code) = codes.next() {
        let a = code[0];
        let v = code[1];
        let op = a >> 24;
        let top = a >> 28;
        let mut add = |addr, width, value| add_write(&mut writes, b, addr, width, value);
        if code.len() == 3 {
            if p != "ps2" {
                return Err(illegal("PNACH requires a validated PS2 EE bank."));
            }
            add(a, code[2] as i32, v)?;
            continue;
        }
        match p {
            "ds" | "gba" | "gba-iwram" => {
                let width = match (p, top) {
                    ("ds", 0) => 4,
                    ("ds", 1) => 2,
                    ("ds", 2) => 1,
                    ("ds", _) => return Err(unsupported(a)),
                    (_, 3) => 1,
                    (_, 8) => 2,
                    _ => return Err(unsupported(a)),
                };
                add(a & 0xfffffff, width, v)?;
            }
            "ps1" | "n64" => {
                if op == 0x50 {
                    let next = codes
                        .next()
                        .ok_or_else(|| illegal("Repeater code is missing the code it repeats."))?;
                    let width = console_width(p, next[0] >> 24);
                    if width == 0 {
                        return Err(unsupported(next[0]));
                    }
                    for n in 0..((a >> 8) & 255) {
                        add(
                            b.guest.wrapping_add((next[0] & 0xffffff) + n * (a & 255)),
                            width,
                            next[1].wrapping_add(n * (v & 65535))
                                & if width == 1 { 255 } else { 65535 },
                        )?;
                    }
                } else {
                    let width = console_width(p, op);
                    if width == 0 {
                        return Err(unsupported(a));
                    }
                    add(b.guest.wrapping_add(a & 0xffffff), width, v)?;
                }
            }
            "gc" | "wii2" => {
                let guest = 0x80000000 | (a & 0x1ffffff);
                match op {
                    0 | 1 => {
                        for n in 0..=((v as u64) >> 8) {
                            add(guest + n as i64, 1, v & 255)?;
                        }
                    }
                    2 | 3 => {
                        for n in 0..=((v as u64) >> 16) {
                            add(guest + 2 * n as i64, 2, v & 65535)?;
                        }
                    }
                    4 | 5 => add(guest, 4, v)?,
                    _ => return Err(unsupported(a)),
                }
            }
            "saturn" => match top {
                15 | 11 => continue,
                1 => add(a & 0xfffffff, 2, v)?,
                3 => add(a & 0xfffffff, 1, v & 255)?,
                _ => return Err(unsupported(a)),
            },
            "dc" => {
                if !(0..=2).contains(&op) {
                    return Err(unsupported(a));
                }
                add(0x8c000000 | (a & 0xffffff), 1 << op, v)?;
            }
            "psp" => {
                if !(0..=2).contains(&top) {
                    return Err(unsupported(a));
                }
                add(0x08800000 + (a & 0xfffffff), 1 << top, v)?;
            }
            _ => {
                return Err(illegal(&format!(
                    "These codes are not supported for the validated {} bank.",
                    p.to_uppercase()
                )));
            }
        }
    }
    for t in &e.tokens {
        decode_token(t, p, b, &mut writes)?;
    }
    Ok(writes)
}

pub fn plan(e: &Entry, bank: Option<&Bank>) -> Result<Vec<Write>, JavaError> {
    if e.format.is_some() {
        plan_native(e, bank)
    } else {
        plan_cwcheat(e, bank)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cwcheat_pnach_and_retroarch() {
        let cw = "_S ULUS-10000\n_G Test\n_C0 HP\n_L 0x20000100 0x00000064\n";
        let entries = parse_any(cw, "test.ini").expect("cw");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "HP");
        assert!(entries[0].problem.is_none());

        let pnach = "patch=1,EE,00123456,word,00000064\n";
        let pe = parse_any(pnach, "game.pnach").expect("pnach");
        assert_eq!(pe.len(), 1);
        assert_eq!(pe[0].format.as_deref(), Some("pnach"));
        assert_eq!(pe[0].codes, vec![vec![0x0012_3456, 0x64, 4]]);
    }
}
