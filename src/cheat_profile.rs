use std::{collections::BTreeMap, fmt::Write};

pub const MAX_RULES: usize = 256;

pub struct Profile {
    pub rules: Vec<Rule>,
}

pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub handler: u32,
    pub width_code: u32,
    pub operation: u32,
    pub address: u32,
    pub value: u32,
    pub mask: u32,
    pub big_endian: bool,
    pub repeat: u32,
    pub step: u32,
    pub delta: u32,
    pub rumble: u32,
    pub code: String,
}

impl Rule {
    pub fn byte(address: u32, value: u8) -> Self {
        Self { name: format!("Set byte to 0x{value:02X}"), enabled: true, handler: 1, width_code: 3,
            operation: 1, address, value: u32::from(value), mask: 255, big_endian: false,
            repeat: 1, step: 1, delta: 0, rumble: 0, code: String::new() }
    }
}

fn number(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else { text.parse().ok() }
}

impl Profile {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let mut fields = BTreeMap::new();
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let (key, value) = line.split_once('=').ok_or("Invalid profile line.")?;
            let value = value.trim();
            let value = value.strip_prefix('"').and_then(|value| value.strip_suffix('"')).unwrap_or(value);
            fields.insert(key.trim(), value);
        }
        let count = fields.get("cheats").and_then(|value| number(value)).ok_or("Missing profile cheat count.")? as usize;
        if count > MAX_RULES { return Err("A profile can contain up to 256 rules."); }
        let mut rules = Vec::with_capacity(count);
        for i in 0..count {
            let field = |name: &str| fields.get(format!("cheat{i}_{name}").as_str()).copied();
            let num = |name: &str, default| field(name).map_or(Some(default), number).ok_or("Invalid numeric rule field.");
            let flag = |name: &str| matches!(field(name), Some("true" | "1"));
            rules.push(Rule {
                name: field("desc").map_or_else(|| format!("Rule {}", i + 1), str::to_owned),
                enabled: flag("enable"),
                handler: num("handler", 0)?,
                width_code: num("memory_search_size", 3)?,
                operation: num("cheat_type", 0)?,
                address: num("address", 0)?,
                value: num("value", 0)?,
                mask: num("address_bit_position", 255)?,
                big_endian: flag("big_endian"),
                repeat: num("repeat_count", 1)?,
                step: num("repeat_add_to_address", 1)?,
                delta: num("repeat_add_to_value", 0)?,
                rumble: num("rumble_type", 0)?,
                code: field("code").unwrap_or("").into(),
            });
        }
        Ok(Self { rules })
    }

    pub fn encode(&self) -> String {
        fn quoted(value: &str) -> String {
            value.chars().map(|ch| if matches!(ch, '\n' | '\r' | '"') { ' ' } else { ch }).collect()
        }
        let mut out = format!("cheats = \"{}\"\n", self.rules.len());
        for (i, rule) in self.rules.iter().enumerate() {
            let _ = writeln!(out, "cheat{i}_desc = \"{}\"", quoted(&rule.name));
            let _ = writeln!(out, "cheat{i}_code = \"{}\"", quoted(&rule.code));
            let _ = writeln!(out, "cheat{i}_enable = \"{}\"", rule.enabled);
            let _ = writeln!(out, "cheat{i}_big_endian = \"{}\"", rule.big_endian);
            for (field, val) in [
                ("handler", rule.handler), ("memory_search_size", rule.width_code),
                ("cheat_type", rule.operation), ("address", rule.address), ("value", rule.value),
                ("address_bit_position", rule.mask), ("repeat_count", rule.repeat),
                ("repeat_add_to_address", rule.step), ("repeat_add_to_value", rule.delta),
                ("rumble_type", rule.rumble),
            ] {
                let _ = writeln!(out, "cheat{i}_{field} = \"{val}\"");
            }
        }
        out
    }

    pub fn preview(&self, buffer: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = buffer.to_vec();
        let mut skip = false;
        for rule in self.rules.iter().filter(|rule| rule.enabled) {
            if skip { skip = false; continue; }
            if rule.handler != 1 { return Err("Disable emulator-handled rules before applying."); }
            if rule.rumble != 0 { return Err("Disable rumble rules before applying."); }
            if rule.operation == 0 { continue; }
            if rule.width_code > 5 || rule.operation > 7 || rule.repeat > 256 {
                return Err("Unsupported rule type, width, or repeat count.");
            }
            let width = 1u32 << rule.width_code;
            let offset = u64::from(rule.address) * 8;
            let shift = if width < 8 {
                let shift = rule.mask.trailing_zeros();
                if shift + width > 8 || rule.mask != ((1 << width) - 1) << shift || shift % width != 0 {
                    return Err("Invalid sub-byte mask.");
                }
                shift
            } else { 0 };
            let start = offset + u64::from(shift);
            let mask = u32::MAX >> (32 - width);
            let current = read(&out, start, width, rule.big_endian)?;
            let base = match rule.operation {
                1 => rule.value,
                2 => current.wrapping_add(rule.value),
                3 => current.wrapping_sub(rule.value),
                comparison => {
                    skip = !match comparison {
                        4 => current == rule.value,
                        5 => current != rule.value,
                        6 => current > rule.value,
                        7 => current < rule.value,
                        _ => unreachable!(),
                    };
                    continue;
                }
            };
            for index in 0..rule.repeat {
                let position = start + u64::from(width) * u64::from(rule.step) * u64::from(index);
                let value = base.wrapping_add(rule.delta.wrapping_mul(index)) & mask;
                set(&mut out, position, width, rule.big_endian, value)?;
            }
        }
        Ok(out)
    }
}

fn span(bytes: &[u8], bit: u64, width: u32) -> Result<std::ops::Range<usize>, &'static str> {
    let start = bit / 8;
    let end = start + u64::from((width / 8).max(1));
    if end > bytes.len() as u64 { return Err("A rule addresses bytes outside the active buffer."); }
    Ok(start as usize..end as usize)
}

fn read(bytes: &[u8], bit: u64, width: u32, big_endian: bool) -> Result<u32, &'static str> {
    let data = &bytes[span(bytes, bit, width)?];
    if width < 8 { return Ok((u32::from(data[0]) >> (bit % 8)) & ((1 << width) - 1)); }
    let mut value = [0; 4];
    if big_endian {
        value[4 - data.len()..].copy_from_slice(data);
        Ok(u32::from_be_bytes(value))
    } else {
        value[..data.len()].copy_from_slice(data);
        Ok(u32::from_le_bytes(value))
    }
}

fn set(bytes: &mut [u8], bit: u64, width: u32, big_endian: bool, value: u32) -> Result<(), &'static str> {
    let range = span(bytes, bit, width)?;
    let data = &mut bytes[range];
    if width < 8 {
        let shift = bit % 8;
        let mask = (((1 << width) - 1) << shift) as u8;
        data[0] = (data[0] & !mask) | ((value as u8) << shift);
    } else if big_endian {
        data.copy_from_slice(&value.to_be_bytes()[4 - data.len()..]);
    } else {
        data.copy_from_slice(&value.to_le_bytes()[..data.len()]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roundtrip_and_conditional_batch() {
        let mut condition = Rule::byte(0, 9);
        condition.operation = 4;
        let profile = Profile { rules: vec![condition, Rule::byte(1, 42), Rule::byte(2, 18)] };
        let profile = Profile::parse(&profile.encode()).unwrap();
        assert_eq!(profile.preview(&[9, 0, 0]).unwrap(), [9, 42, 18]);
        assert_eq!(profile.preview(&[8, 0, 0]).unwrap(), [8, 0, 18]);
        assert!(profile.preview(&[9]).is_err());
    }
}
