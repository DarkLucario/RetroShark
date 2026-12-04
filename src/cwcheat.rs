use std::fmt::Write;

type Line = (u32, u32);
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LINES: usize = 256;

pub const DEMO_CODES: &str = "_S DEMO-00001
_G RetroShark demo
_C0 Write A5 at offset 10
_L 00000010 000000A5
_C0 Add 1 to offset 10
_L 30100001 00000010
_C0 Set two 16-bit values
_L 80000020 00020001
_L 00011234 00000001
";

pub struct Section {
    pub id: String,
    pub title: String,
    pub entries: Vec<Entry>,
}

pub struct Entry {
    pub name: String,
    pub enabled: bool,
    lines: Vec<Line>,
    invalid: Option<&'static str>,
}

impl Section {
    pub fn export(&self, index: usize) -> Option<String> {
        let entry = self.entries.get(index)?;
        let mut text = String::new();
        if !self.id.is_empty() { let _ = writeln!(text, "_S {}", self.id); }
        if !self.title.is_empty() { let _ = writeln!(text, "_G {}", self.title); }
        let _ = writeln!(text, "_C{} {}", u8::from(entry.enabled), entry.name);
        for &(code, arg) in &entry.lines {
            let _ = writeln!(text, "_L 0x{code:08X} 0x{arg:08X}");
        }
        Some(text)
    }
}

pub fn parse(input: &str) -> Vec<Section> {
    let mut sections = vec![Section { id: String::new(), title: String::new(), entries: Vec::new() }];
    let mut current = None;
    for raw in input.trim_start_matches('\u{feff}').lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let (tag, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let value = value.trim();
        let section = sections.last_mut().expect("one initial section");
        match tag {
            "_S" => {
                sections.push(Section { id: value.into(), title: String::new(), entries: Vec::new() });
                current = None;
            }
            "_G" => section.title = value.into(),
            tag if tag.len() == 3 && tag.starts_with("_C") && tag.as_bytes()[2].is_ascii_digit() => {
                // Database title and comment entries often carry a dummy write.
                if value.contains("_[>>>") || value.contains("↑[#") {
                    current = None;
                    continue;
                }
                current = Some(section.entries.len());
                section.entries.push(Entry {
                    name: if value.is_empty() { "Unnamed entry".into() } else { value.into() },
                    enabled: tag != "_C0",
                    lines: Vec::new(),
                    invalid: None,
                });
            }
            "_L" | "_M" => {
                let Some(entry) = current.and_then(|index| section.entries.get_mut(index)) else { continue; };
                if tag == "_M" {
                    entry.invalid.get_or_insert("TempAR lines are unsupported.");
                } else if entry.lines.len() >= MAX_LINES {
                    entry.invalid.get_or_insert("This entry exceeds 256 code lines.");
                } else if let Some(pair) = parse_line(value) {
                    entry.lines.push(pair);
                } else {
                    entry.invalid.get_or_insert("Malformed _L line. Expected two hexadecimal words.");
                }
            }
            _ => {
                if let Some(entry) = current.and_then(|index| section.entries.get_mut(index)) {
                    entry.invalid.get_or_insert("Unrecognized line in this entry.");
                }
            }
        }
    }
    sections.retain(|section| !section.entries.is_empty());
    sections
}

fn parse_line(text: &str) -> Option<Line> {
    let hex = |word: &str| {
        let word = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")).unwrap_or(word);
        if word.is_empty() || word.len() > 8 || !word.bytes().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(word, 16).ok()
    };
    let mut words = text.split_whitespace();
    let pair = (hex(words.next()?)?, hex(words.next()?)?);
    words.next().is_none().then_some(pair)
}

#[derive(Clone, Copy)]
enum Update { Set, Add, Sub, Or, And, Xor }

#[derive(Clone, Copy)]
enum Compare { Eq, Ne, Lt, Gt }

impl Compare {
    fn from_code(code: u32) -> Result<Self, &'static str> {
        match code {
            0 => Ok(Self::Eq), 1 => Ok(Self::Ne), 2 => Ok(Self::Lt), 3 => Ok(Self::Gt),
            _ => Err("Unsupported comparison."),
        }
    }
    fn test(self, value: u32, expected: u32) -> bool {
        let (value, expected) = (value as i32, expected as i32);
        match self {
            Self::Eq => value == expected, Self::Ne => value != expected,
            Self::Lt => value < expected, Self::Gt => value > expected,
        }
    }
}

enum Expected { Value(u32), At(usize) }

enum PointerStep { Follow(i32), Adjust(u32, u32) }

enum Op {
    Update(usize, usize, Update, u32),
    Repeat { start: usize, width: usize, count: usize, stride: usize, value: u32, delta: u32 },
    Copy { from: usize, to: usize, len: usize },
    Test { start: usize, width: usize, comparison: Compare, expected: Expected, skip: usize },
    Assert(usize, u32),
    Pointer { start: usize, width: usize, offset: i64, value: u32, steps: Vec<PointerStep> },
    NoOp,
}

fn checked_span(start: usize, width: usize, len: usize) -> Result<(), &'static str> {
    if start >= len || width > len - start {
        Err("Address or span is outside the active buffer.")
    } else { Ok(()) }
}

fn decode(lines: &[Line], next: &mut usize, len: usize) -> Result<Op, &'static str> {
    fn take(lines: &[Line], next: &mut usize) -> Result<Line, &'static str> {
        let line = *lines.get(*next).ok_or("Missing continuation line.")?;
        *next += 1;
        Ok(line)
    }
    let (code, arg) = take(lines, next)?;
    let family = code >> 28;
    let offset = |word: u32| (word & 0x0fff_ffff) as usize;
    let start = offset(code);
    let op = match family {
        0..=2 => {
            let width = match family {
                1 => 2,
                2 => 4,
                _ if arg > 0xffff => 4,
                _ if arg > 0xff => 2,
                _ => 1,
            };
            Op::Update(start, width, Update::Set, arg)
        }
        3 => {
            let (operation, width, amount) = match (code >> 20) & 15 {
                1 => (Update::Add, 1, code & 255), 2 => (Update::Sub, 1, code & 255),
                3 => (Update::Add, 2, code & 65535), 4 => (Update::Sub, 2, code & 65535),
                5 => (Update::Add, 4, take(lines, next)?.0),
                6 => (Update::Sub, 4, take(lines, next)?.0),
                _ => return Err("Unsupported arithmetic subtype."),
            };
            Op::Update(offset(arg), width, operation, amount)
        }
        4 | 8 => {
            let (raw_value, delta) = take(lines, next)?;
            let (width, value) = if family == 4 { (4, raw_value) }
                else if raw_value >> 16 == 0 { (1, raw_value & 255) }
                else { (2, raw_value & 65535) };
            let count = (arg >> 16) as usize;
            let stride = (arg & 65535) as usize * width;
            if count > 256 { return Err("Repeat count exceeds the demo limit of 256."); }
            Op::Repeat { start, width, count, stride, value, delta }
        }
        5 => Op::Copy { from: start, to: offset(take(lines, next)?.0), len: arg as usize },
        6 => {
            let (pointer, displacement) = take(lines, next)?;
            let count = (pointer & 65535).checked_sub(1).ok_or("Invalid pointer chain length.")?;
            if count > 32 { return Err("Pointer chains are limited to 32 steps."); }
            let kind = (pointer >> 16) & 15;
            if kind > 5 { return Err("Unsupported pointer write width."); }
            let base = ((pointer as i32) >> 20) * 4;
            let start = start.checked_add_signed(base as isize).ok_or("Pointer base is outside the buffer.")?;
            let mut steps = Vec::new();
            let walk = |part: u32| {
                let magnitude = (part & 0x0fff_ffff) as i32;
                match part >> 28 { 2 => Some(magnitude), 3 => Some(-magnitude), _ => None }
            };
            for _ in 0..count {
                let (first, second) = take(lines, next)?;
                if let Some(displacement) = walk(first) {
                    steps.push(PointerStep::Follow(displacement));
                    if let Some(displacement) = walk(second) { steps.push(PointerStep::Follow(displacement)); }
                } else if first >> 28 == 9 {
                    steps.push(PointerStep::Adjust(first & 0x0fff_ffff, second));
                } else { return Err("Unsupported pointer chain command."); }
            }
            let displacement = i64::from(displacement as i32);
            Op::Pointer { start, width: 1 << (kind % 3), offset: if kind < 3 { displacement } else { -displacement },
                value: arg, steps }
        }
        7 => {
            let selector = arg >> 16;
            let operation = match selector / 2 {
                0 => Update::Or, 1 => Update::And, 2 => Update::Xor,
                _ => return Err("Unsupported bitwise subtype."),
            };
            Op::Update(start, 1 + (selector & 1) as usize, operation, arg)
        }
        0xb => Op::NoOp,
        0xc => Op::Assert(start, arg),
        0xd if matches!(arg >> 28, 0 | 2) => {
            let width = if arg >> 28 == 2 { 1 } else { 2 };
            let value = if width == 1 { arg & 255 } else { arg & 65535 };
            Op::Test { start, width, comparison: Compare::from_code((arg >> 20) & 15)?,
                expected: Expected::Value(value), skip: 1 }
        }
        0xd if matches!(arg >> 28, 4..=7) => {
            let (skip, size) = take(lines, next)?;
            let exponent = size & 15;
            if exponent > 2 { return Err("Unsupported width in two-address test."); }
            Op::Test { start, width: 1 << exponent, comparison: Compare::from_code((arg >> 28) - 4)?,
                expected: Expected::At(offset(arg)), skip: (skip as usize).min(lines.len()) }
        }
        0xe if matches!(code >> 24, 0xe0 | 0xe1) => {
            let width = if code >> 24 == 0xe1 { 1 } else { 2 };
            let mask = if width == 1 { 255 } else { 65535 };
            Op::Test { start: offset(arg), width, comparison: Compare::from_code(arg >> 28)?,
                expected: Expected::Value(code & mask), skip: ((code >> 16) & 255) as usize }
        }
        _ => return Err(match family {
            0xa => "PPSSPP vibration and shader codes are unsupported.",
            0xd => "Button-triggered codes are unsupported.",
            _ => "Unsupported CWCheat operation.",
        }),
    };
    match op {
        Op::Update(start, width, ..) => checked_span(start, width, len)?,
        Op::Test { start, width, ref expected, .. } => {
            checked_span(start, width, len)?;
            if let Expected::At(address) = *expected { checked_span(address, width, len)?; }
        }
        Op::Assert(start, _) => checked_span(start, 4, len)?,
        Op::Pointer { start, .. } => checked_span(start, 4, len)?,
        Op::Repeat { start, width, count, stride, .. } => {
            checked_span(start, count.saturating_sub(1) * stride + width, len)?;
        }
        Op::Copy { from, to, len: count } => { checked_span(from, count, len)?; checked_span(to, count, len)?; }
        Op::NoOp => {}
    }
    Ok(op)
}

fn read(bytes: &[u8], start: usize, width: usize) -> u32 {
    let mut value = [0; 4];
    value[..width].copy_from_slice(&bytes[start..start + width]);
    u32::from_le_bytes(value)
}

fn write(bytes: &mut [u8], start: usize, width: usize, value: u32) {
    bytes[start..start + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

fn pointer_offset(pointer: i64, width: usize, len: usize) -> Result<usize, &'static str> {
    let address = if pointer >= 0x0880_0000 { pointer - 0x0880_0000 } else { pointer };
    let address = usize::try_from(address).map_err(|_| "Pointer resolves outside the active buffer.")?;
    checked_span(address, width, len)?;
    Ok(address)
}

impl Entry {
    pub fn line_count(&self) -> usize { self.lines.len() }

    pub fn preview(&self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        if let Some(error) = self.invalid { return Err(error); }
        if self.lines.is_empty() { return Err("This entry has no code lines."); }
        let mut ops = Vec::new();
        let mut next = 0;
        while next < self.lines.len() {
            let start = next;
            let op = decode(&self.lines, &mut next, bytes.len())?;
            ops.push((start, next, op));
        }
        let mut result = bytes.to_vec();
        let mut cursor = 0;
        while let Some((_, next, op)) = ops.get(cursor) {
            cursor += 1;
            match *op {
                Op::Update(start, width, update, value) => {
                    let old = read(&result, start, width);
                    let value = match update {
                        Update::Set => value, Update::Add => old.wrapping_add(value),
                        Update::Sub => old.wrapping_sub(value), Update::And => old & value,
                        Update::Or => old | value, Update::Xor => old ^ value,
                    };
                    write(&mut result, start, width, value);
                }
                Op::Repeat { start, width, count, stride, mut value, delta } => {
                    for i in 0..count {
                        write(&mut result, start + i * stride, width, value);
                        value = value.wrapping_add(delta);
                    }
                }
                Op::Copy { from, to, len } => result.copy_within(from..from + len, to),
                Op::Pointer { start, width, offset, mut value, ref steps } => {
                    let mut pointer = i64::from(read(&result, start, 4));
                    for step in steps {
                        match *step {
                            PointerStep::Follow(displacement) => {
                                let address = pointer_offset(pointer + i64::from(displacement), 4, result.len())?;
                                pointer = i64::from(read(&result, address, 4));
                            }
                            PointerStep::Adjust(address, delta) => {
                                pointer += i64::from(address);
                                value = value.wrapping_add(delta);
                            }
                        }
                    }
                    let address = pointer_offset(pointer + offset, width, result.len())?;
                    write(&mut result, address, width, value);
                }
                Op::Assert(start, value) if read(&result, start, 4) != value => break,
                Op::Test { start, width, comparison, ref expected, skip } => {
                    let expected = match *expected {
                        Expected::Value(value) => value,
                        Expected::At(address) => read(&result, address, width),
                    };
                    if comparison.test(read(&result, start, width), expected) { continue; }
                    let target = next + skip;
                    if target >= self.lines.len() { break; }
                    cursor = ops.binary_search_by_key(&target, |(start, _, _)| *start)
                        .map_err(|_| "Conditional skip lands on a continuation line.")?;
                }
                _ => {}
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_entries_preserve_metadata_and_preview_locally() {
        let sections = parse(DEMO_CODES);
        assert_eq!(sections[0].id, "DEMO-00001");
        assert_eq!(sections[0].title, "RetroShark demo");
        let entries = &sections[0].entries;
        assert_eq!(entries[0].name, "Write A5 at offset 10");
        assert_eq!(entries[2].line_count(), 2);
        assert!(!entries[0].enabled);
        let input: [u8; 256] = std::array::from_fn(|i| i as u8);
        assert_eq!(entries[0].preview(&input).unwrap()[0x10], 0xa5);
        assert_eq!(entries[1].preview(&input).unwrap()[0x10], 0x11);
        assert_eq!(&entries[2].preview(&input).unwrap()[0x20..0x24], &[0x34, 0x12, 0x35, 0x12]);
        assert_eq!(input[0x10], 0x10);
    }

    #[test]
    fn invalid_entries_never_return_partial_writes() {
        let sections = parse("_C1 Outside\n_L 00000000 000000FF\n_L 200000FF 00000001\n_C9 Bad\n_L 12 z\n_C0 Pointer\n_L 60000000 00000000");
        let entries = &sections[0].entries;
        assert!(entries[0].enabled);
        assert!(entries[1].enabled);
        assert!(entries.iter().all(|entry| entry.preview(&[0; 256]).is_err()));
    }

    #[test]
    fn pointer_write_stays_in_loaded_buffer() {
        let sections = parse("_C0 Test\n_L 60000010 000000A5\n_L 00000001 00000004");
        let mut bytes = [0u8; 64];
        bytes[16..20].copy_from_slice(&0x0880_0020u32.to_le_bytes());
        assert_eq!(sections[0].entries[0].preview(&bytes).unwrap()[0x24], 0xa5);
        bytes[16..20].copy_from_slice(&0x0880_0040u32.to_le_bytes());
        assert!(sections[0].entries[0].preview(&bytes).is_err());
    }

    #[test]
    fn conditional_copy_and_bitwise_operations() {
        let sections = parse("_C0 Example\n_L 00000010 000000AA\n_L D0000010 200000AB\n_L 00000011 000000CC\n_L 50000010 00000001\n_L 00000011 00000000\n_L 70000011 000400FF");
        let result = sections[0].entries[0].preview(&[0; 256]).unwrap();
        assert_eq!(&result[0x10..0x12], &[0xaa, 0x55]);
    }
}
