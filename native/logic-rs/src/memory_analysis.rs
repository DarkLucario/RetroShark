//! Port of `android/com/retroshark/app/MemoryAnalysis.java`: bounded, read-only snapshot analysis
//! (entropy/CRC/SHA summary, snapshot diff, YARA-style rule scan). Same results, same exception
//! class and message, bugs included. SHA-256 and CRC-32 follow the standard algorithms Java's
//! `MessageDigest`/`CRC32` implement, so hand-rolled versions match bit for bit.

use crate::java::JavaError;

pub const MAX_RULE_TEXT: usize = 8192;
pub const MAX_RULES: usize = 64;
pub const MAX_STRINGS_PER_RULE: usize = 16;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_PATTERN_OVERLAP: i64 = MAX_PATTERN_BYTES as i64 * 2;
pub const MAX_MATCHES: usize = 1024;

/// SHA-256 of `data`, lowercase hex (what Java's `MessageDigest` + `%02x` prints).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// CRC-32 (the reflected polynomial `java.util.zip.CRC32` uses), as an unsigned value.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// Shannon entropy in bits/byte: `-sum p * log2 p` over nonzero counts (Java `entropy`).
fn entropy(counts: &[i64; 256], total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let mut value = 0.0;
    for &count in counts {
        if count > 0 {
            let p = count as f64 / total as f64;
            value -= p * (p.ln() / std::f64::consts::LN_2);
        }
    }
    value
}

/// Java `String.format("%.4f")`: round half away from zero, at least one digit before the point.
fn fmt4(value: f64) -> String {
    let scaled = (value * 10_000.0).round();
    let units = scaled.abs() as i64;
    format!(
        "{}.{:04}",
        units / 10_000,
        (units % 10_000 + 10_000) % 10_000
    )
}

/// Port of `summarize`: the read-only analysis report, or the empty-snapshot notice.
pub fn summarize(bytes: Option<&[u8]>, base: i64) -> Result<String, JavaError> {
    let bytes = match bytes {
        None => return Ok("No readable memory snapshot is loaded.".to_string()),
        Some([]) => return Ok("No readable memory snapshot is loaded.".to_string()),
        Some(b) => b,
    };
    let mut counts = [0i64; 256];
    let crc = crc32(bytes);
    for &b in bytes {
        counts[usize::from(b) & 255] += 1;
    }
    let ent = entropy(&counts, bytes.len());
    let sha = sha256_hex(bytes);
    // Java prints `Long.toUnsignedString(base, 16)`: negative bases show the unsigned value.
    let base_hex = if base < 0 {
        format!("{:X}", base as u64)
    } else {
        format!("{base:X}")
    };
    let mut out = format!(
        "Read-only analysis of {} bytes at 0x{base_hex}\n",
        bytes.len()
    );
    out.push_str(&format!(
        "Shannon entropy: {} bits/byte (max 8)\nCRC-32: {crc:08X}\nSHA-256: {sha}\n",
        fmt4(ent)
    ));
    out.push_str("Most common bytes:");
    let mut order: Vec<usize> = (0..256).collect();
    order.sort_by(|&a, &b| counts[b].cmp(&counts[a]));
    for &i in order.iter().take(8) {
        if counts[i] > 0 {
            out.push_str(&format!(" {:02X}:{}", i, counts[i]));
        }
    }
    out.push_str("\n64-byte block entropy:");
    let mut start = 0usize;
    while start < bytes.len() {
        let end = (bytes.len()).min(start + 64);
        let mut block = [0i64; 256];
        for &b in &bytes[start..end] {
            block[usize::from(b) & 255] += 1;
        }
        out.push_str(&format!(
            "\n+{start:03X}  {}",
            fmt4(entropy(&block, end - start))
        ));
        start += 64;
    }
    Ok(out)
}

/// One continuous changed region (Java's `MemoryAnalysis.Diff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub offset: i64,
    pub length: i64,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

/// Port of `diff`: up to `maximum` continuous changed regions, 16-byte previews; empty input
/// means no changes.
pub fn diff(
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    maximum: i64,
) -> Result<Vec<Diff>, JavaError> {
    let mut changes: Vec<Diff> = Vec::new();
    let (before, after) = match (before, after) {
        (Some(b), Some(a)) => (b, a),
        _ => return Ok(changes),
    };
    if maximum < 1 {
        return Ok(changes);
    }
    let common = before.len().min(after.len());
    let mut i = 0usize;
    while i < common && (changes.len() as i64) < maximum {
        if before[i] == after[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < common && before[i] != after[i] {
            i += 1;
        }
        let preview = (i - start).min(16);
        changes.push(Diff {
            offset: start as i64,
            length: (i - start) as i64,
            before: before[start..start + preview].to_vec(),
            after: after[start..start + preview].to_vec(),
        });
    }
    if before.len() != after.len() && (changes.len() as i64) < maximum {
        changes.push(Diff {
            offset: common as i64,
            length: (before.len() as i64 - after.len() as i64).abs(),
            before: Vec::new(),
            after: Vec::new(),
        });
    }
    Ok(changes)
}

/// Java `BytePattern`: compiled string with per-byte mask and match flags.
#[derive(Debug, Clone)]
pub struct BytePattern {
    pub values: Vec<u8>,
    pub masks: Vec<u8>,
    pub nocase: bool,
    pub fullword: bool,
    pub wide: bool,
}

impl BytePattern {
    /// Java `BytePattern.matches(data, at)`: bounds, masked/nocase compare, fullword guard.
    pub fn matches(&self, data: &[u8], at: i64) -> bool {
        let at = at as usize;
        if at
            .checked_add(self.values.len())
            .is_none_or(|end| end > data.len())
        {
            return false;
        }
        for i in 0..self.values.len() {
            let d = data[at + i];
            let v = self.values[i];
            let m = self.masks[i];
            if self.nocase && v.is_ascii_alphabetic() {
                if (d & !0x20) != (v & !0x20) {
                    return false;
                }
            } else if (d & m) != (v & m) {
                return false;
            }
        }
        !(self.fullword
            && (Self::word_byte(data, at as i64 - if self.wide { 2 } else { 1 }, self.wide)
                || Self::word_byte(data, at as i64 + self.values.len() as i64, self.wide)))
    }

    /// Java `BytePattern.wordByte`: wide check reads the next byte as ASCII; `_`/alnum count.
    fn word_byte(data: &[u8], at: i64, wide: bool) -> bool {
        if at < 0 || at as usize >= data.len() {
            return false;
        }
        let at = at as usize;
        let c = data[at];
        if wide && (at + 1 >= data.len() || data[at + 1] != 0) {
            return false;
        }
        c == b'_' || c.is_ascii_digit() || c.is_ascii_alphabetic()
    }
}

/// Java `Rule`: a parsed rule block with its string ids and compiled patterns.
#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub condition: String,
    pub ids: Vec<String>,
    pub patterns: Vec<BytePattern>,
}

/// Java `Match`: one accepted rule hit — rule name, string id and byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub rule: String,
    pub string_id: String,
    pub offset: i64,
}

/// Java `onlyWhitespaceOrLineComments`: every line blank or a `//` comment.
pub fn only_whitespace_or_line_comments(text: &str) -> bool {
    for line in text.split('\n') {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with("//") {
            return false;
        }
    }
    true
}

/// Java `hexPattern`: `{?? AB cd}` contents; each token two hex digits or `?` wildcards.
pub fn hex_pattern(text: &str, fullword: bool) -> Result<BytePattern, JavaError> {
    let trimmed = text.trim();
    let tokens: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split_whitespace().collect()
    };
    if tokens.is_empty() || tokens.len() > MAX_PATTERN_BYTES {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Hex strings must contain 1–256 bytes.",
        ));
    }
    let mut value = vec![0u8; tokens.len()];
    let mut mask = vec![0u8; tokens.len()];
    for (i, token) in tokens.iter().enumerate() {
        if !hex_token_ok(token) {
            return Err(JavaError::new(
                "IllegalArgumentException",
                "Use two hex digits or ? wildcards in hex strings.",
            ));
        }
        for j in 0..2 {
            let c = token.as_bytes()[j];
            if c == b'?' {
                continue;
            }
            let shift = if j == 0 { 4 } else { 0 };
            let digit = (c as char).to_digit(16).expect("checked by hex_token_ok");
            value[i] |= (digit << shift) as u8;
            mask[i] |= 15u8 << shift;
        }
    }
    Ok(BytePattern {
        values: value,
        masks: mask,
        nocase: false,
        fullword,
        wide: false,
    })
}

/// Java `tokens[i].matches("(?i)([0-9a-f?]{2})")`: exactly two chars, hex digit or `?`.
fn hex_token_ok(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 2 && bytes.iter().all(|&c| c.is_ascii_hexdigit() || c == b'?')
}

/// Java `textPattern`: quoted string; wide uses UTF-16LE bytes, mask all-ones.
pub fn text_pattern(
    text: &str,
    nocase: bool,
    wide: bool,
    fullword: bool,
) -> Result<BytePattern, JavaError> {
    if text.is_empty() || text.chars().count() > MAX_PATTERN_BYTES {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Text strings must contain 1–256 characters.",
        ));
    }
    let bytes: Vec<u8> = if wide {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else {
        text.as_bytes().to_vec()
    };
    let masks = vec![0xffu8; bytes.len()];
    Ok(BytePattern {
        values: bytes,
        masks,
        nocase,
        fullword,
        wide,
    })
}

/// Java `parse`: extract rule blocks, string definitions and conditions from rule source.
/// `validate_condition` stands in for Java's `validateCondition` (ConditionParser port, next).
pub fn parse(
    source: &str,
    validate_condition: impl Fn(&str, &[String]) -> Result<(), JavaError>,
) -> Result<Vec<Rule>, JavaError> {
    let bytes = source.as_bytes();
    let mut rules: Vec<Rule> = Vec::new();
    let mut consumed = 0usize;
    let mut last_end = 0usize;
    let mut pos = 0usize;
    while let Some(m) = find_block(bytes, pos) {
        if !only_whitespace_or_line_comments(source.get(last_end..m.start).unwrap_or_default()) {
            return Err(JavaError::new(
                "IllegalArgumentException",
                "Unsupported text outside a rule block.",
            ));
        }
        last_end = m.end;
        if rules.len() >= MAX_RULES {
            return Err(JavaError::new(
                "IllegalArgumentException",
                "A maximum of 64 rules is supported.",
            ));
        }
        consumed += m.end - m.start;
        pos = m.end;
        let body = &source[m.body_start..m.body_end];
        let name = &source[m.name_start..m.name_end];
        let mut strings_section = false;
        let mut condition: Option<String> = None;
        let mut string_lines: Vec<&str> = Vec::new();
        for raw in body.split('\n') {
            let raw = raw.strip_suffix('\r').unwrap_or(raw); // Java split("\\r?\\n")
            let line = jtrim(raw);
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("strings:") {
                strings_section = true;
                let _ = rest;
                continue;
            }
            if let Some(rest) = line.strip_prefix("condition:") {
                strings_section = false;
                condition = Some(jtrim(rest).to_string());
                continue;
            }
            if strings_section {
                string_lines.push(line);
            } else if let Some(c) = &mut condition {
                if !c.is_empty() {
                    c.push(' ');
                }
                c.push_str(line);
            }
        }
        let condition = match condition {
            Some(c) if !c.is_empty() => c,
            _ => {
                return Err(JavaError::new(
                    "IllegalArgumentException",
                    &format!("Rule {name} needs a condition."),
                ));
            }
        };
        let condition = collapse_ws(&condition);
        let mut rule = Rule {
            name: name.to_string(),
            condition,
            ids: Vec::new(),
            patterns: Vec::new(),
        };
        for line in &string_lines {
            let Some(d) = match_definition(line.as_bytes()) else {
                return Err(JavaError::new(
                    "IllegalArgumentException",
                    &format!("Rule {name}: unsupported string definition: {line}"),
                ));
            };
            if rule.patterns.len() >= MAX_STRINGS_PER_RULE {
                return Err(JavaError::new(
                    "IllegalArgumentException",
                    "A maximum of 16 strings per rule is supported.",
                ));
            }
            let (id, value, mods) = d;
            let nocase = mods.contains("nocase");
            let wide = mods.contains("wide");
            let fullword = mods.contains("fullword");
            let inner = &value[1..value.len() - 1]; // strip { } or " "
            let parsed = if value.starts_with('{') {
                hex_pattern(inner, fullword)?
            } else {
                text_pattern(inner, nocase, wide, fullword)?
            };
            if rule.ids.iter().any(|x| x == id) {
                return Err(JavaError::new(
                    "IllegalArgumentException",
                    &format!("Rule {name} repeats {id}."),
                ));
            }
            rule.ids.push(id.to_string());
            rule.patterns.push(parsed);
        }
        if rule.patterns.is_empty() {
            return Err(JavaError::new(
                "IllegalArgumentException",
                &format!("Rule {name} has no strings."),
            ));
        }
        validate_condition(&rule.condition, &rule.ids)?;
        rules.push(rule);
    }
    if rules.is_empty() || consumed == 0 {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "No supported rule blocks found.",
        ));
    }
    if !only_whitespace_or_line_comments(source.get(last_end..).unwrap_or_default()) {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Unsupported text after the final rule block.",
        ));
    }
    Ok(rules)
}

/// Java `String.trim`: strip characters `<= U+0020` from both ends.
fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

/// Java `condition.replaceAll("\\s+"," ")`: collapse ASCII-whitespace runs to one space.
fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_run = false;
    for &b in s.as_bytes() {
        if is_java_ws(b) {
            in_run = true;
        } else {
            if in_run {
                out.push(' ');
            }
            in_run = false;
            out.push(b as char);
        }
    }
    if in_run {
        out.push(' ');
    }
    out
}

fn is_java_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | b'\x0c' | b'\r')
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_part(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// One hit of Java's block regex `(?ms)^\s*rule\s+(name)[^\{]*\{(.*?)^\s*\}`.
struct BlockMatch {
    start: usize,
    end: usize,
    name_start: usize,
    name_end: usize,
    body_start: usize,
    body_end: usize,
}

/// Java `blocks.find()` from `from`: first block match at or after a line start.
fn find_block(src: &[u8], from: usize) -> Option<BlockMatch> {
    let mut p = from;
    while p < src.len() {
        if (p == 0 || src[p - 1] == b'\n' || (src[p - 1] == b'\r' && src.get(p) != Some(&b'\n')))
            && let Some(m) = try_block(src, p)
        {
            return Some(m);
        }
        p += 1;
    }
    None
}

/// Try the whole block regex at line start `p`; None when any piece fails.
fn try_block(src: &[u8], p: usize) -> Option<BlockMatch> {
    let mut q = p;
    while q < src.len() && is_java_ws(src[q]) {
        q += 1; // \s*
    }
    if !src[q..].starts_with(b"rule") {
        return None;
    }
    q += 4;
    if q >= src.len() || !is_java_ws(src[q]) {
        return None; // \s+ needs at least one
    }
    while q < src.len() && is_java_ws(src[q]) {
        q += 1;
    }
    let name_start = q;
    if q >= src.len() || !is_ident_start(src[q]) {
        return None;
    }
    q += 1;
    while q < src.len() && is_ident_part(src[q]) {
        q += 1;
    }
    let name_end = q;
    while q < src.len() && src[q] != b'{' {
        q += 1; // [^\{]*
    }
    if q >= src.len() {
        return None;
    }
    q += 1; // '{'
    let body_start = q;
    // Lazy (.*?) up to the earliest `^\s*}`: line start, whitespace run, '}'.
    let mut c = body_start;
    loop {
        if (c == 0 || src[c - 1] == b'\n' || (src[c - 1] == b'\r' && src.get(c) != Some(&b'\n')))
            && src.get(skip_regex_ws(src, c)) == Some(&b'}')
        {
            break;
        }
        c += 1;
        if c > src.len() {
            return None; // no closing brace: no match at p
        }
    }
    let body_end = c;
    let mut e = c;
    while e < src.len() && is_java_ws(src[e]) {
        e += 1;
    }
    // Java's greedy \s* could in theory overrun past '}'... it cannot: '}' is not \s,
    // so after the whitespace run src[e] == b'}' and e advances by exactly one.
    let end = e + 1;
    Some(BlockMatch {
        start: p,
        end,
        name_start,
        name_end,
        body_start,
        body_end,
    })
}

/// Java `definition` regex against a whole line: (id, value-with-delimiters, mods) or None.
fn match_definition(line: &[u8]) -> Option<(&str, &str, &str)> {
    let mut s = 0usize;
    while s < line.len() && is_java_ws(line[s]) {
        s += 1; // ^\s*
    }
    if s >= line.len() || line[s] != b'$' {
        return None;
    }
    let id_start = s;
    s += 1;
    if s >= line.len() || !is_ident_start(line[s]) {
        return None;
    }
    s += 1;
    while s < line.len() && is_ident_part(line[s]) {
        s += 1;
    }
    let id_end = s;
    while s < line.len() && is_java_ws(line[s]) {
        s += 1; // \s*
    }
    if s >= line.len() || line[s] != b'=' {
        return None;
    }
    s += 1;
    while s < line.len() && is_java_ws(line[s]) {
        s += 1; // \s*
    }
    // Value: `{[^}]*}` or `"[^"]*"`, disjoint by first byte.
    let value_start = s;
    let open = *line.get(value_start)?;
    let close = if open == b'{' {
        b'}'
    } else if open == b'"' {
        b'"'
    } else {
        return None;
    };
    s += 1;
    while s < line.len() && line[s] != close {
        s += 1;
    }
    if s >= line.len() {
        return None;
    }
    s += 1; // close delimiter
    let value_end = s;
    match_mods_and_trailer(line, s, value_start, id_start, id_end, value_end)
}

/// Tail of the `definition` regex: `((?:\s+(?:ascii|wide|nocase|fullword))*)\s*(?://.*)?$`.
/// Keywords are case-sensitive; a failed keyword iteration backtracks to before its run.
#[allow(clippy::too_many_arguments)]
fn match_mods_and_trailer(
    line: &[u8],
    mut s: usize,
    value_start: usize,
    id_start: usize,
    id_end: usize,
    value_end: usize,
) -> Option<(&str, &str, &str)> {
    let mods_start = s;
    loop {
        let run = s;
        while s < line.len() && is_java_ws(line[s]) {
            s += 1;
        }
        if s == run {
            break;
        }
        if line[s..].starts_with(b"ascii") {
            s += 5;
        } else if line[s..].starts_with(b"wide") {
            s += 4;
        } else if line[s..].starts_with(b"nocase") {
            s += 6;
        } else if line[s..].starts_with(b"fullword") {
            s += 8;
        } else {
            s = run;
            break;
        }
    }
    let mods_end = s;
    while s < line.len() && is_java_ws(line[s]) {
        s += 1; // \s*
    }
    if line[s..].starts_with(b"//") {
        s = line.len(); // (?://.*)?$ — no \n left in a split line
    }
    if s != line.len() {
        return None;
    }
    let ok = |r: std::ops::Range<usize>| std::str::from_utf8(&line[r]).ok();
    Some((
        ok(id_start..id_end)?,
        ok(value_start..value_end)?,
        ok(mods_start..mods_end)?,
    ))
}

/// Java `parseInteger`: decimal or `0x`-hex literal that must fit a nonnegative signed 64-bit
/// byte count. Hex goes through `Long.parseUnsignedLong` (wraps above i64::MAX → negative →
/// error); decimal through `Long.parseLong`. Any failure becomes this IllegalArgumentException.
fn parse_integer(value: &str) -> Result<i64, JavaError> {
    let invalid = || {
        JavaError::new(
            "IllegalArgumentException",
            "filesize literal must fit a nonnegative signed 64-bit byte count.",
        )
    };
    let number: Option<i64> = if value.starts_with("0x") || value.starts_with("0X") {
        let hex = &value[2..];
        // The grammar only feeds `[0-9a-f]+` after `0x`, so no sign and no empty tail.
        if hex.is_empty() {
            return Err(invalid());
        }
        u64::from_str_radix(hex, 16)
            .ok()
            .and_then(|v| i64::try_from(v).ok())
    } else {
        value.parse::<i64>().ok()
    };
    match number {
        Some(n) if n >= 0 => Ok(n),
        _ => Err(invalid()),
    }
}

/// Java `parseCount`: `Long.parseLong`, saturating to `Long.MAX_VALUE` on NumberFormatException.
fn parse_count(value: &str) -> i64 {
    value.parse::<i64>().unwrap_or(i64::MAX)
}

/// Java QUANTIFIER regex `(?i)^(all|any|[0-9]+)\s+of\s+(them|\(\$\[A-Za-z_][A-Za-z0-9_]*\*?\))(?![A-Za-z0-9_])`
/// tried at the start of `s`; returns the whole-match end offset. `boundary` applies the trailing
/// `(?![A-Za-z0-9_])` lookahead (true in take_atom; false for evalAtom's `$`-anchored variant,
/// which additionally requires the match to consume the whole atom).
fn match_quantifier_core(s: &[u8], boundary: bool) -> Option<usize> {
    // (all|any|[0-9]+), case-insensitive
    let count_end = if let Some(p) = starts_with_ci(s, 0, b"all") {
        p
    } else if let Some(p) = starts_with_ci(s, 0, b"any") {
        p
    } else {
        let mut p = 0;
        while p < s.len() && s[p].is_ascii_digit() {
            p += 1;
        }
        if p == 0 {
            return None;
        }
        p
    };
    // \s+ of \s+
    let mut i = skip_regex_ws(s, count_end);
    if i == count_end {
        return None;
    }
    let of_end = starts_with_ci(s, i, b"of")?;
    i = skip_regex_ws(s, of_end);
    if i == of_end {
        return None;
    }
    // (them|\(\$\[A-Za-z_][A-Za-z0-9_]*\*?\))
    if let Some(p) = starts_with_ci(s, i, b"them") {
        i = p;
    } else {
        if s.get(i) != Some(&b'(') || s.get(i + 1) != Some(&b'$') {
            return None;
        }
        let mut p = i + 2;
        if p >= s.len() || !is_ident_start(s[p]) {
            return None;
        }
        p += 1;
        while p < s.len() && is_ident_part(s[p]) {
            p += 1;
        }
        if s.get(p) == Some(&b'*') {
            p += 1;
        }
        if s.get(p) != Some(&b')') {
            return None;
        }
        i = p + 1;
    }
    if boundary && s.get(i).is_some_and(|&b| is_ident_part(b)) {
        return None; // (?![A-Za-z0-9_])
    }
    Some(i)
}

/// Java `evalAtom`: evaluate one validated atom against the scan state.
fn eval_atom(
    atom: &str,
    ids: &[String],
    matched: &[bool],
    offsets: &[Vec<bool>],
    matched_strings: usize,
    file_size: i64,
    base_offset: i64,
) -> Result<bool, JavaError> {
    let bytes = atom.as_bytes();
    // (?i)^(\$[A-Za-z_][A-Za-z0-9_]*)\s+at\s+(0x[0-9a-f]+|[0-9]+)$
    if let Some(p) = starts_with_ci(bytes, 0, b"$")
        && p < bytes.len()
        && is_ident_start(bytes[p])
    {
        let mut q = p + 1;
        while q < bytes.len() && is_ident_part(bytes[q]) {
            q += 1;
        }
        let r = skip_regex_ws(bytes, q);
        if r > q
            && let Some(t) = starts_with_ci(bytes, r, b"at")
        {
            let u = skip_regex_ws(bytes, t);
            if u > t
                && let Some(v) = match_uint(bytes, u)
                && v == bytes.len()
            {
                let id = &atom[..q];
                let Some(index) = ids.iter().position(|x| x == id) else {
                    return Ok(false);
                };
                let wanted = parse_integer(&atom[u..v])?;
                let bit = wanted.wrapping_sub(base_offset);
                if !(0..=i32::MAX as i64).contains(&bit) {
                    return Ok(false);
                }
                return Ok(offsets
                    .get(index)
                    .and_then(|set| set.get(bit as usize))
                    .copied()
                    .unwrap_or(false));
            }
        }
    }
    // (?i)^filesize\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-f]+|[0-9]+)$
    if let Some(fs_end) = starts_with_ci(bytes, 0, b"filesize") {
        let i = skip_regex_ws(bytes, fs_end);
        if let Some(op_end) = match_compare_op(bytes, i) {
            let op = &bytes[i..op_end];
            let j = skip_regex_ws(bytes, op_end);
            if let Some(v) = match_uint(bytes, j)
                && v == bytes.len()
            {
                let value = parse_integer(&atom[j..v])?;
                return Ok(match op {
                    b"==" => file_size == value,
                    b"!=" => file_size != value,
                    b"<=" => file_size <= value,
                    b">=" => file_size >= value,
                    b"<" => file_size < value,
                    _ => file_size > value,
                });
            }
        }
    }
    // (?i)^(all|any|[0-9]+)\s+of\s+(them|\(\$\[A-Za-z_][A-Za-z0-9_]*\*?\))$
    if let Some(end) = match_quantifier_core(bytes, false)
        && end == bytes.len()
    {
        // Re-scan the two groups (Java quant.group(1) / group(2)).
        let count_end = if let Some(p) = starts_with_ci(bytes, 0, b"all") {
            p
        } else if let Some(p) = starts_with_ci(bytes, 0, b"any") {
            p
        } else {
            let mut p = 0;
            while p < bytes.len() && bytes[p].is_ascii_digit() {
                p += 1;
            }
            p
        };
        let mut i = skip_regex_ws(bytes, count_end);
        let of_end = starts_with_ci(bytes, i, b"of").unwrap_or(i);
        i = skip_regex_ws(bytes, of_end);
        // selector: "them" (any case) or "($id...)"; prefix keeps the '$' (Java substring(1, len-1)).
        let selector = if starts_with_ci(bytes, i, b"them").is_some() {
            None
        } else {
            let close = bytes[i..]
                .iter()
                .position(|&b| b == b')')
                .map_or(bytes.len(), |k| i + k);
            Some(&atom[i + 1..close])
        };
        let (mut selected, mut found) = (0usize, 0usize);
        match selector {
            None => {
                selected = ids.len();
                found = matched_strings;
            }
            Some(pattern) => {
                let wildcard = pattern.ends_with('*');
                let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
                for (idx, id) in ids.iter().enumerate() {
                    let hit = if wildcard {
                        id.starts_with(prefix)
                    } else {
                        id == prefix
                    };
                    if hit {
                        selected += 1;
                        if matched[idx] {
                            found += 1;
                        }
                    }
                }
            }
        }
        let count = atom[..count_end].to_ascii_lowercase();
        let needed: i64 = if count == "all" {
            selected as i64
        } else if count == "any" {
            1
        } else {
            parse_count(&count)
        };
        return Ok(needed > 0 && selected > 0 && (found as i64) >= needed);
    }
    // Fallback: a bare string id.
    let Some(index) = ids.iter().position(|x| x.as_str() == atom) else {
        return Ok(false);
    };
    Ok(matched.get(index).copied().unwrap_or(false))
}

/// Java `validAtom`: strip one paren layer and leading `not `, then accept a known string id,
/// a `$id at N` atom with a parseable literal, a quantifier over known ids, or a filesize test.
fn valid_atom(atom: &str, ids: &[String]) -> bool {
    let mut t = atom.trim();
    while t.starts_with('(') && t.ends_with(')') && t.len() > 2 {
        t = t[1..t.len() - 1].trim();
    }
    while t.to_ascii_lowercase().starts_with("not ") {
        t = t[4..].trim();
    }
    if ids.iter().any(|id| id == t) {
        return true;
    }
    let bytes = t.as_bytes();
    // (?i)^(\$[A-Za-z_][A-Za-z0-9_]*)\s+at\s+(0x[0-9a-f]+|[0-9]+)$
    if let Some(p) = starts_with_ci(bytes, 0, b"$")
        && p < bytes.len()
        && is_ident_start(bytes[p])
    {
        let mut q = p + 1;
        while q < bytes.len() && is_ident_part(bytes[q]) {
            q += 1;
        }
        let r = skip_regex_ws(bytes, q);
        if r > q
            && let Some(e) = starts_with_ci(bytes, r, b"at")
        {
            let u = skip_regex_ws(bytes, e);
            if u > e
                && let Some(v) = match_uint(bytes, u)
                && v == bytes.len()
            {
                if !ids.iter().any(|id| id.as_str() == &t[..q]) {
                    return false;
                }
                return parse_integer(&t[u..v]).is_ok();
            }
        }
    }
    // (?i)^(all|any|[1-9][0-9]*)\s+of\s+(them|\(\$\[A-Za-z_][A-Za-z0-9_]*\*?\))$
    // Note: the count token here forbids a leading zero, unlike the QUANTIFIER scan regex.
    if let Some(end) = match_quantifier_core(bytes, false)
        && end == bytes.len()
    {
        if bytes[0] == b'0' {
            return false;
        }
        let Some((_, selector)) = t.split_once('(') else {
            return true;
        };
        let pattern = selector.trim_end_matches(')');
        return match pattern.strip_suffix('*') {
            Some(prefix) => ids.iter().any(|id| id.starts_with(prefix)),
            None => ids.iter().any(|id| id == pattern),
        };
    }
    // (?i)^filesize\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-f]+|[0-9]+)$
    if let Some(fs_end) = starts_with_ci(bytes, 0, b"filesize") {
        let i = skip_regex_ws(bytes, fs_end);
        if let Some(op_end) = match_compare_op(bytes, i) {
            let j = skip_regex_ws(bytes, op_end);
            if let Some(v) = match_uint(bytes, j) {
                return v == bytes.len();
            }
        }
    }
    false
}

/// Java `Character.isWhitespace` over the chars rule text can hold: the ASCII set plus
/// U+000B and U+001C..U+001F (NBSP and friends are *not* whitespace here).
fn is_java_space_char(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '\u{b}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{1f}')
}

/// Case-insensitive literal at byte offset `i` (Java `regionMatches(true, ...)` / `(?i)` prefix).
fn starts_with_ci(s: &[u8], i: usize, word: &[u8]) -> Option<usize> {
    if s.len() >= i + word.len() && s[i..i + word.len()].eq_ignore_ascii_case(word) {
        Some(i + word.len())
    } else {
        None
    }
}

/// Skip a Java regex `\s*` run (`[ \t\n\x0B\f\r]`) from byte offset `i`.
fn skip_regex_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && is_java_ws(s[i]) {
        i += 1;
    }
    i
}

/// Regex value `(0x[0-9a-f]+|[0-9]+)` (case-insensitive prefix) at byte offset `i`;
/// returns the end offset of the value.
fn match_uint(b: &[u8], mut i: usize) -> Option<usize> {
    if let Some(mut p) = starts_with_ci(b, i, b"0x") {
        let start = p;
        while p < b.len() && (b[p] as char).is_ascii_hexdigit() {
            p += 1;
        }
        return if p > start { Some(p) } else { None };
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i > start { Some(i) } else { None }
}

/// Java `ConditionParser`: a recursive-descent evaluator over one rule's collapsed condition
/// string, sharing the scan's match state. `at` counts bytes; conditions are ASCII-validated.
fn eval_condition(
    rule: &Rule,
    matched: &[bool],
    offsets: &[Vec<bool>],
    file_size: i64,
    base_offset: i64,
) -> Result<bool, JavaError> {
    ConditionParser {
        input: rule.condition.as_bytes(),
        ids: &rule.ids,
        matched,
        offsets,
        matched_strings: matched.iter().filter(|&&b| b).count(),
        file_size,
        base_offset,
        at: 0,
    }
    .parse()
}

fn validate_condition(condition: &str, ids: &[String]) -> Result<(), JavaError> {
    ConditionParser {
        input: condition.as_bytes(),
        ids,
        matched: &vec![false; ids.len()],
        offsets: &vec![Vec::new(); ids.len()],
        matched_strings: 0,
        file_size: 0,
        base_offset: 0,
        at: 0,
    }
    .parse()
    .map(|_| ())
}

pub fn scan_rules(
    source: &str,
    data: &[u8],
    file_size: i64,
    base_offset: i64,
) -> Result<Vec<Match>, JavaError> {
    if source.trim_matches(|c| c <= ' ').is_empty() {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Enter at least one YARA-style rule.",
        ));
    }
    if source.encode_utf16().count() > MAX_RULE_TEXT {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Rule text is limited to 8 KiB.",
        ));
    }
    let mut matches = Vec::new();
    for rule in parse(source, validate_condition)? {
        let mut hits = Vec::new();
        let mut matched = vec![false; rule.patterns.len()];
        let mut offsets = vec![Vec::new(); rule.patterns.len()];
        for (i, pattern) in rule.patterns.iter().enumerate() {
            let Some(last) = data.len().checked_sub(pattern.values.len()) else {
                continue;
            };
            for at in 0..=last {
                if pattern.matches(data, at as i64) {
                    matched[i] = true;
                    offsets[i].resize(at + 1, false);
                    offsets[i][at] = true;
                    if matches.len() + hits.len() < MAX_MATCHES {
                        hits.push(Match {
                            rule: rule.name.clone(),
                            string_id: rule.ids[i].clone(),
                            offset: at as i64,
                        });
                    }
                }
            }
        }
        if eval_condition(&rule, &matched, &offsets, file_size, base_offset)? {
            matches.extend(hits);
            if matches.len() >= MAX_MATCHES {
                break;
            }
        }
    }
    Ok(matches)
}

struct ConditionParser<'a> {
    input: &'a [u8],
    ids: &'a [String],
    matched: &'a [bool],
    offsets: &'a [Vec<bool>],
    matched_strings: usize,
    file_size: i64,
    base_offset: i64,
    at: usize,
}

impl<'a> ConditionParser<'a> {
    /// Java `parse`: one expression, then nothing may remain.
    fn parse(&mut self) -> Result<bool, JavaError> {
        let value = self.parse_or()?;
        self.space();
        if self.at != self.input.len() {
            return Err(self.error());
        }
        Ok(value)
    }

    /// Java `parseOr`: left-assoc `or`; evaluates the right side only when needed (||).
    fn parse_or(&mut self) -> Result<bool, JavaError> {
        let mut value = self.parse_and()?;
        while self.word(b"or")? {
            let right = self.parse_and()?;
            value = value || right;
        }
        Ok(value)
    }

    /// Java `parseAnd`: left-assoc `and` (&&).
    fn parse_and(&mut self) -> Result<bool, JavaError> {
        let mut value = self.parse_unary()?;
        while self.word(b"and")? {
            let right = self.parse_unary()?;
            value = value && right;
        }
        Ok(value)
    }

    /// Java `parseUnary`: repeated `not` flips the primary's result.
    fn parse_unary(&mut self) -> Result<bool, JavaError> {
        self.space();
        let mut negate = false;
        while self.word(b"not")? {
            negate = !negate;
        }
        let value = self.parse_primary()?;
        Ok(if negate { !value } else { value })
    }

    /// Java `parsePrimary`: a parenthesized `or`, or one atom matched against the filesize /
    /// `$id at N` / quantifier regexes, or a bare word token. The atom must validate, then
    /// evaluates.
    fn parse_primary(&mut self) -> Result<bool, JavaError> {
        self.space();
        if self.at >= self.input.len() {
            return Err(self.error());
        }
        if self.input[self.at] == b'(' {
            self.at += 1;
            let value = self.parse_or()?;
            self.space();
            if self.at >= self.input.len() || self.input[self.at] != b')' {
                return Err(self.error());
            }
            self.at += 1;
            return Ok(value);
        }
        let atom = self.take_atom()?;
        if !valid_atom(&atom, self.ids) {
            return Err(JavaError::new(
                "IllegalArgumentException",
                &format!("Unsupported YARA condition: {atom}"),
            ));
        }
        eval_atom(
            &atom,
            self.ids,
            self.matched,
            self.offsets,
            self.matched_strings,
            self.file_size,
            self.base_offset,
        )
    }

    /// The atom text at `self.at`, per Java's three-way matcher chain: whole-match group()
    /// extends `at` by `matcher.end()`; the bare-word fallback stops at whitespace/parens.
    fn take_atom(&mut self) -> Result<String, JavaError> {
        let tail = &self.input[self.at..];
        // FILESIZE: (?i)^filesize\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-f]+|[0-9]+)(?![A-Za-z0-9_])
        let mut i = skip_regex_ws(tail, 0);
        if let Some(p) = starts_with_ci(tail, i, b"filesize") {
            i = skip_regex_ws(tail, p);
            if let Some(op) = match_compare_op(tail, i) {
                i = skip_regex_ws(tail, op);
                if let Some(v) = match_uint(tail, i)
                    && !tail.get(v).is_some_and(|&b| is_ident_part(b))
                {
                    self.at += v;
                    return Ok(String::from_utf8_lossy(&tail[..v]).into_owned());
                }
            }
        }
        // (?i)^\$[A-Za-z_][A-Za-z0-9_]*\s+at\s+(0x[0-9a-f]+|[0-9]+)(?![A-Za-z0-9_])
        if tail.first() == Some(&b'$') && tail.get(1).is_some_and(|&b| is_ident_start(b)) {
            let mut p = 1;
            while p < tail.len() && is_ident_part(tail[p]) {
                p += 1;
            }
            let q = skip_regex_ws(tail, p); // \s+
            if q > p
                && let Some(r) = starts_with_ci(tail, q, b"at")
            {
                let r2 = skip_regex_ws(tail, r); // \s+
                if r2 > r
                    && let Some(v) = match_uint(tail, r2)
                    && !tail.get(v).is_some_and(|&b| is_ident_part(b))
                {
                    self.at += v;
                    return Ok(String::from_utf8_lossy(&tail[..v]).into_owned());
                }
            }
        }
        // QUANTIFIER: (?i)^(all|any|[0-9]+)\s+of\s+(them|\(\$\[A-Za-z_\]\w*\*?\))(?![A-Za-z0-9_])
        if let Some(v) = self.match_quantifier(tail) {
            self.at += v;
            return Ok(String::from_utf8_lossy(&tail[..v]).into_owned());
        }
        // Bare word: chars until whitespace or '(' or ')'; at least one char.
        let start = self.at;
        while self.at < self.input.len()
            && !is_java_space_char(self.input[self.at] as char)
            && self.input[self.at] != b'('
            && self.input[self.at] != b')'
        {
            self.at += 1;
        }
        if start == self.at {
            return Err(self.error());
        }
        Ok(String::from_utf8_lossy(&self.input[start..self.at]).into_owned())
    }

    /// QUANTIFIER regex at the tail start; returns the whole-match end offset.
    fn match_quantifier(&self, tail: &[u8]) -> Option<usize> {
        match_quantifier_core(tail, true)
    }

    /// Java `word`: case-insensitive keyword with a non-identifier right edge.
    fn word(&mut self, kw: &[u8]) -> Result<bool, JavaError> {
        self.space();
        let Some(end) = starts_with_ci(self.input, self.at, kw) else {
            return Ok(false);
        };
        if self.input.get(end).is_some_and(|&b| is_ident_part(b)) {
            return Ok(false);
        }
        self.at = end;
        Ok(true)
    }

    /// Java `space`: skip `Character.isWhitespace` chars.
    fn space(&mut self) {
        while self.at < self.input.len() && is_java_space_char(self.input[self.at] as char) {
            self.at += 1;
        }
    }

    /// Java `error`: "Invalid YARA condition near: " + the rest from `at`.
    fn error(&self) -> JavaError {
        JavaError::new(
            "IllegalArgumentException",
            &format!(
                "Invalid YARA condition near: {}",
                String::from_utf8_lossy(&self.input[self.at.min(self.input.len())..])
            ),
        )
    }
}

/// Regex group 1 of the compare-family: `==`, `!=`, `<=`, `>=`, `<`, `>` (`<=`/`>=` before
/// `<`/`>` so the two-char operators win).
fn match_compare_op(b: &[u8], i: usize) -> Option<usize> {
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if b.len() >= i + op.len() && &b[i..i + op.len()] == op.as_bytes() {
            return Some(i + op.len());
        }
    }
    None
}
