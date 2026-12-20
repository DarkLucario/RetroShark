use crate::decimal;
use crate::java::JavaError;

pub const GG_TYPES: [&str; 7] = ["Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"];
pub const GG_FLAGS: [i32; 7] = [1, 2, 4, 32, 16, 64, 8];
const GG_RANK: [i32; 7] = [2, 1, 0, 3, 4, 5, 6];
pub const LEVELS: &str = "VDIWEF";
pub const LEVEL_NAMES: [&str; 6] = ["Verbose", "Debug", "Info", "Warning", "Error", "Fatal"];
pub const REGION_SCRIPT: &str = "date; echo \"Release: $(getprop ro.build.version.release)\"; echo \"SDK: $(getprop ro.build.version.sdk)\"; echo 'list:'; ls -l /proc; for f in /proc/*; do echo \"cat $f/maps:\"; cat \"$f/maps\" 2>/dev/null; done";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Topic {
    pub title: String,
    pub body: String,
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

pub fn rank(kind: i32) -> i32 {
    if (0..7).contains(&kind) {
        GG_RANK[kind as usize]
    } else {
        9
    }
}

pub fn gg_line(address: i64, kind: i32, value: &str) -> Result<String, JavaError> {
    if !(0..7).contains(&kind) {
        return Err(JavaError::new(
            "ArrayIndexOutOfBoundsException",
            &format!("length=7; index={kind}"),
        ));
    }
    Ok(format!(
        "{:X} {value} {} ({:b})",
        address as u64, GG_TYPES[kind as usize], GG_FLAGS[kind as usize]
    ))
}

pub fn grouped(plain: Option<&str>) -> Option<String> {
    let plain = plain?;
    if plain.is_empty() {
        return Some(String::new());
    }
    let (sign, body) = if let Some(rest) = plain.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", plain)
    };
    let cut = body
        .find(|c: char| c.len_utf16() != 1 || !crate::java::java_is_digit(c as u16))
        .unwrap_or(body.len());
    let (digits, rest) = body.split_at(cut);
    if digits.is_empty() {
        return Some(plain.to_owned());
    }
    let mut out = String::with_capacity(plain.len() + digits.len() / 3);
    out.push_str(sign);
    let count = digits.chars().count();
    for (i, b) in digits.chars().enumerate() {
        if i > 0 && (count - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b);
    }
    out.push_str(rest);
    Some(out)
}

pub fn plain_decimal(java_text: &str) -> String {
    let Ok(d) = java_text.parse::<f64>() else {
        return java_text.to_owned();
    };
    if d.is_nan() || d.is_infinite() {
        return java_text.to_owned();
    }
    if d == 0.0 {
        return if d.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let units: Vec<u16> = java_text.encode_utf16().collect();
    if let Ok(dec) = decimal::Decimal::parse(&units) {
        let s = dec.strip_trailing_zeros().to_plain_string();
        if s == "-0" { "0".into() } else { s }
    } else {
        java_text.to_owned()
    }
}

fn split_threadtime(line: &str) -> Vec<&str> {
    let mut out = Vec::with_capacity(6);
    let mut rest = jtrim(line);
    while out.len() < 5 && !rest.is_empty() {
        let Some(ws) = rest.find(|c: char| c.is_ascii_whitespace()) else {
            break;
        };
        out.push(&rest[..ws]);
        rest = rest[ws..].trim_start_matches(|c: char| c.is_ascii_whitespace());
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

pub fn level(line: &str) -> char {
    let f = split_threadtime(line);
    if f.len() < 6 {
        return '?';
    }
    let date = f[0].as_bytes();
    let date_ok = date.len() == 5
        && date[0].is_ascii_digit()
        && date[1].is_ascii_digit()
        && date[2] == b'-'
        && date[3].is_ascii_digit()
        && date[4].is_ascii_digit();
    if !date_ok
        || !f[2].bytes().all(|b| b.is_ascii_digit())
        || !f[3].bytes().all(|b| b.is_ascii_digit())
        || f[4].len() != 1
    {
        return '?';
    }
    f[4].chars().next().unwrap_or('?')
}

pub fn pid(line: &str) -> i32 {
    let f = split_threadtime(line);
    if f.len() < 6 || !f[2].bytes().all(|b| b.is_ascii_digit()) {
        return -1;
    }
    f[2].parse::<i32>().unwrap_or(-1)
}

pub fn filter_log(lines: &[String], min_level: i32, text: Option<&str>, limit: i32) -> Vec<String> {
    let mut out = Vec::new();
    let needle = text.map(|t| jtrim(t).to_lowercase()).unwrap_or_default();
    let mut previous = true;
    for line in lines {
        if line.starts_with("--------- beginning of") {
            if needle.is_empty() {
                out.push(line.clone());
            }
            continue;
        }
        let l = level(line);
        let level_ok = if l == '?' {
            previous
        } else {
            let idx = LEVELS.find(l).map(|i| i as i32).unwrap_or(-1);
            idx >= min_level || (l == 'A' && min_level <= 5)
        };
        if l != '?' {
            previous = level_ok;
        }
        if level_ok && (needle.is_empty() || line.to_lowercase().contains(&needle)) {
            out.push(line.clone());
        }
    }
    if limit > 0 && out.len() > limit as usize {
        out.split_off(out.len() - limit as usize)
    } else {
        out
    }
}

pub fn logcat_command(tail: i32, min_level: i32, pid_arg: Option<&str>) -> String {
    let p = match pid_arg {
        Some(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            format!(" --pid={s}")
        }
        _ => String::new(),
    };
    let clamped_tail = tail.clamp(1, 20000);
    let clamped_level = min_level.clamp(0, 5) as usize;
    let ch = LEVELS.as_bytes()[clamped_level] as char;
    format!("logcat -d -v threadtime -t {clamped_tail}{p} '*:{ch}'")
}

pub fn type_breakdown(counts: &[i64]) -> String {
    let mut out = String::new();
    for (k, &name) in GG_TYPES.iter().enumerate() {
        if let Some(&c) = counts.get(k)
            && c > 0
        {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
            out.push(' ');
            out.push_str(&grouped(Some(&c.to_string())).unwrap_or_default());
        }
    }
    if out.is_empty() { "none".into() } else { out }
}

pub fn parse_jump(text: &str) -> Result<f64, JavaError> {
    let mut t = jtrim(text);
    if t.is_empty() {
        return Err(JavaError::new("IllegalArgumentException", "Enter a time."));
    }
    let negative = t.starts_with('-');
    if negative {
        t = &t[1..];
    }
    let mut parts: Vec<&str> = t.split(':').collect();
    if !t.is_empty() {
        while parts.last() == Some(&"") {
            parts.pop();
        }
    }
    if parts.len() > 4 {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Use seconds or d:h:m:s.",
        ));
    }
    let units = [1.0f64, 60.0, 3600.0, 86400.0];
    let mut total = 0.0f64;
    for (i, &u) in units.iter().take(parts.len()).enumerate() {
        let p = jtrim(parts[parts.len() - 1 - i]);
        let v = f64::from_bits(crate::java::parse_double_bits(
            &p.encode_utf16().collect::<Vec<_>>(),
        )?);
        if !v.is_finite() || v < 0.0 {
            return Err(JavaError::new(
                "IllegalArgumentException",
                "Invalid time part.",
            ));
        }
        total += v * u;
    }
    if total > 315_576_000.0 {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Jump up to 10 years at a time.",
        ));
    }
    Ok(if negative { -total } else { total })
}

pub fn parse_help(text: &str) -> Vec<Topic> {
    let mut out = Vec::new();
    let mut title: Option<String> = None;
    let mut body = String::new();
    for line in text.split('\n') {
        if let Some(rest) = line.strip_prefix("## ") {
            if let Some(t) = title.take() {
                out.push(Topic {
                    title: t,
                    body: jtrim(&body).to_owned(),
                });
            }
            title = Some(jtrim(rest).to_owned());
            body.clear();
        } else if title.is_some() {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some(t) = title {
        out.push(Topic {
            title: t,
            body: jtrim(&body).to_owned(),
        });
    }
    out
}

pub fn search_help(topics: &[Topic], query: Option<&str>) -> Vec<Topic> {
    let q = query.map(|s| jtrim(s).to_lowercase()).unwrap_or_default();
    if q.is_empty() {
        return topics.to_vec();
    }
    let terms: Vec<&str> = q.split_whitespace().collect();
    let mut titled = Vec::new();
    let mut bodied = Vec::new();
    for t in topics {
        let title_low = t.title.to_lowercase();
        let all = format!("{title_low}\n{}", t.body.to_lowercase());
        let mut every = true;
        let mut in_title = true;
        for term in &terms {
            if !all.contains(term) {
                every = false;
                break;
            }
            if !title_low.contains(term) {
                in_title = false;
            }
        }
        if every {
            if in_title {
                titled.push(t.clone());
            } else {
                bodied.push(t.clone());
            }
        }
    }
    titled.extend(bodied);
    titled
}

// helper: batch the LiveWorkspace region-log loops without a JNI call for each result.
pub fn format_rows(
    rows: &mut [crate::live_saved_list::Entry],
    search: bool,
) -> Result<String, JavaError> {
    if search {
        for group in rows.chunk_by_mut(|a, b| a.address == b.address) {
            group.sort_by_key(|e| rank(e.kind));
        }
    }
    let mut out = String::new();
    for e in rows {
        let key: Vec<u16> = e.xor_key.encode_utf16().collect();
        let mut value = crate::live_value::display_keyed(
            &e.value,
            e.kind,
            e.address as u64,
            true,
            e.byte_order,
            Some(&key),
        )
        .or_else(|_| {
            crate::live_value::display_ordered(
                &e.value,
                e.kind,
                e.address as u64,
                true,
                e.byte_order,
            )
        })?;
        if matches!(e.kind, 4 | 5) {
            value = plain_decimal(&value);
        }
        out.push_str(&gg_line(
            e.address,
            e.kind,
            &grouped(Some(&value)).unwrap_or_default(),
        )?);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_basics() {
        assert_eq!(grouped(Some("-1234567")).as_deref(), Some("-1,234,567"));
        assert_eq!(
            gg_line(0x12c43268, 2, "100").expect("valid kind"),
            "12C43268 100 Dword (100)"
        );
        assert_eq!(parse_jump("1:30").unwrap(), 90.0);
        assert_eq!(parse_jump("-5").unwrap(), -5.0);
        let topics = parse_help("## Fuzzy\nFind changed.\n## Other\nNothing.\n");
        assert_eq!(search_help(&topics, Some("fuzzy")).len(), 1);
    }
}
