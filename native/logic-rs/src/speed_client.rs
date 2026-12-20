use crate::java::JavaError;

#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub rate: f64,
    pub mask: i32,
    pub hooks: i32,
    pub rng: i32,
    pub calls: i64,
    pub offset_nanos: i64,
    pub rng_calls: i64,
    pub active: bool,
    pub pending: bool,
    pub stale_target: bool,
    pub message: String,
}

fn io(msg: &str) -> JavaError {
    JavaError::new("IOException", msg)
}

fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

pub fn validate_identity(pid: &str, token: &str) -> Result<(), JavaError> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(token) {
        return Err(io("Invalid target identity"));
    }
    Ok(())
}

pub fn validate_set(speed: f64, mask: i32) -> Result<(), JavaError> {
    if !speed.is_finite() || !(0.1..=1000.0).contains(&speed) || mask <= 0 || (mask & !31) != 0 {
        return Err(io("Choose 0.1x-1000x and at least one timer"));
    }
    Ok(())
}

pub fn format_set(speed: f64, mask: i32) -> String {
    format!("SET {speed:.6} {mask}")
}

pub fn format_jump(seconds: f64) -> String {
    format!("JUMP {seconds:.9}")
}

pub fn format_rng(mask: i32, q_value: i64, q_step: i64, d_value: f64, d_step: f64) -> String {
    if mask == 0 {
        "RNG 0".into()
    } else {
        format!("RNG {mask} {q_value} {q_step} {d_value:.17} {d_step:.17}")
    }
}

pub fn parse_owner_token(stat: &str) -> Result<String, JavaError> {
    let idx = stat
        .rfind(") ")
        .ok_or_else(|| io("Cannot read owner identity"))?;
    let fields: Vec<&str> = jtrim(&stat[idx + 2..]).split_whitespace().collect();
    if fields.len() <= 19 {
        return Err(io("Cannot read owner identity"));
    }
    Ok(fields[19].to_owned())
}

pub fn parse_ready(line: &str) -> Result<(), JavaError> {
    let mut parts = line.split(' ');
    let (Some("READY"), Some(a), Some(b), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io(line));
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(a) || !digits(b) {
        return Err(io(line));
    }
    Ok(())
}

pub fn parse_page_response(text: &str) -> Result<i64, JavaError> {
    let t = jtrim(text);
    for (_, tail) in t
        .match_indices("PAGE ")
        .map(|(i, m)| (i, &t[i + m.len()..]))
    {
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            return tail[..digits]
                .parse::<u64>()
                .map(|n| n as i64)
                .map_err(|_| JavaError::new("NumberFormatException", &tail[..digits]));
        }
    }
    if t.is_empty() {
        Err(io("allocatePage failed"))
    } else {
        let stripped = t.strip_prefix("ERROR:").or_else(|| t.strip_prefix("ERROR"));
        Err(io(stripped.map(str::trim_start).unwrap_or(t)))
    }
}

pub fn parse_region_response(text: &str) -> Result<[i64; 2], JavaError> {
    let t = jtrim(text);
    for (i, matched) in t.match_indices("PAGE ") {
        let tail = &t[i + matched.len()..];
        let Some((first, rest)) = tail.split_once(' ') else {
            continue;
        };
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) && digits > 0 {
            let addr = first
                .parse::<u64>()
                .map_err(|_| JavaError::new("NumberFormatException", first))?;
            let size = rest[..digits]
                .parse::<i64>()
                .map_err(|_| JavaError::new("NumberFormatException", &rest[..digits]))?;
            return Ok([addr as i64, size]);
        }
    }
    if t.is_empty() {
        Err(io("Remote allocation failed"))
    } else {
        let stripped = t.strip_prefix("ERROR:").or_else(|| t.strip_prefix("ERROR"));
        Err(io(stripped.map(str::trim_start).unwrap_or(t)))
    }
}

// java: parse
pub fn parse_state(line: &str) -> Result<State, JavaError> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if line.starts_with(char::is_whitespace) || (f.len() != 7 && f.len() != 10) || f[0] != "OK" {
        return Err(io(line));
    }
    let bad = || io("Invalid speed response");
    let extended = f.len() == 10;
    let rate = f64::from_bits(
        crate::java::parse_double_bits(&f[1].encode_utf16().collect::<Vec<_>>())
            .map_err(|_| bad())?,
    );
    let mask = f[2].parse::<i32>().map_err(|_| bad())?;
    let hooks = f[3].parse::<i32>().map_err(|_| bad())?;
    let calls = f[4]
        .parse::<i64>()
        .map_err(|_| bad())?
        .wrapping_add(f[5].parse::<i64>().map_err(|_| bad())?)
        .wrapping_add(f[6].parse::<i64>().map_err(|_| bad())?);
    let offset_nanos = if extended {
        f[7].parse::<i64>().map_err(|_| bad())?
    } else {
        0
    };
    let rng = if extended {
        f[8].parse::<i32>().map_err(|_| bad())?
    } else {
        0
    };
    let rng_calls = if extended {
        f[9].parse::<i64>().map_err(|_| bad())?
    } else {
        0
    };
    Ok(State {
        rate,
        mask,
        hooks,
        rng,
        calls,
        offset_nanos,
        rng_calls,
        active: true,
        pending: false,
        stale_target: false,
        message: "Native timers connected".into(),
    })
}

// java: allocatePage, allocateRegion, deallocateRegion (preflight only)
pub fn validate_range(
    pid: &str,
    token: &str,
    operation: i32,
    address: i64,
    size: i64,
) -> Result<(), JavaError> {
    let valid_size = (1..=64 * 1024 * 1024).contains(&size);
    if operation == 2 {
        if validate_identity(pid, token).is_err() || address == 0 || !valid_size {
            return Err(io("Invalid remote allocation identity or range"));
        }
    } else {
        validate_identity(pid, token)?;
        if operation == 0 && size & !7 != 0 {
            return Err(io("Invalid page protection"));
        }
        if operation == 1 && !valid_size {
            return Err(io("Allocation size must be 1 byte to 64 MiB"));
        }
    }
    Ok(())
}

pub fn verify_release(text: &str) -> Result<(), JavaError> {
    if text == "FREED" {
        return Ok(());
    }
    if text.is_empty() {
        return Err(io("Remote deallocation failed"));
    }
    let stripped = text
        .strip_prefix("ERROR:")
        .or_else(|| text.strip_prefix("ERROR"));
    Err(io(stripped.map(str::trim_start).unwrap_or(text)))
}

// java: set, jump, randomize, scope. Android Formatter supplies the locale-independent decimal fields.
pub fn format_command(
    kind: i32,
    mask: i32,
    q_value: i64,
    q_step: i64,
    first: &str,
    second: &str,
) -> String {
    match kind {
        0 => format!("SET {first} {mask}"),
        1 => format!("JUMP {first}"),
        2 if mask == 0 => "RNG 0".into(),
        2 => format!("RNG {mask} {q_value} {q_step} {first} {second}"),
        _ => format!("SCOPE {}", i32::from(mask != 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_speed_state_and_responses() {
        let s = parse_state("OK 2.0 3 15 100 200 300 1000 1 5").unwrap();
        assert_eq!(s.rate, 2.0);
        assert_eq!(s.calls, 600);
        assert_eq!(s.offset_nanos, 1000);
        assert_eq!(s.rng, 1);
        assert_eq!(s.rng_calls, 5);
        assert_eq!(parse_page_response("PAGE 4096").unwrap(), 4096);
        assert_eq!(
            parse_region_response("PAGE 8192 4096").unwrap(),
            [8192, 4096]
        );
        assert!(parse_ready("READY 123 456").is_ok());
        assert!(validate_identity("123", "456").is_ok());
        assert!(validate_identity("abc", "456").is_err());
    }
}
