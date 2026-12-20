use crate::emulator_memory::Bank;
use crate::java::JavaError;
use crate::json::{self, Value};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GameId {
    pub source: String,
    pub system: String,
    pub profile: String,
    pub game_id: String,
    pub title: String,
    pub path: String,
    pub bank_start: i64,
    pub regions: String,
    pub maps: String,
    pub region: String,
}

impl GameId {
    pub fn found(&self) -> bool {
        self.source != "none" && !self.game_id.is_empty()
    }

    pub fn display_title(&self, show_region: bool) -> String {
        if !self.found() {
            return String::new();
        }
        let tag = if show_region && !self.region.is_empty() {
            format!("[{}] ", self.region)
        } else {
            String::new()
        };
        if self.title.is_empty() {
            format!("{} · {tag}[{}]", self.system, self.game_id)
        } else {
            format!("{} {tag}[{}]", self.title, self.game_id)
        }
    }

    pub fn summary(&self) -> String {
        if !self.found() {
            return "No console game ID detected in open files or guest RAM.".into();
        }
        let via = if self.source == "fd" {
            "Open ROM/ISO (/proc/pid/fd)"
        } else {
            "Guest RAM signature"
        };
        let mut out = format!("{} · {}", self.system, self.game_id);
        if !self.region.is_empty() {
            out.push_str(" · ");
            out.push_str(&self.region);
        }
        if !self.title.is_empty() {
            out.push_str(" · ");
            out.push_str(&self.title);
        }
        out.push_str("\nSource: ");
        out.push_str(via);
        if !self.path.is_empty() {
            out.push_str("\nPath: ");
            out.push_str(&self.path);
        }
        out
    }
}

pub fn parse_game_id(raw: &str) -> Result<GameId, JavaError> {
    let val = json::parse(raw)?;
    let bank_hex = val.opt_str("bankStart", "");
    let bank_start = if bank_hex.is_empty() {
        0
    } else {
        u64::from_str_radix(&bank_hex, 16)
            .map_err(|_| JavaError::new("NumberFormatException", &bank_hex))? as i64
    };
    Ok(GameId {
        source: val.opt_str("source", "none"),
        system: val.opt_str("system", ""),
        profile: val.opt_str("profile", ""),
        game_id: val.opt_str("gameId", ""),
        title: val.opt_str("title", ""),
        path: val.opt_str("path", ""),
        bank_start,
        regions: String::new(),
        maps: String::new(),
        region: val.opt_str("region", ""),
    })
}

pub fn parse_game_id_full(raw: &str) -> Result<GameId, JavaError> {
    let r = raw.find("\n--REGIONS--\n");
    let m = raw.find("\n--MAPS--\n");
    if let (Some(r), Some(m)) = (r, m)
        && m >= r
    {
        let mut det = parse_game_id(raw[..r].trim_matches(|c: char| c <= ' '))?;
        det.regions = raw[r + 13..m + 1].to_owned();
        det.maps = raw[m + 10..].to_owned();
        return Ok(det);
    }
    parse_game_id(raw.trim_matches(|c: char| c <= ' '))
}

pub fn validate_root_request(
    operation: &str,
    pid: &str,
    token: &str,
    address: &str,
    size: &str,
) -> Result<(), JavaError> {
    let lower = !operation.is_empty() && operation.bytes().all(|b| b.is_ascii_lowercase());
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !lower || !digits(pid) || !digits(token) || !digits(address) || !digits(size) {
        return Err(JavaError::new("IOException", "Invalid request."));
    }
    Ok(())
}

pub fn bank_holds_game_id(
    bank: &Bank,
    det: &GameId,
    mut read: impl FnMut(i64, usize) -> Option<Vec<u8>>,
) -> bool {
    let id = det.game_id.trim_matches(|c: char| c <= ' ');
    if id.encode_utf16().count() < 6 {
        return false;
    }
    let id: String = id
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect();
    let no_dash = id.replace('-', "");
    let needles = [id.as_bytes(), no_dash.as_bytes()];
    let chunk = 1i64 << 20;
    let overlap = 16i64;
    let size = (bank.end - bank.host).min(64i64 << 20);
    let mut at = 0i64;
    while at < size {
        let len = (chunk + overlap).min(size - at) as usize;
        let Some(data) = read(bank.host + at, len) else {
            return false;
        };
        for needle in needles {
            if needle.is_empty() || data.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
        at += chunk;
    }
    false
}

// java: autoVerify
pub fn auto_verify(
    det: &GameId,
    maps: &str,
    reader: Option<&mut dyn FnMut(i64, usize) -> Option<Vec<u8>>>,
) -> Option<Bank> {
    if !det.found() || (det.bank_start == 0 && reader.is_none()) {
        return None;
    }
    let profile = crate::emulator_memory::PROFILES
        .iter()
        .find(|p| p.id == det.profile && !p.sizes.is_empty())?;
    let mut banks = crate::emulator_memory::candidates(maps, profile);
    if banks.len() != 1 {
        return None;
    }
    let mut bank = banks.pop()?;
    let signature = det.bank_start != 0 && (bank.host..bank.end).contains(&det.bank_start);
    if !signature && !bank_holds_game_id(&bank, det, reader?) {
        return None;
    }
    bank.verified = true;
    Some(bank)
}

// java: verifiedBank
pub fn decode_verified_bank(raw_json: &str, pid: &str, token: &str) -> Result<Bank, JavaError> {
    let val = json::parse(raw_json)?;
    if pid != val.opt_str("pid", "") || token != val.opt_str("token", "") {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Validate an emulator RAM bank for this process first.",
        ));
    }
    let parse_u = |k: &str| -> Result<i64, JavaError> {
        let s = val
            .get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| JavaError::new("JSONException", k))?;
        s.parse::<u64>()
            .map(|v| v as i64)
            .map_err(|_| JavaError::new("NumberFormatException", s))
    };
    let host = parse_u("host")?;
    let end = parse_u("end")?;
    let guest = parse_u("guest")?;
    let order = val
        .get("order")
        .and_then(Value::as_i32)
        .ok_or_else(|| JavaError::new("JSONException", "order"))?;
    let profile = val
        .get("profile")
        .and_then(Value::as_str)
        .ok_or_else(|| JavaError::new("JSONException", "profile"))?;
    let mut bank = Bank::new(host, end, guest, order, profile, "verified")?;
    bank.verified = true;
    Ok(bank)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_game_id_full_and_checks_pid_token() {
        let raw = "{\"source\":\"fd\",\"system\":\"PSP\",\"profile\":\"psp\",\"gameId\":\"ULUS-10000\",\"title\":\"Test\",\"region\":\"USA\",\"bankStart\":\"1000\"}\n--REGIONS--\nR\t1000\n--MAPS--\n1000-2000 r--p\n";
        let det = parse_game_id_full(raw).expect("parse");
        assert!(det.found());
        assert_eq!(det.display_title(true), "Test [USA] [ULUS-10000]");
        assert_eq!(det.bank_start, 0x1000);
        assert!(det.regions.starts_with("R\t1000"));
        assert!(det.maps.starts_with("1000-2000"));

        let saved = r#"{"pid":"42","token":"999","host":"4096","end":"8192","guest":"0","order":0,"profile":"psp"}"#;
        assert!(decode_verified_bank(saved, "42", "999").is_ok());
        assert!(decode_verified_bank(saved, "42", "888").is_err());
    }
}
