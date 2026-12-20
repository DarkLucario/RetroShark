// java: clear
pub fn transient_files() -> Vec<String> {
    let mut files = Vec::with_capacity(4);
    for suffix in ["", ".tmp"] {
        for format in ["json", "dsw"] {
            files.push(format!("live-session.{format}{suffix}"));
        }
    }
    files
}

pub fn is_transient_result_store(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("results-") else {
        return false;
    };
    let Some(digits) = rest
        .strip_suffix(".dsr.idx")
        .or_else(|| rest.strip_suffix(".dsr"))
    else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

// java: clear
// kept-in-java: clear - directory traversal, canonical parent guards, deletion and logging
pub fn transient_result_mask(names: &[String]) -> Vec<u8> {
    names
        .iter()
        .map(|name| u8::from(is_transient_result_store(name)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_transient_result_files_only() {
        assert!(is_transient_result_store("results-12345.dsr"));
        assert!(is_transient_result_store("results-0.dsr.idx"));
        assert!(!is_transient_result_store("results-abc.dsr"));
        assert!(!is_transient_result_store("live-saved-1-2.json"));
    }
}
