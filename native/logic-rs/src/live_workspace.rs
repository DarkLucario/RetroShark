pub fn fast_scan_label(alignment: i32, digits: &str) -> String {
    if !digits.is_empty() {
        format!("Fast: …{digits}")
    } else if alignment == 0 {
        "Fast: Off".into()
    } else {
        format!("Fast: {alignment}-byte align")
    }
}

pub fn protection_label(flags: &str) -> String {
    if flags.is_empty() {
        return "Prot: Any".into();
    }
    let mut result = String::from("Prot:");
    for c in flags.chars() {
        result.push_str(match c {
            'w' => " W+",
            'W' => " W-",
            'x' => " X+",
            'X' => " X-",
            'c' => " CoW+",
            'C' | 's' => " CoW-",
            _ => "",
        });
    }
    result
}

pub fn hex_option(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(value.len() * 2);
    for b in value.bytes() {
        write!(out, "{b:02x}").expect("writing to a String");
    }
    out
}

#[cfg(test)]
mod tests {}
