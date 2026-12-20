pub const MAX_FILE: usize = 16 * 1024 * 1024;
pub const MAX_TOTAL: usize = 64 * 1024 * 1024;
pub const MAX_FILES: usize = 512;

pub const FORMATS: [&str; 7] = [
    "CWCheat (PSP) .ini",
    "GameShark (PS1 / N64) .cht",
    "CodeBreaker (PS2) .pnach",
    "Action Replay (DS / 3DS) .txt",
    "Gecko / Action Replay (GC / Wii) .ini",
    "RetroArch .cht",
    "Atmosphere (Switch) .txt",
];

pub fn extension(format: i32) -> &'static str {
    if format == 0 || format == 4 {
        ".ini"
    } else if format == 1 || format == 5 {
        ".cht"
    } else if format == 2 {
        ".pnach"
    } else {
        ".txt"
    }
}

pub fn template(format: i32) -> &'static str {
    match format {
        0 => "_S GAME-ID\n_G Untitled Game\n// Add _C0 Name and _L address value lines.\n",
        1 => "# GameShark cheat file — add game-specific codes.\n",
        2 => "// PS2 PNACH cheat file. Add patch= lines for the game's CRC.\n",
        3 => "# Action Replay cheat file — add codes for the selected game/system.\n",
        4 => "[Gecko]\n\n[Gecko_Enabled]\n\n[ActionReplay]\n\n[ActionReplay_Enabled]\n",
        5 => "cheats = 0\n",
        _ => "# Atmosphere cheat file — name the file for the game's Build ID.\n",
    }
}

pub fn clean_archive_name(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let len = clean.len();
    if len > 100 {
        clean = clean[len - 100..].to_owned();
    }
    clean
}

pub fn is_supported_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".ini", ".txt", ".cht", ".db", ".pnach", ".xml", ".dat"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

// kept-in-java: name, archive, cached, remember - Android resolver, MessageDigest, file I/O and shared object identity.
pub fn read<F>(mut next: Option<F>, limit: i32) -> Result<Vec<u8>, crate::java::JavaError>
where
    F: FnMut() -> Result<Option<Vec<u8>>, crate::java::JavaError>,
{
    let io = |s: &str| crate::java::JavaError::new("IOException", s);
    let next = next.as_mut().ok_or_else(|| io("Cannot open file."))?;
    let mut out = Vec::new();
    while let Some(page) = next()? {
        if out.len() + page.len() > limit.max(0) as usize || limit < 0 {
            return Err(io("Cheat file exceeds size limit."));
        }
        out.extend_from_slice(&page);
    }
    Ok(out)
}

pub fn remove_legacy_defaults(name: &str, text: Option<&str>) -> bool {
    name.ends_with("gg-list-default.txt")||text.is_some_and(|s|matches!(crate::imported_cheats::parse_any(s,name).as_deref(),Ok([e]) if e.name=="Set byte at 0x200"))
}

pub fn import_database(data: &[u8]) -> Result<bool, crate::java::JavaError> {
    if data.len() >= 4 && data.starts_with(b"PK") {
        return Ok(true);
    }
    if data.len() > MAX_FILE {
        return Err(crate::java::JavaError::new(
            "IOException",
            "Single cheat files are limited to 16 MiB.",
        ));
    }
    Ok(false)
}

pub fn parse(
    text: &str,
    source: &str,
) -> Result<Vec<crate::imported_cheats::Entry>, crate::java::JavaError> {
    crate::imported_cheats::parse_any(text, source)
}

pub fn directory(names: &[String]) -> Vec<i32> {
    names
        .iter()
        .enumerate()
        .filter_map(|(i, n)| is_supported_filename(n).then_some(i as i32))
        .collect()
}

// helper: charge each limit at the original file, directory or cache boundary.
pub fn check_limit(kind: i32, count: i64) -> Result<(), crate::java::JavaError> {
    let (max, msg) = match kind {
        0 => (MAX_FILES, "Database exceeds 512 files."),
        1 => (MAX_TOTAL, "Database exceeds 64 MiB expanded."),
        2 => (64, "Directory exceeds 64 folders."),
        3 => (MAX_FILES, "Directory exceeds 512 cheat files."),
        4 => (MAX_TOTAL, "Directory exceeds 64 MiB."),
        5 => (8192, "Directory exceeds 8192 cheat entries."),
        _ => {
            return Err(crate::java::JavaError::new(
                "IllegalArgumentException",
                "Unknown library limit.",
            ));
        }
    };
    if count > max as i64 {
        return Err(crate::java::JavaError::new("IOException", msg));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_and_cleaning() {
        assert_eq!(extension(0), ".ini");
        assert_eq!(extension(2), ".pnach");
        assert_eq!(extension(5), ".cht");
        assert_eq!(clean_archive_name("a/b c:d.txt"), "a_b_c_d.txt");
        assert!(is_supported_filename("GAME.PNACH"));
        assert!(!is_supported_filename("readme.md"));
    }
}
