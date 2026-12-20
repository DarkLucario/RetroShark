pub const CATEGORY_EMULATOR: i32 = 0;
pub const CATEGORY_GAME: i32 = 1;
pub const CATEGORY_INSTALLED: i32 = 2;
pub const CATEGORY_SYSTEM: i32 = 3;

const EMULATOR_TOKENS: &[&str] = &[
    "retroarch",
    "ppsspp",
    "dolphin",
    "duckstation",
    "aethersx2",
    "nethersx2",
    "citra",
    "lime3ds",
    "azahar",
    "yuzu",
    "sudachi",
    "suyu",
    "eden",
    "skyline",
    "strato",
    "ryujinx",
    "eggns",
    "drastic",
    "melonds",
    "mupen64",
    "redream",
    "flycast",
    "vita3k",
    "winlator",
    "scummvm",
    "myboy",
    "myoldboy",
    "johnemulators",
    "pizzaboy",
    "lemuroid",
    "epsxe",
    "fpse",
    "explusalpha",
    "snes9x",
    "dosbox",
    "magicbox",
    "exagear",
    "mobox",
    "hakux",
    "haku_x",
    "xemu",
];

const WINE_SYSTEM_EXES: &[&str] = &[
    "steam.exe",
    "winedevice.exe",
    "services.exe",
    "explorer.exe",
    "plugplay.exe",
    "svchost.exe",
    "rpcss.exe",
    "conhost.exe",
    "tabtip.exe",
    "winemenubuilder.exe",
    "rundll32.exe",
    "start.exe",
    "wineboot.exe",
    "wineserver.exe",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "spoolsv.exe",
    "dllhost.exe",
    "msiexec.exe",
    "regedit.exe",
    "taskmgr.exe",
];

pub fn pc_game_exe_name(command: Option<&str>) -> Option<String> {
    let command = command?;
    let norm = command.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let low = base.to_lowercase();
    let stem = low.strip_suffix(".exe")?;
    if stem.starts_with("unitycrashhandler")
        || stem == "crashpad_handler"
        || WINE_SYSTEM_EXES.contains(&low.as_str())
    {
        return None;
    }
    Some(base.to_owned())
}

pub fn is_emulator(package_name: Option<&str>, name: Option<&str>) -> bool {
    let pkg = package_name.unwrap_or("").to_lowercase();
    let name = name.unwrap_or("").to_lowercase();
    EMULATOR_TOKENS
        .iter()
        .any(|t| pkg.contains(t) || name.contains(t))
}

pub fn treated_as_system(
    package_name: Option<&str>,
    name: Option<&str>,
    command: Option<&str>,
) -> bool {
    let pkg = package_name.unwrap_or("");
    let name = name.unwrap_or("");
    const MAGISK: &str = "com.topjohnwu.magisk"; // recorded-literal: Android package ID from ProcessCatalog.java treatedAsSystem
    const HAKU: &str = "com.rfandango.haku_x"; // recorded-literal: Android package ID from ProcessCatalog.java treatedAsSystem
    if pkg == MAGISK || name == "Magisk" || name.starts_with("Magisk (") {
        return true;
    }
    if pkg == HAKU && command.is_none_or(|c| !c.contains(":native")) {
        return true;
    }
    let firefox = pkg.starts_with("org.mozilla.") || name.starts_with("Firefox");
    firefox && command.is_some_and(|c| c.contains(':'))
}

pub fn format_information(
    name: &str,
    architecture: &str,
    pid: &str,
    kib: i64,
    game_info: Option<&str>,
) -> String {
    let mib = kib / 1024;
    let mut out = format!("{name} [{architecture}] [{pid}] [{mib} MiB RSS]");
    if let Some(info) = game_info.filter(|s| !s.is_empty()) {
        out.push('\n');
        out.push_str(info);
    }
    out
}

pub fn classify(installed: bool, is_emu: bool, is_game: bool) -> i32 {
    if !installed {
        CATEGORY_SYSTEM
    } else if is_emu {
        CATEGORY_EMULATOR
    } else if is_game {
        CATEGORY_GAME
    } else {
        CATEGORY_INSTALLED
    }
}

// java: load
// Rows for PackageManager: pid, start token, command, package, name, architecture, KiB, uid, PC game.
pub fn parse_rows(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        let mut fields = line.trim_end_matches('\t').split('\t');
        let (Some(pid), Some(token), Some(cmd)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if cmd.starts_with("com.retroshark.app") || cmd.contains("/com.retroshark.app/") {
            continue;
        }
        let exe = pc_game_exe_name(Some(cmd));
        let package = exe
            .as_deref()
            .unwrap_or_else(|| cmd.split(':').next().unwrap_or_default());
        let name = if exe.is_some() {
            &package[..package.len() - 4]
        } else {
            package
        };
        let arch = fields.next().unwrap_or("unknown");
        let kib = fields
            .next()
            .and_then(|n| crate::java::parse_long(&n.encode_utf16().collect::<Vec<_>>(), 10).ok())
            .unwrap_or_default();
        let uid = fields
            .next()
            .and_then(|n| crate::java::parse_int(&n.encode_utf16().collect::<Vec<_>>()).ok())
            .unwrap_or_default();
        out.extend([pid, token, cmd, package, name, arch].map(str::to_owned));
        out.extend([kib.to_string(), uid.to_string(), exe.is_some().to_string()]);
    }
    out
}

// java: load
// PackageManager labels and flags are available only after the first pass.
pub fn categories(rows: &[String]) -> Vec<u8> {
    rows.as_chunks::<5>()
        .0
        .iter()
        .map(|r| {
            let (pkg, name, cmd) = (
                Some(r[0].as_str()),
                Some(r[1].as_str()),
                Some(r[2].as_str()),
            );
            let installed = r[3] == "true" && !treated_as_system(pkg, name, cmd);
            classify(installed, is_emulator(pkg, name), r[4] == "true") as u8
        })
        .collect()
}

// java: information
pub fn descriptions(rows: &[String]) -> Vec<String> {
    rows.as_chunks::<5>()
        .0
        .iter()
        .map(|r| {
            format_information(
                &r[0],
                &r[1],
                &r[2],
                r[3].parse().unwrap_or_default(),
                Some(&r[4]),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_emulators_pc_games_and_system() {
        assert_eq!(
            pc_game_exe_name(Some(r"C:\games\HollowKnight.exe")).as_deref(),
            Some("HollowKnight.exe")
        );
        assert_eq!(pc_game_exe_name(Some(r"C:\windows\explorer.exe")), None);
        assert!(is_emulator(Some("org.ppsspp.ppsspp"), Some("PPSSPP")));
        assert!(treated_as_system(
            Some("org.mozilla.firefox"),
            Some("Firefox"),
            Some("org.mozilla.firefox:tab")
        ));
        assert_eq!(classify(true, true, false), CATEGORY_EMULATOR);
    }
}
