use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Result of the two-step game-ID detector (Step 1: open ROM/ISO fd; Step 2: guest RAM scan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub source: &'static str,
    pub system: &'static str,
    pub profile: &'static str,
    pub game_id: String,
    pub title: String,
    pub path: String,
    pub bank_start: u64,
    /// Release region from the serial / game code / XBE certificate (USA, EU, JP, ...); empty when unknown.
    pub region: String,
}

impl Detection {
    pub fn none() -> Self {
        Self {
            source: "none",
            system: "",
            profile: "",
            game_id: String::new(),
            title: String::new(),
            path: String::new(),
            bank_start: 0, region: String::new(),
        }
    }

    pub fn to_json(&self) -> String {
        let bank_hex = if self.bank_start != 0 {
            format!("{:x}", self.bank_start)
        } else {
            String::new()
        };
        format!(
            "{{\"source\":\"{}\",\"system\":\"{}\",\"profile\":\"{}\",\"gameId\":\"{}\",\"title\":\"{}\",\"path\":\"{}\",\"bankStart\":\"{}\",\"region\":\"{}\"}}",
            json_escape(self.source),
            json_escape(self.system),
            json_escape(self.profile),
            json_escape(&self.game_id),
            json_escape(&self.title),
            json_escape(&self.path),
            bank_hex,
            json_escape(&self.region),
        )
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

const MAX_RAM_SCAN_BYTES: usize = 256 * 1024 * 1024;
const RAM_CHUNK_BYTES: usize = 1024 * 1024;
const RAM_OVERLAP_BYTES: usize = 0x180;

const ROM_EXTENSIONS: &[&str] = &[
    "iso", "xiso", "cso", "pbp", "bin", "cue", "chd", "img", "mdf", "gcm", "wbfs", "rvz", "gcz", "ciso",
    "gba", "gbc", "gb", "nds", "dsi", "n64", "z64", "v64", "3ds", "cci", "cia", "nsp", "xci",
];

/// Runs Step 1 (`/proc/<pid>/fd`) then falls back to Step 2 (guest-RAM signature scan).
pub fn detect(pid: u32, maps: &str) -> Detection {
    // Cheapest first: open files, then the few-KiB environ/cmdline (PC/Steam/Proton), and only
    // then the bounded guest-RAM scan.
    let mut found = detect_from_proc_fd_with_maps(pid, Some(maps))
        .or_else(|| detect_pc_steam(pid, maps))
        .or_else(|| detect_from_proc_mem(pid, maps))
        .unwrap_or_else(Detection::none);
    if found.source == "fd" && found.title.is_empty() && !found.path.is_empty() {
        found.title = title_from_filename(&found.path);
    }
    full_title(&mut found);
    if found.region.is_empty() { found.region = infer_region(found.system, &found.game_id); }
    found
}

/// Release region from the ID conventions of each system; empty when the ID carries none.
pub fn infer_region(system: &str, game_id: &str) -> String {
    let id = game_id.as_bytes();
    let code = |c: u8| -> &'static str {
        match c {
            b'E' => "USA", b'J' => "JP", b'P' => "EU", b'D' => "DE", b'F' => "FR", b'I' => "IT",
            b'S' => "ES", b'U' => "AU", b'K' => "KR", b'X' | b'Y' | b'Z' => "EU", b'W' => "TW", b'C' => "CN",
            _ => "",
        }
    };
    let region = match system {
        // Serial prefix letter 3: SLUS / ULUS = USA, SLES / ULES = EU, SLPS / ULJM = JP, ...
        "PS1" | "PS2" | "PSP" => match id.get(2) {
            Some(b'U') => "USA", Some(b'E') => "EU", Some(b'P') | Some(b'J') => "JP", Some(b'A') => "ASIA", Some(b'K') => "KR", _ => "",
        },
        // 4-character game code, region in the last letter (GALE = USA, RPJE = USA, IRBO = ...).
        "GameCube" | "Wii" | "N64" | "NDS" | "GBA" => match id.get(3) { Some(&c) => if c == b'O' { "INT" } else { code(c) }, None => "" },
        // CTR-P-AC7E: last letter of the product code; A = region-free.
        "3DS" => match id.last() { Some(b'A') => "ALL", Some(b'T') => "TW", Some(&c) => code(c), None => "" },
        _ => "",
    };
    region.to_string()
}

/// XBE certificate GameRegion bits: 1 North America, 2 Japan, 4 rest of world, 0x80000000 manufacturing.
fn xbe_region(mask: u32) -> String {
    if mask & 7 == 7 || mask & 0x8000_0000 != 0 { return "ALL".into(); }
    let mut parts = Vec::new();
    if mask & 1 != 0 { parts.push("USA"); }
    if mask & 2 != 0 { parts.push("JP"); }
    if mask & 4 != 0 { parts.push("EU"); }
    parts.join("/")
}

// ---- Full game names for GBA and NDS (their headers hold only a 12-character short title) ----

/// Replaces a GBA/NDS short header title with the full name: the NDS banner's English title, or the
/// GBA ROM's cleaned file name. The ROM is the open file when known, otherwise a ROM file whose header
/// carries the same game code, found under the usual ROM folders.
pub fn full_title(det: &mut Detection) {
    if det.system != "NDS" && det.system != "GBA" { return; }
    let rom = if !det.path.is_empty() && Path::new(&det.path).is_file() && rom_code(Path::new(&det.path), det.system).as_deref() == Some(det.game_id.as_str()) {
        Some(PathBuf::from(&det.path))
    } else {
        find_rom_by_code(det.system, &det.game_id)
    };
    let Some(rom) = rom else { return };
    let name = if det.system == "NDS" { nds_banner_title(&rom).or_else(|| clean_rom_name(&rom)) } else { clean_rom_name(&rom) };
    if let Some(name) = name.filter(|n| !n.is_empty()) { det.title = name; }
}

const GBA_CODE_AT: usize = 0xAC;
const NDS_CODE_AT: usize = 0x0C;

/// First bytes of a ROM: the file itself, or the first .gba/.nds entry of a zip (only the head is inflated).
fn rom_head(path: &Path, want: usize) -> Option<Vec<u8>> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let mut file = File::open(path).ok()?;
    if !lower.ends_with(".zip") {
        let mut buf = vec![0u8; want];
        let got = read_at(&mut file, 0, &mut buf).ok()?;
        buf.truncate(got);
        return Some(buf);
    }
    // Zip local file header: method at 8, compressed size at 18, name length at 26, extra length at 28.
    let mut local = [0u8; 30];
    if read_at(&mut file, 0, &mut local).ok()? != 30 || &local[..4] != b"PK\x03\x04" { return None; }
    let method = u16::from_le_bytes([local[8], local[9]]);
    let name_len = u16::from_le_bytes([local[26], local[27]]) as u64;
    let extra_len = u16::from_le_bytes([local[28], local[29]]) as u64;
    let mut compressed = vec![0u8; 64 * 1024];
    let got = read_at(&mut file, 30 + name_len + extra_len, &mut compressed).ok()?;
    compressed.truncate(got);
    match method {
        0 => { compressed.truncate(want); Some(compressed) }
        8 => {
            use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
            let mut state = DecompressorOxide::new();
            let mut out = vec![0u8; 64 * 1024];
            let (_, _, written) = decompress(&mut state, &compressed, &mut out, 0, inflate_flags::TINFL_FLAG_HAS_MORE_INPUT | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
            out.truncate(written.min(want));
            (out.len() >= 0xC0.min(want)).then_some(out)
        }
        _ => None,
    }
}

fn rom_code(path: &Path, system: &str) -> Option<String> {
    let at = if system == "NDS" { NDS_CODE_AT } else { GBA_CODE_AT };
    let head = rom_head(path, 0x200)?;
    let code = head.get(at..at + 4)?;
    code.iter().all(|b| b.is_ascii_alphanumeric()).then(|| String::from_utf8_lossy(code).into_owned())
}

/// NDS banner English title (UTF-16LE at banner + 0x340); title and subtitle lines are kept, the
/// publisher line is dropped.
fn nds_banner_title(path: &Path) -> Option<String> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".zip") { return None; }
    let mut file = File::open(path).ok()?;
    let mut word = [0u8; 4];
    read_at(&mut file, 0x68, &mut word).ok()?;
    let banner = u32::from_le_bytes(word) as u64;
    if banner == 0 { return None; }
    let mut raw = [0u8; 0x100];
    if read_at(&mut file, banner + 0x340, &mut raw).ok()? != 0x100 { return None; }
    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    let text = String::from_utf16_lossy(&units);
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let keep = if lines.len() > 1 { &lines[..lines.len() - 1] } else { &lines[..] };
    let title = keep.join(" ");
    (!title.is_empty()).then_some(title)
}

/// File name without extension and without (region)/[dump] tags, e.g. "Dragon Ball Z - Buu's Fury".
fn clean_rom_name(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_string_lossy().into_owned();
    let mut out = String::new();
    let mut depth = 0i32;
    for ch in stem.chars() {
        match ch { '(' | '[' => depth += 1, ')' | ']' => depth = (depth - 1).max(0), _ if depth == 0 => out.push(ch), _ => {} }
    }
    // ROM file names are ASCII; restore the official accented spelling of known series names.
    let cleaned = out.split_whitespace().map(|w| if w.eq_ignore_ascii_case("pokemon") { "Pokémon" } else { w }).collect::<Vec<_>>().join(" ");
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Searches the usual ROM folders (internal storage and SD cards, five levels deep) for a GBA/NDS ROM
/// carrying `code`. Header reads are cached by path, size and modified time next to the helper.
fn find_rom_by_code(system: &str, code: &str) -> Option<PathBuf> {
    let exts: &[&str] = if system == "NDS" { &[".nds", ".zip"] } else { &[".gba", ".zip"] };
    let cache_path = std::env::current_exe().ok()?.with_file_name("rom-codes.tsv");
    let mut cache: std::collections::HashMap<String, (String, String)> = fs::read_to_string(&cache_path).unwrap_or_default().lines()
        .filter_map(|l| { let f: Vec<&str> = l.splitn(3, '\t').collect(); (f.len() == 3).then(|| (f[2].to_string(), (f[0].to_string(), f[1].to_string()))) }).collect();
    let mut roots: Vec<PathBuf> = vec![PathBuf::from("/storage/emulated/0")];
    if let Ok(entries) = fs::read_dir("/storage") {
        for e in entries.flatten() { let n = e.file_name().to_string_lossy().into_owned(); if n != "emulated" && n != "self" { roots.push(e.path()); } }
    }
    let mut pending: Vec<(PathBuf, u32)> = roots.into_iter().map(|r| (r, 0)).collect();
    let mut found = None;
    let mut changed = false;
    let mut visited = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        visited += 1;
        if visited > 4096 { break; }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            let Ok(meta) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if meta.is_dir() {
                if depth < 5 && !name.starts_with('.') && name != "android" { pending.push((path, depth + 1)); }
                continue;
            }
            if !exts.iter().any(|x| name.ends_with(x)) { continue; }
            // Zips are only read inside folders named for the system, to keep the scan small.
            if name.ends_with(".zip") && !dir.to_string_lossy().to_ascii_lowercase().contains(&system.to_ascii_lowercase()) { continue; }
            let key = path.to_string_lossy().into_owned();
            let stamp = format!("{}:{}", meta.len(), meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0));
            let found_code = match cache.get(&key) {
                Some((s, c)) if *s == stamp => c.clone(),
                _ => { let c = rom_code(&path, system).unwrap_or_default(); cache.insert(key.clone(), (stamp, c.clone())); changed = true; c }
            };
            if found_code == code && found.is_none() { found = Some(path); }
        }
    }
    if changed {
        let text: String = cache.iter().map(|(p, (s, c))| format!("{s}\t{c}\t{p}\n")).collect();
        let _ = fs::write(&cache_path, text);
    }
    found
}

/// Step 1: inspect open file descriptors in `/proc/<pid>/fd` for a known console ROM/ISO image.
pub fn detect_from_proc_fd(pid: u32) -> Option<Detection> {
    detect_from_proc_fd_with_maps(pid, None)
}

/// Same as `detect_from_proc_fd`, reusing an already-read `/proc/<pid>/maps` for Switch disambiguation.
fn detect_from_proc_fd_with_maps(pid: u32, known_maps: Option<&str>) -> Option<Detection> {
    let entries = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    let mut rom_candidates: Vec<(u64, std::path::PathBuf)> = Vec::new();
    let mut active_switch_hints: Vec<(String, String)> = Vec::new();
    for entry in entries.flatten() {
        let fd_name = entry.file_name();
        let fd_str = fd_name.to_string_lossy();
        if let Ok(target) = fs::read_link(entry.path()) {
            let text = target.to_string_lossy().into_owned();
            if is_candidate_rom_path(&text) {
                if !rom_candidates.iter().any(|(_, p)| p == &target) {
                    let pos = read_fd_pos(pid, &fd_str);
                    rom_candidates.push((pos, target));
                }
            } else if let Some(id) = extract_switch_title_id(text.as_bytes()) {
                active_switch_hints.push((id, text));
            }
        }
    }
    // Prefer ROMs with active read/seek position (`fdinfo` pos > 0) first.
    rom_candidates.sort_by(|a, b| b.0.cmp(&a.0));

    let mut parsed_roms: Vec<Detection> = Vec::new();
    for (_, path) in &rom_candidates {
        if let Ok(mut file) = File::open(path) {
            let path_str = path.to_string_lossy().into_owned();
            if let Some(mut det) = detect_from_reader(&mut file, &path_str) {
                if det.title.is_empty() && det.system == "Switch" {
                    det.title = title_from_filename(&path_str);
                }
                // Non-Switch ROMs or single Switch ROM with no competing hints return immediately.
                if det.system != "Switch" {
                    return Some(det);
                }
                parsed_roms.push(det);
            }
        }
    }

    // If Eden/Yuzu has an open shader/save/nand fd for a specific Switch Title ID, prefer that ROM.
    for (hint_id, hint_path) in &active_switch_hints {
        if let Some(det) = parsed_roms.iter().find(|d| &d.game_id == hint_id) {
            return Some(det.clone());
        }
        let lower = hint_path.to_ascii_lowercase();
        if lower.contains("shader") || lower.contains("cache") || lower.contains("nand") || lower.contains("save") {
            return Some(Detection {
            bank_start: 0, region: String::new(),
                source: "fd",
                system: "Switch",
                profile: "switch",
                game_id: hint_id.clone(),
                title: String::new(),
                path: hint_path.clone(),
            });
        }
    }

    if parsed_roms.len() == 1 {
        return parsed_roms.into_iter().next();
    }
    if parsed_roms.len() > 1 {
        let read_maps = if known_maps.is_none() { fs::read_to_string(format!("/proc/{pid}/maps")).ok() } else { None };
        if let Some(maps) = known_maps.or(read_maps.as_deref()) {
            if let Some(matched) = disambiguate_switch_in_mem(pid, maps, &parsed_roms) {
                return Some(matched);
            }
        }
        return parsed_roms.into_iter().next();
    }
    if let Some((id, path_str)) = active_switch_hints.into_iter().next() {
        return Some(Detection {
            bank_start: 0, region: String::new(),
            source: "fd",
            system: "Switch",
            profile: "switch",
            game_id: id,
            title: String::new(),
            path: path_str,
        });
    }
    None
}

fn disambiguate_switch_in_mem(pid: u32, maps: &str, candidates: &[Detection]) -> Option<Detection> {
    let mut mem = File::open(format!("/proc/{pid}/mem")).ok()?;
    let needles: Vec<([u8; 8], String, usize)> = candidates
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| {
            let val = u64::from_str_radix(&d.game_id, 16).ok()?;
            Some((val.to_le_bytes(), d.game_id.to_ascii_lowercase(), idx))
        })
        .collect();
    if needles.is_empty() {
        return None;
    }
    let mut regions: Vec<(u64, u64)> = Vec::new();
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !perms.starts_with("rw") || perms.contains('x') {
            continue;
        }
        let Some((a, b)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else {
            continue;
        };
        let name = parts.nth(3).unwrap_or("anonymous");
        let lower = name.to_ascii_lowercase();
        if lower.contains("dalvik") || lower.contains("jit-cache") || lower.contains("[stack") || lower.contains("zygote") {
            continue;
        }
        if name == "anonymous" || name.starts_with("[anon:") || lower.contains("scudo") || lower.contains("heap") {
            regions.push((start, end));
        }
    }
    // Check smaller heap/anon regions first (emulator C++ state), then larger guest RAM banks.
    regions.sort_by_key(|(s, e)| e.saturating_sub(*s));
    let mut scanned = 0usize;
    for (start, end) in regions {
        if scanned >= MAX_RAM_SCAN_BYTES {
            break;
        }
        let len = (end - start) as usize;
        let mut offset = 0usize;
        let mut overlap = Vec::new();
        while offset < len && scanned < MAX_RAM_SCAN_BYTES {
            let to_read = (len - offset).min(RAM_CHUNK_BYTES).min(MAX_RAM_SCAN_BYTES - scanned);
            let mut buf = vec![0u8; overlap.len() + to_read];
            buf[..overlap.len()].copy_from_slice(&overlap);
            let got = read_at(&mut mem, start + offset as u64, &mut buf[overlap.len()..]).unwrap_or(0);
            if got == 0 {
                break;
            }
            let total = overlap.len() + got;
            let hay = &buf[..total];
            if let Some(idx) = find_title_needle(hay, &needles) {
                return Some(candidates[idx].clone());
            }
            let tail = total.saturating_sub(RAM_OVERLAP_BYTES);
            overlap.clear();
            overlap.extend_from_slice(&hay[tail..total]);
            offset += got;
            scanned += got;
        }
    }
    None
}

/// One pass over `hay` for any candidate Title ID, as a little-endian u64 or as 16 ASCII hex digits
/// (case-insensitive). Returns the candidate index of the earliest hit.
fn find_title_needle(hay: &[u8], needles: &[([u8; 8], String, usize)]) -> Option<usize> {
    let values: Vec<u64> = needles.iter().map(|(le, _, _)| u64::from_le_bytes(*le)).collect();
    for i in 0..hay.len() {
        if i + 8 <= hay.len() {
            let v = u64::from_le_bytes([hay[i], hay[i + 1], hay[i + 2], hay[i + 3], hay[i + 4], hay[i + 5], hay[i + 6], hay[i + 7]]);
            if let Some(k) = values.iter().position(|&n| n == v) {
                return Some(needles[k].2);
            }
        }
        // Switch Title IDs start with "0100", so only a '0' can begin the ASCII form.
        if hay[i] == b'0' && i + 16 <= hay.len() {
            let window = &hay[i..i + 16];
            if let Some((_, _, idx)) = needles.iter().find(|(_, ascii, _)| window.eq_ignore_ascii_case(ascii.as_bytes())) {
                return Some(*idx);
            }
        }
    }
    None
}

fn read_fd_pos(pid: u32, fd: &str) -> u64 {
    let Ok(info) = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else {
        return 0;
    };
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("pos:") {
            if let Ok(pos) = rest.trim().parse::<u64>() {
                return pos;
            }
        }
    }
    0
}

fn title_from_filename(path: &str) -> String {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let before_bracket = stem.split('[').next().unwrap_or(stem);
    let before_paren = before_bracket.split('(').next().unwrap_or(before_bracket);
    before_paren.trim().to_string()
}

pub fn is_candidate_rom_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    for prefix in ["/dev/", "/proc/", "/sys/", "/system/", "/apex/", "/vendor/"] {
        if path.starts_with(prefix) {
            return false;
        }
    }
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    matches!(ext.as_deref(), Some(e) if ROM_EXTENSIONS.contains(&e))
}

/// Inspects an open ROM/ISO file using bounded reads to extract console system, Game ID, and title.
pub fn detect_from_reader<R: Read + Seek>(reader: &mut R, path_str: &str) -> Option<Detection> {
    let mut head = [0u8; 0x200];
    let n = read_at(reader, 0, &mut head).ok()?;
    if n < 0x40 {
        return None;
    }
    let ext = Path::new(path_str)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    // 1. GameCube / Wii ISO / GCM (magic at 0x1C or 0x18).
    if let Some(det) = parse_gc_wii_header(&head[..n], path_str, "fd") {
        return Some(det);
    }

    // 2. Wii WBFS ("WBFS" at 0x00, disc header at 0x200).
    if n >= 4 && &head[..4] == b"WBFS" {
        let mut disc = [0u8; 0x100];
        if read_at(reader, 0x200, &mut disc).unwrap_or(0) >= 0x60 {
            if let Some(det) = parse_gc_wii_header(&disc, path_str, "fd") {
                return Some(det);
            }
        }
    }

    // 2.5. Dolphin RVZ / WIA ("RVZ\x01" / "WIA\x01" at 0x00; uncompressed disc header at 0x58).
    if n >= 0xB8 && (&head[..4] == b"RVZ\x01" || &head[..4] == b"WIA\x01") {
        if let Some(det) = parse_gc_wii_header(&head[0x58..n], path_str, "fd") {
            return Some(det);
        }
    }

    // 2.6. GameCube/Wii CISO ("CISO" at 0x00; disc header at 0x8000).
    if n >= 4 && &head[..4] == b"CISO" && ext == "ciso" {
        let mut disc = [0u8; 0x100];
        if read_at(reader, 0x8000, &mut disc).unwrap_or(0) >= 0x60 {
            if let Some(det) = parse_gc_wii_header(&disc, path_str, "fd") {
                return Some(det);
            }
        }
    }

    // 3. N64 (.z64 / .n64 / .v64).
    if let Some(det) = parse_n64_header(&head[..n], path_str, "fd") {
        return Some(det);
    }

    // 4. 3DS NCSD / NCCH (magic at 0x100).
    if n >= 0x160 {
        if &head[0x100..0x104] == b"NCSD" {
            let mut ncch = [0u8; 0x160];
            if read_at(reader, 0x1000, &mut ncch).unwrap_or(0) >= 0x160 {
                if let Some(det) = parse_ncch_header(&ncch, path_str) {
                    return Some(det);
                }
            }
        } else if &head[0x100..0x104] == b"NCCH" {
            if let Some(det) = parse_ncch_header(&head[..n], path_str) {
                return Some(det);
            }
        }
    }

    // 4.5. Switch NSP (PFS0) / XCI (HEAD at 0x100).
    if matches!(ext.as_str(), "nsp" | "xci") {
        if let Some(det) = parse_switch_container(reader, &head[..n], path_str) {
            return Some(det);
        }
        if let Some(id) = extract_switch_title_id(path_str.as_bytes()) {
            return Some(Detection {
            bank_start: 0, region: String::new(),
                source: "fd",
                system: "Switch",
                profile: "switch",
                game_id: id,
                title: String::new(),
                path: path_str.to_string(),
            });
        }
    }

    // 5. NDS / DSi (.nds / .dsi, verified via header CRC16 at 0x15E).
    if matches!(ext.as_str(), "nds" | "dsi") && n >= 0x160 {
        if let Some(det) = parse_nds_header(&head[..0x160], path_str, "fd") {
            return Some(det);
        }
    }

    // 6. GBA (.gba, verified via Nintendo logo prefix + 0xB2 == 0x96).
    if ext == "gba" && n >= 0xC0 {
        if let Some(det) = parse_gba_header(&head[..0xC0], path_str, "fd") {
            return Some(det);
        }
    }

    // 7. ISO-9660 images (PSP UMD_DATA.BIN / PARAM.SFO, PS1/PS2 SYSTEM.CNF).
    if let Some(det) = parse_iso9660(reader, path_str) {
        return Some(det);
    }

    // 7.5. Original Xbox XISO / Redump ISO ("MICROSOFT*XBOX*MEDIA" + default.xbe).
    if matches!(ext.as_str(), "iso" | "xiso") {
        if let Some(det) = parse_xbox_xiso(reader, path_str) {
            return Some(det);
        }
    }

    // 8. Raw CD-ROM sector images (.bin / .img) — bounded scan of first 512 KiB for SYSTEM.CNF / PSP ID.
    if matches!(ext.as_str(), "bin" | "img" | "iso") {
        let mut buf = vec![0u8; 512 * 1024];
        let read_len = read_at(reader, 0, &mut buf).unwrap_or(0);
        if read_len > 0 {
            if let Some(det) = scan_ram_chunk(&buf[..read_len], path_str, "fd") {
                return Some(det);
            }
        }
    }

    None
}

fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn clean_ascii(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end]
        .iter()
        .filter(|&&b| (0x20..0x7F).contains(&b))
        .map(|&b| b as char)
        .collect::<String>()
        .trim()
        .to_string()
}

fn is_alnum_ascii(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_alphanumeric())
}

fn parse_gc_wii_header(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    if buf.len() < 0x60 {
        return None;
    }
    let wii_magic = &buf[0x18..0x1C] == [0x5D, 0x1C, 0x9E, 0xA3];
    let gc_magic = &buf[0x1C..0x20] == [0xC2, 0x33, 0x9F, 0x3D];
    if !wii_magic && !gc_magic {
        return None;
    }
    let id = &buf[0..6];
    if !is_alnum_ascii(id) {
        return None;
    }
    Some(Detection {
            bank_start: 0, region: String::new(),
        source,
        system: if wii_magic { "Wii" } else { "GameCube" },
        profile: "gc",
        game_id: String::from_utf8_lossy(id).into_owned(),
        title: clean_ascii(&buf[0x20..0x60]),
        path: path.to_string(),
    })
}

fn parse_n64_header(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    if buf.len() < 0x40 {
        return None;
    }
    let mut hdr = [0u8; 0x40];
    hdr.copy_from_slice(&buf[..0x40]);
    match &hdr[0..4] {
        [0x80, 0x37, 0x12, 0x40] => {}
        [0x37, 0x80, 0x40, 0x12] => {
            for pair in hdr.chunks_exact_mut(2) {
                pair.swap(0, 1);
            }
        }
        [0x40, 0x12, 0x37, 0x80] => {
            for word in hdr.chunks_exact_mut(4) {
                word.reverse();
            }
        }
        _ => return None,
    }
    let code = &hdr[0x3B..0x3F];
    if !code.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return None;
    }
    if hdr[0x20..0x34].iter().any(|&b| b != 0 && !(0x20..0x7F).contains(&b)) {
        return None;
    }
    let title = clean_ascii(&hdr[0x20..0x34]);
    if title.is_empty() {
        return None;
    }
    Some(Detection {
            bank_start: 0, region: String::new(),
        source,
        system: "N64",
        profile: "n64",
        game_id: String::from_utf8_lossy(code).into_owned(),
        title,
        path: path.to_string(),
    })
}

fn parse_ncch_header(buf: &[u8], path: &str) -> Option<Detection> {
    if buf.len() < 0x160 || &buf[0x100..0x104] != b"NCCH" {
        return None;
    }
    let product_code = clean_ascii(&buf[0x150..0x160]);
    if product_code.is_empty() {
        return None;
    }
    Some(Detection {
            bank_start: 0, region: String::new(),
        source: "fd",
        system: "3DS",
        profile: "3ds",
        game_id: product_code,
        title: String::new(),
        path: path.to_string(),
    })
}

fn crc16_modbus(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn parse_nds_header(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    if buf.len() < 0x160 {
        return None;
    }
    let expected_crc = u16::from_le_bytes([buf[0x15E], buf[0x15F]]);
    if crc16_modbus(&buf[0..0x15E]) != expected_crc {
        return None;
    }
    let code = &buf[0x0C..0x10];
    if !is_alnum_ascii(code) {
        return None;
    }
    Some(Detection {
            bank_start: 0, region: String::new(),
        source,
        system: "NDS",
        profile: "ds",
        game_id: String::from_utf8_lossy(code).into_owned(),
        title: clean_ascii(&buf[0x00..0x0C]),
        path: path.to_string(),
    })
}

fn parse_gba_header(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    const GBA_LOGO_PREFIX: [u8; 8] = [0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21];
    if buf.len() < 0xC0 || buf[0xB2] != 0x96 || buf[0x04..0x0C] != GBA_LOGO_PREFIX {
        return None;
    }
    let code = &buf[0xAC..0xB0];
    if !is_alnum_ascii(code) {
        return None;
    }
    Some(Detection {
            bank_start: 0, region: String::new(),
        source,
        system: "GBA",
        profile: "gba",
        game_id: String::from_utf8_lossy(code).into_owned(),
        title: clean_ascii(&buf[0xA0..0xAC]),
        path: path.to_string(),
    })
}

fn parse_iso9660<R: Read + Seek>(reader: &mut R, path: &str) -> Option<Detection> {
    let mut pvd = [0u8; 2048];
    if read_at(reader, 0x8000, &mut pvd).ok()? < 2048 {
        return None;
    }
    if pvd[0] != 1 || &pvd[1..6] != b"CD001" {
        return None;
    }
    let root_lba = u32::from_le_bytes(pvd[0x9C + 2..0x9C + 6].try_into().ok()?) as u64;
    let root_size = u32::from_le_bytes(pvd[0x9C + 10..0x9C + 14].try_into().ok()?) as usize;
    let root_bytes = root_size.min(64 * 1024);
    let mut dir = vec![0u8; root_bytes];
    let got = read_at(reader, root_lba * 2048, &mut dir).ok()?;
    let dir = &dir[..got];

    // Look for UMD_DATA.BIN (PSP) or SYSTEM.CNF (PS1/PS2) or PSP_GAME directory.
    let mut psp_game_dir: Option<(u64, usize)> = None;
    let mut pos = 0;
    while pos + 33 <= dir.len() {
        let len = dir[pos] as usize;
        if len == 0 {
            let next_sector = ((pos / 2048) + 1) * 2048;
            if next_sector >= dir.len() {
                break;
            }
            pos = next_sector;
            continue;
        }
        if pos + len > dir.len() {
            break;
        }
        let rec = &dir[pos..pos + len];
        let name_len = rec[32] as usize;
        if 33 + name_len <= rec.len() {
            let name = String::from_utf8_lossy(&rec[33..33 + name_len]);
            let base_name = name.split(';').next().unwrap_or(&name);
            let lba = u32::from_le_bytes(rec[2..6].try_into().ok()?) as u64;
            let size = (u32::from_le_bytes(rec[10..14].try_into().ok()?) as usize).min(64 * 1024);
            if base_name.eq_ignore_ascii_case("UMD_DATA.BIN") && size >= 9 {
                let mut umd = vec![0u8; size.min(256)];
                if let Ok(n) = read_at(reader, lba * 2048, &mut umd) {
                    if let Some(id) = extract_psp_id(&umd[..n]) {
                        let title = psp_game_dir
                            .and_then(|(dlba, dsize)| read_psp_param_title(reader, dlba, dsize))
                            .unwrap_or_default();
                        return Some(Detection {
            bank_start: 0, region: String::new(),
                            source: "fd",
                            system: "PSP",
                            profile: "psp",
                            game_id: id,
                            title,
                            path: path.to_string(),
                        });
                    }
                }
            } else if base_name.eq_ignore_ascii_case("PSP_GAME") && (rec[25] & 2) != 0 {
                psp_game_dir = Some((lba, size));
            } else if base_name.eq_ignore_ascii_case("SYSTEM.CNF") && size > 0 {
                let mut cnf = vec![0u8; size.min(4096)];
                if let Ok(n) = read_at(reader, lba * 2048, &mut cnf) {
                    if let Some((sys, prof, id)) = extract_ps_serial(&cnf[..n]) {
                        return Some(Detection {
            bank_start: 0, region: String::new(),
                            source: "fd",
                            system: sys,
                            profile: prof,
                            game_id: id,
                            title: String::new(),
                            path: path.to_string(),
                        });
                    }
                }
            }
        }
        pos += len;
    }

    if let Some((dlba, dsize)) = psp_game_dir {
        if let Some((id, title)) = read_psp_param_sfo(reader, dlba, dsize) {
            return Some(Detection {
            bank_start: 0, region: String::new(),
                source: "fd",
                system: "PSP",
                profile: "psp",
                game_id: id,
                title,
                path: path.to_string(),
            });
        }
    }
    None
}

fn read_psp_param_title<R: Read + Seek>(reader: &mut R, dlba: u64, dsize: usize) -> Option<String> {
    read_psp_param_sfo(reader, dlba, dsize).map(|(_, t)| t)
}

fn read_psp_param_sfo<R: Read + Seek>(
    reader: &mut R,
    dlba: u64,
    dsize: usize,
) -> Option<(String, String)> {
    let mut dir = vec![0u8; dsize.min(64 * 1024)];
    let got = read_at(reader, dlba * 2048, &mut dir).ok()?;
    let dir = &dir[..got];
    let mut pos = 0;
    while pos + 33 <= dir.len() {
        let len = dir[pos] as usize;
        if len == 0 {
            break;
        }
        if pos + len > dir.len() {
            break;
        }
        let rec = &dir[pos..pos + len];
        let name_len = rec[32] as usize;
        if 33 + name_len <= rec.len() {
            let name = String::from_utf8_lossy(&rec[33..33 + name_len]);
            let base = name.split(';').next().unwrap_or(&name);
            if base.eq_ignore_ascii_case("PARAM.SFO") {
                let lba = u32::from_le_bytes(rec[2..6].try_into().ok()?) as u64;
                let size = (u32::from_le_bytes(rec[10..14].try_into().ok()?) as usize).min(64 * 1024);
                let mut sfo = vec![0u8; size];
                if let Ok(n) = read_at(reader, lba * 2048, &mut sfo) {
                    return parse_param_sfo(&sfo[..n]);
                }
            }
        }
        pos += len;
    }
    None
}

/// Parses Sony `PARAM.SFO` (`\x00PSF`) to extract `DISC_ID` and `TITLE`.
pub fn parse_param_sfo(sfo: &[u8]) -> Option<(String, String)> {
    if sfo.len() < 20 || &sfo[0..4] != b"\x00PSF" {
        return None;
    }
    let key_table_start = u32::from_le_bytes(sfo[8..12].try_into().ok()?) as usize;
    let data_table_start = u32::from_le_bytes(sfo[12..16].try_into().ok()?) as usize;
    let count = (u32::from_le_bytes(sfo[16..20].try_into().ok()?) as usize).min(256);
    let mut disc_id = String::new();
    let mut title = String::new();
    for i in 0..count {
        let off = 20 + i * 16;
        if off + 16 > sfo.len() {
            break;
        }
        let key_off = u16::from_le_bytes(sfo[off..off + 2].try_into().ok()?) as usize;
        let data_len = u32::from_le_bytes(sfo[off + 8..off + 12].try_into().ok()?) as usize;
        let data_off = u32::from_le_bytes(sfo[off + 12..off + 16].try_into().ok()?) as usize;
        let k_start = key_table_start.checked_add(key_off)?;
        let d_start = data_table_start.checked_add(data_off)?;
        if k_start >= sfo.len() || d_start >= sfo.len() {
            continue;
        }
        let k_end = sfo[k_start..].iter().position(|&b| b == 0).map(|p| k_start + p)?;
        let d_end = d_start.saturating_add(data_len).min(sfo.len());
        let key = &sfo[k_start..k_end];
        if key == b"DISC_ID" {
            disc_id = clean_ascii(&sfo[d_start..d_end]);
        } else if key == b"TITLE" {
            title = clean_ascii(&sfo[d_start..d_end]);
        }
    }
    if disc_id.is_empty() {
        None
    } else {
        Some((format_psp_id(&disc_id), title))
    }
}

fn format_psp_id(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if clean.len() == 9 {
        format!("{}-{}", &clean[..4], &clean[4..])
    } else {
        raw.trim().to_string()
    }
}

/// Step 2: scan candidate guest-RAM mappings in `/proc/<pid>/mem` for console headers or game IDs.
pub fn detect_from_proc_mem(pid: u32, maps: &str) -> Option<Detection> {
    let mut mem = File::open(format!("/proc/{pid}/mem")).ok()?;
    let mut banks = candidate_ram_banks(maps);
    let package = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let signatures = signatures_for_package(&String::from_utf8_lossy(package.split(|&b| b == 0).next().unwrap_or(&[])));
    // Pass 1: fast offset-0 (and known mirror/XBE) header check across ALL candidate banks.
    for (start, end, name) in &banks {
        let region_len = (*end - *start) as usize;
        let mut head = [0u8; 0x200];
        if read_at(&mut mem, *start, &mut head).unwrap_or(0) >= 0x60 {
            if let Some(mut det) = parse_gc_wii_header(&head, name, "ram")
                .or_else(|| parse_n64_header(&head, name, "ram"))
                .or_else(|| parse_nds_header(&head[..0x160], name, "ram"))
                .or_else(|| parse_gba_header(&head[..0xC0], name, "ram"))
            {
                det.bank_start = *start;
                return Some(det);
            }
        }
        if region_len == 0x400000 || region_len == 0x1000000 {
            let mut nds_mir = [0u8; 0x160];
            if read_at(&mut mem, *start + 0x3FFE00, &mut nds_mir).unwrap_or(0) == 0x160 {
                if let Some(mut det) = parse_nds_header(&nds_mir, name, "ram") {
                    det.bank_start = *start;
                    return Some(det);
                }
            }
        }
        if region_len >= 0x20000 {
            let mut xbe = [0u8; 0x2000];
            if let Ok(got) = read_at(&mut mem, *start + 0x10000, &mut xbe) {
                if let Some(mut det) = parse_xbe_header(&xbe[..got], name, "ram") {
                    det.bank_start = *start;
                    return Some(det);
                }
            }
        }
    }
    // Pass 2: bounded chunked scan (smallest regions first, max 64 MiB per region) so one giant
    // mapping cannot exhaust MAX_RAM_SCAN_BYTES before smaller emulator buffers are scanned.
    banks.sort_by_key(|(s, e, _)| e.saturating_sub(*s));
    let mut scanned = 0usize;
    for (start, end, name) in banks {
        if scanned >= MAX_RAM_SCAN_BYTES {
            break;
        }
        let region_len = (end - start) as usize;
        let region_cap = region_len.min(64 * 1024 * 1024);
        let mut offset = 0usize;
        let mut overlap = Vec::new();
        while offset < region_cap && scanned < MAX_RAM_SCAN_BYTES {
            let to_read = (region_cap - offset)
                .min(RAM_CHUNK_BYTES)
                .min(MAX_RAM_SCAN_BYTES - scanned);
            let mut buf = vec![0u8; overlap.len() + to_read];
            buf[..overlap.len()].copy_from_slice(&overlap);
            let got = read_at(&mut mem, start + offset as u64, &mut buf[overlap.len()..]).unwrap_or(0);
            if got == 0 {
                break;
            }
            let total = overlap.len() + got;
            if let Some(mut det) = scan_ram_chunk_masked(&buf[..total], &name, "ram", signatures) {
                det.bank_start = start;
                return Some(det);
            }
            let tail_start = total.saturating_sub(RAM_OVERLAP_BYTES);
            overlap.clear();
            overlap.extend_from_slice(&buf[tail_start..total]);
            offset += got;
            scanned += got;
        }
    }
    None
}

/// Returns candidate `(start, end, name)` regions matching known emulator guest-RAM sizes.
pub fn candidate_ram_banks(maps: &str) -> Vec<(u64, u64, String)> {
    const KNOWN_BANK_SIZES: &[u64] = &[
        0x200000,   // 2 MiB (PS1)
        0x400000,   // 4 MiB (DS / N64)
        0x800000,   // 8 MiB (PS1 / N64)
        0x1000000,  // 16 MiB (DS)
        0x1800000,  // 24 MiB (GameCube / Wii MEM1)
        0x2000000,  // 32 MiB (PSP / PS2)
        0x4000000,  // 64 MiB (PSP / Wii MEM2)
    ];
    let mut exact = Vec::new();
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !perms.starts_with("rw") || perms.contains('x') {
            continue;
        }
        let Some((a, b)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else {
            continue;
        };
        let name = parts.nth(3).unwrap_or("anonymous");
        let lower = name.to_ascii_lowercase();
        if lower.contains("dalvik")
            || lower.contains("jit-cache")
            || lower.contains("[stack")
            || lower.contains("zygote")
        {
            continue;
        }
        if !(name == "anonymous"
            || name.starts_with("[anon:")
            || lower.contains("ashmem")
            || lower.contains("memfd"))
        {
            continue;
        }
        let size = end.saturating_sub(start);
        if KNOWN_BANK_SIZES.contains(&size) || size >= 0x400000 {
            exact.push((start, end, name.to_string()));
        }
    }
    exact.sort_by_key(|(s, e, _)| {
        let sz = e.saturating_sub(*s);
        if KNOWN_BANK_SIZES.contains(&sz) { 0u8 } else { 1u8 }
    });
    exact
}

/// Scans a raw buffer (from a CD-ROM image or guest RAM) for console headers or Game IDs.
pub fn scan_ram_chunk(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    scan_ram_chunk_masked(buf, path, source, SIG_ALL)
}

/// Console signature classes for the RAM scan; an emulator's package name can rule some out.
pub const SIG_NDS: u8 = 1;
pub const SIG_N64: u8 = 2;
pub const SIG_PS: u8 = 4;
pub const SIG_PSP: u8 = 8;
pub const SIG_SWITCH: u8 = 16;
pub const SIG_ALL: u8 = 31;

/// Signature classes worth scanning for a known emulator package; unknown or multi-system
/// frontends (RetroArch and similar) keep every class.
pub fn signatures_for_package(package: &str) -> u8 {
    let p = package.to_ascii_lowercase();
    if p.contains("retroarch") { return SIG_ALL; }
    if p.contains("ppsspp") { return SIG_PSP; }
    if p.contains("duckstation") || p.contains("epsxe") || p.contains("swanstation") { return SIG_PS; }
    if p.contains("aethersx2") || p.contains("nethersx2") || p.contains("pcsx2") || p.contains("damonps2") { return SIG_PS; }
    if p.contains("melonds") || p.contains("drastic") { return SIG_NDS; }
    if p.contains("mupen64") || p.contains("m64plus") { return SIG_N64; }
    if p.contains("yuzu") || p.contains("eden") || p.contains("citron") || p.contains("sudachi") || p.contains("strato") || p.contains("skyline") { return SIG_SWITCH; }
    SIG_ALL
}

/// One pass over `buf` that keeps the first valid hit of each enabled class and returns them in the
/// original priority order (NDS, N64, PS1/PS2, PSP, Switch), identical to running each scan in turn.
pub fn scan_ram_chunk_masked(buf: &[u8], path: &str, source: &'static str, mask: u8) -> Option<Detection> {
    const NDS_LOGO_PREFIX: [u8; 8] = [0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21];
    let len = buf.len();
    let id = |system: &'static str, profile: &'static str, game_id: String| Detection {
        bank_start: 0, region: String::new(), source, system, profile, game_id, title: String::new(), path: path.to_string(),
    };
    let (mut n64, mut ps, mut psp, mut switch) = (None, None, None, None);
    for i in 0..len {
        let b = buf[i];
        // NDS: the Nintendo logo sits at header + 0xC0; the highest-priority hit ends the scan.
        if mask & SIG_NDS != 0 && b == 0x24 && i >= 0xC0 && i - 0xC0 + 0x160 <= len && buf[i..i + 8] == NDS_LOGO_PREFIX {
            let start = i - 0xC0;
            if let Some(det) = parse_nds_header(&buf[start..start + 0x160], path, source) {
                return Some(det);
            }
        }
        if mask & SIG_N64 != 0 && n64.is_none() && i % 4 == 0 && i + 0x40 <= len && matches!(b, 0x80 | 0x37 | 0x40) {
            let m = &buf[i..i + 4];
            if m == [0x80, 0x37, 0x12, 0x40] || m == [0x37, 0x80, 0x40, 0x12] || m == [0x40, 0x12, 0x37, 0x80] {
                n64 = parse_n64_header(&buf[i..i + 0x40], path, source);
            }
        }
        if mask & SIG_PS != 0 && ps.is_none() && b == b'S' && i + 11 <= len {
            ps = ps_serial_at(buf, i).map(|(sys, prof, serial)| id(sys, prof, serial));
        }
        if mask & SIG_PSP != 0 && psp.is_none() && matches!(b, b'U' | b'N') && i + 9 <= len {
            psp = psp_id_at(buf, i).map(|serial| id("PSP", "psp", serial));
        }
        if mask & SIG_SWITCH != 0 && switch.is_none() && b == b'0' && i + 16 <= len {
            switch = switch_title_at(buf, i).map(|title| id("Switch", "switch", title));
        }
    }
    n64.or(ps).or(psp).or(switch)
}

/// Step 1b: detect PC / Steam / Wine / Proton games via `/proc/<pid>/environ`, `cmdline`, and `maps`.
pub fn detect_pc_steam(pid: u32, maps: &str) -> Option<Detection> {
    let environ = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut fd_paths = Vec::new();
    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path()) {
                fd_paths.push(target.to_string_lossy().into_owned());
            }
        }
    }
    parse_pc_steam_metadata(&environ, &cmdline, maps, &fd_paths)
}

pub fn parse_pc_steam_metadata(
    environ: &[u8],
    cmdline: &[u8],
    maps: &str,
    fd_paths: &[String],
) -> Option<Detection> {
    let mut app_id = String::new();
    for var in environ.split(|&b| b == 0) {
        let s = String::from_utf8_lossy(var);
        for prefix in ["SteamAppId=", "SteamGameId=", "STEAM_COMPAT_APP_ID="] {
            if let Some(val) = s.strip_prefix(prefix) {
                let digits = val.trim();
                if !digits.is_empty() && digits != "0" && digits.bytes().all(|b| b.is_ascii_digit()) {
                    app_id = digits.to_string();
                    break;
                }
            }
        }
        if !app_id.is_empty() {
            break;
        }
    }

    let mut exe_path = String::new();
    for arg in cmdline.split(|&b| b == 0) {
        let s = String::from_utf8_lossy(arg);
        if app_id.is_empty() {
            if let Some(idx) = s.find("AppId=") {
                let rest = &s[idx + 6..];
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() && digits != "0" {
                    app_id = digits;
                }
            }
        }
        if exe_path.is_empty() && is_game_exe_path(&s) {
            exe_path = s.into_owned();
        }
    }

    if exe_path.is_empty() {
        for p in fd_paths {
            if is_game_exe_path(p) {
                exe_path = p.clone();
                break;
            }
        }
    }
    if exe_path.is_empty() {
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().nth(5) {
                if is_game_exe_path(path) {
                    exe_path = path.to_string();
                    break;
                }
            }
        }
    }

    if app_id.is_empty() && exe_path.is_empty() {
        return None;
    }
    let title = if !exe_path.is_empty() {
        let normalized = exe_path.replace('\\', "/");
        title_from_filename(&normalized)
    } else {
        String::new()
    };
    let game_id = if !app_id.is_empty() {
        app_id
    } else {
        title.clone()
    };
    Some(Detection {
            bank_start: 0, region: String::new(),
        source: "fd",
        system: "PC / Steam",
        profile: "pc",
        game_id,
        title,
        path: exe_path,
    })
}

fn is_game_exe_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if !lower.ends_with(".exe") {
        return false;
    }
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    !matches!(
        file,
        "steam.exe"
            | "winedevice.exe"
            | "services.exe"
            | "explorer.exe"
            | "plugplay.exe"
            | "svchost.exe"
            | "rpcss.exe"
            | "conhost.exe"
            | "tabtip.exe"
            | "winemenubuilder.exe"
            | "rundll32.exe"
            | "start.exe"
            | "wineboot.exe"
            | "wineserver.exe"
    )
}

fn parse_xbox_xiso<R: Read + Seek>(reader: &mut R, path: &str) -> Option<Detection> {
    const XBOX_MAGIC: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";
    for part_base in [0u64, 0x1830_0000u64] {
        let mut vol = [0u8; 0x20];
        if read_at(reader, part_base + 0x10000, &mut vol).unwrap_or(0) < 0x20 {
            continue;
        }
        if &vol[0..20] != XBOX_MAGIC {
            continue;
        }
        let root_sector = u32::from_le_bytes(vol[20..24].try_into().ok()?) as u64;
        let root_size = (u32::from_le_bytes(vol[24..28].try_into().ok()?) as usize).min(64 * 1024);
        let mut dir = vec![0u8; root_size];
        let got = read_at(reader, part_base + root_sector * 2048, &mut dir).ok()?;
        if let Some((xbe_sector, xbe_size)) = find_xiso_entry(&dir[..got], "default.xbe") {
            let mut xbe = vec![0u8; xbe_size.min(64 * 1024)];
            let xbe_got = read_at(reader, part_base + xbe_sector * 2048, &mut xbe).ok()?;
            if let Some(det) = parse_xbe_header(&xbe[..xbe_got], path, "fd") {
                return Some(det);
            }
        }
    }
    None
}

fn find_xiso_entry(dir: &[u8], target: &str) -> Option<(u64, usize)> {
    // XISO directory uses a binary tree of nodes; walk linearly via offsets or queue.
    let mut stack = vec![0usize];
    let mut visited = 0usize;
    while let Some(off) = stack.pop() {
        if off + 14 > dir.len() || visited > 1024 {
            continue;
        }
        visited += 1;
        let left = u16::from_le_bytes([dir[off], dir[off + 1]]) as usize * 4;
        let right = u16::from_le_bytes([dir[off + 2], dir[off + 3]]) as usize * 4;
        let sector = u32::from_le_bytes(dir[off + 4..off + 8].try_into().ok()?) as u64;
        let size = u32::from_le_bytes(dir[off + 8..off + 12].try_into().ok()?) as usize;
        let name_len = dir[off + 13] as usize;
        if off + 14 + name_len <= dir.len() {
            let name = String::from_utf8_lossy(&dir[off + 14..off + 14 + name_len]);
            if name.eq_ignore_ascii_case(target) {
                return Some((sector, size));
            }
        }
        if left != 0 && left < dir.len() && left != off {
            stack.push(left);
        }
        if right != 0 && right < dir.len() && right != off {
            stack.push(right);
        }
    }
    None
}

pub fn parse_xbe_header(buf: &[u8], path: &str, source: &'static str) -> Option<Detection> {
    if buf.len() < 0x120 || &buf[0..4] != b"XBEH" {
        return None;
    }
    let base_addr = u32::from_le_bytes(buf[0x104..0x108].try_into().ok()?);
    let cert_addr = u32::from_le_bytes(buf[0x118..0x11C].try_into().ok()?);
    let cert_off = cert_addr.checked_sub(base_addr)? as usize;
    if cert_off + 0x5C > buf.len() {
        return None;
    }
    let title_id = u32::from_le_bytes(buf[cert_off + 8..cert_off + 12].try_into().ok()?);
    let mut utf16 = Vec::with_capacity(40);
    for chunk in buf[cert_off + 12..cert_off + 92].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        utf16.push(code);
    }
    let title = String::from_utf16_lossy(&utf16).trim().to_string();
    // Certificate GameRegion (u32 at +0xA0, after the 0x40-byte alternate title IDs and media flags).
    let region = buf.get(cert_off + 0xA0..cert_off + 0xA4).map(|b| xbe_region(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))).unwrap_or_default();
    Some(Detection {
            bank_start: 0, region,
        source,
        system: "Xbox",
        profile: "xbox",
        game_id: format!("{title_id:08X}"),
        title,
        path: path.to_string(),
    })
}

fn parse_switch_container<R: Read + Seek>(reader: &mut R, head: &[u8], path: &str) -> Option<Detection> {
    if head.len() >= 16 && &head[0..4] == b"PFS0" {
        let count = (u32::from_le_bytes(head[4..8].try_into().ok()?) as usize).min(512);
        let str_size = (u32::from_le_bytes(head[8..12].try_into().ok()?) as usize).min(64 * 1024);
        let str_offset = 16 + count * 24;
        let mut strs = vec![0u8; str_size];
        if let Ok(got) = read_at(reader, str_offset as u64, &mut strs) {
            if let Some(id) = extract_switch_title_id(&strs[..got]) {
                return Some(Detection {
            bank_start: 0, region: String::new(),
                    source: "fd",
                    system: "Switch",
                    profile: "switch",
                    game_id: id,
                    title: String::new(),
                    path: path.to_string(),
                });
            }
        }
    }
    if head.len() >= 0x104 && &head[0x100..0x104] == b"HEAD" {
        if let Some(id) = extract_switch_title_id(path.as_bytes()) {
            return Some(Detection {
            bank_start: 0, region: String::new(),
                source: "fd",
                system: "Switch",
                profile: "switch",
                game_id: id,
                title: String::new(),
                path: path.to_string(),
            });
        }
    }
    None
}

/// Extracts a 16-hex-digit Nintendo Switch base application Title ID (`0100xxxxxxxxx000`).
pub fn extract_switch_title_id(buf: &[u8]) -> Option<String> {
    if buf.len() < 16 {
        return None;
    }
    (0..=buf.len() - 16).find_map(|i| switch_title_at(buf, i))
}

/// Switch Title ID (`0100xxxxxxxxx000`) starting exactly at `i`; the caller guarantees `i + 16 <= len`.
fn switch_title_at(buf: &[u8], i: usize) -> Option<String> {
    if &buf[i..i + 4] != b"0100" || &buf[i + 13..i + 16] != b"000" {
        return None;
    }
    if i > 0 && buf[i - 1].is_ascii_hexdigit() {
        return None;
    }
    if i + 16 < buf.len() && buf[i + 16].is_ascii_hexdigit() {
        let is_tik = i + 36 <= buf.len()
            && buf[i + 16..i + 32].iter().all(u8::is_ascii_hexdigit)
            && &buf[i + 32..i + 36] == b".tik";
        if !is_tik {
            return None;
        }
    }
    let mid = &buf[i + 4..i + 13];
    if !mid.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let has_upper = mid.iter().any(|b| matches!(b, b'A'..=b'F'));
    let has_lower = mid.iter().any(|b| matches!(b, b'a'..=b'f'));
    if has_upper && has_lower {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[i..i + 16]).to_ascii_uppercase())
}

const PSP_PREFIXES: &[&[u8; 4]] = &[
    b"UCUS", b"ULUS", b"ULES", b"UCES", b"ULJM", b"UCJM", b"NPJH", b"NPUH", b"NPEH", b"ULJS",
    b"UCJS", b"NPUG", b"NPEG", b"NPJG",
];
const PS_PREFIXES: &[&[u8; 4]] = &[
    b"SLUS", b"SCUS", b"SLES", b"SCES", b"SLPS", b"SCPS", b"SLPM", b"SLED", b"SCED",
];

fn extract_psp_id(buf: &[u8]) -> Option<String> {
    if buf.len() < 9 {
        return None;
    }
    (0..=buf.len() - 9).find_map(|i| psp_id_at(buf, i))
}

/// PSP ID (`XXXX-12345` or `XXXX12345`) at `i`; the caller guarantees `i + 9 <= len`.
fn psp_id_at(buf: &[u8], i: usize) -> Option<String> {
    let p = &buf[i..i + 4];
    if !PSP_PREFIXES.iter().any(|&pref| pref == p) {
        return None;
    }
    if i + 10 <= buf.len() && buf[i + 4] == b'-' && buf[i + 5..i + 10].iter().all(u8::is_ascii_digit) {
        return Some(String::from_utf8_lossy(&buf[i..i + 10]).into_owned());
    }
    if buf[i + 4..i + 9].iter().all(u8::is_ascii_digit) {
        return Some(format!("{}-{}", String::from_utf8_lossy(p), String::from_utf8_lossy(&buf[i + 4..i + 9])));
    }
    None
}

fn extract_ps_serial(buf: &[u8]) -> Option<(&'static str, &'static str, String)> {
    if buf.len() < 11 {
        return None;
    }
    (0..=buf.len() - 11).find_map(|i| ps_serial_at(buf, i))
}

/// PS1/PS2 boot serial (`SLUS_123.45`) at `i`; the caller guarantees `i + 11 <= len`.
fn ps_serial_at(buf: &[u8], i: usize) -> Option<(&'static str, &'static str, String)> {
    let p = &buf[i..i + 4];
    if !PS_PREFIXES.iter().any(|&pref| pref == p) {
        return None;
    }
    let sep = buf[i + 4];
    if sep != b'_' && sep != b'-' {
        return None;
    }
    if !(buf[i + 5..i + 8].iter().all(u8::is_ascii_digit)
        && buf[i + 8] == b'.'
        && buf[i + 9..i + 11].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let prefix = String::from_utf8_lossy(p);
    let d1 = String::from_utf8_lossy(&buf[i + 5..i + 8]);
    let d2 = String::from_utf8_lossy(&buf[i + 9..i + 11]);
    // Look back up to 24 bytes for BOOT2 (PS2) vs BOOT (PS1).
    let is_ps2 = buf[i.saturating_sub(24)..i].windows(5).any(|w| w == b"BOOT2");
    let (sys, prof) = if is_ps2 { ("PS2", "ps2") } else { ("PS1", "ps1") };
    Some((sys, prof, format!("{prefix}-{d1}{d2}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn regions_by_system() {
        assert_eq!(infer_region("PS2", "SLUS-20073"), "USA");
        assert_eq!(infer_region("PS1", "SCES-00344"), "EU");
        assert_eq!(infer_region("PS2", "SLPM-65123"), "JP");
        assert_eq!(infer_region("PSP", "ULUS-10336"), "USA");
        assert_eq!(infer_region("PSP", "ULJM-05500"), "JP");
        assert_eq!(infer_region("GameCube", "GCTE51"), "USA");
        assert_eq!(infer_region("GameCube", "GZLP01"), "EU");
        assert_eq!(infer_region("Wii", "RSPJ01"), "JP");
        assert_eq!(infer_region("N64", "NKTE"), "USA");
        assert_eq!(infer_region("NDS", "CPUE"), "USA");
        assert_eq!(infer_region("NDS", "IRBO"), "INT");
        assert_eq!(infer_region("GBA", "BPEE"), "USA");
        assert_eq!(infer_region("3DS", "CTR-P-AC7E"), "USA");
        assert_eq!(infer_region("3DS", "CTR-P-EKJA"), "ALL");
        assert_eq!(infer_region("Switch", "01006D0017F7A000"), "");
        assert_eq!(infer_region("PC / Steam", "1942280"), "");
        assert_eq!(xbe_region(1), "USA");
        assert_eq!(xbe_region(2), "JP");
        assert_eq!(xbe_region(5), "USA/EU");
        assert_eq!(xbe_region(7), "ALL");
        assert_eq!(xbe_region(0x8000_0000), "ALL");
        assert!(Detection::none().to_json().contains("\"region\":\"\""));
    }

    #[test]
    fn full_names_from_files_and_nds_banner() {
        assert_eq!(clean_rom_name(Path::new("/x/Dragon Ball Z - Buu's Fury (USA).gba")).unwrap(), "Dragon Ball Z - Buu's Fury");
        assert_eq!(clean_rom_name(Path::new("Pokemon - Emerald Version (USA, Europe) [!].zip")).unwrap(), "Pokémon - Emerald Version");
        // Minimal NDS image: game code at 0x0C, banner at 0x200 with a 3-line English title at +0x340.
        let mut rom = vec![0u8; 0x200 + 0x840];
        rom[0x0C..0x10].copy_from_slice(b"IRBO");
        rom[0x68..0x6C].copy_from_slice(&0x200u32.to_le_bytes());
        let title: Vec<u8> = "Pokémon Black Version\nNintendo".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        rom[0x200 + 0x340..0x200 + 0x340 + title.len()].copy_from_slice(&title);
        let path = std::env::temp_dir().join("retroshark-banner-test.nds");
        std::fs::write(&path, &rom).unwrap();
        assert_eq!(rom_code(&path, "NDS").as_deref(), Some("IRBO"));
        assert_eq!(nds_banner_title(&path).unwrap(), "Pokémon Black Version");
        let _ = std::fs::remove_file(&path);
        // Deflated GBA ROM inside a zip: only the head is inflated to read the code at 0xAC.
        let mut gba = vec![0x11u8; 0x8000];
        gba[0xA0..0xAC].copy_from_slice(b"DBZ BUUSFURY");
        gba[0xAC..0xB0].copy_from_slice(b"BUFE");
        let packed = miniz_oxide::deflate::compress_to_vec(&gba, 6);
        let name = b"Dragon Ball Z - Buu's Fury (USA).gba";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x08\x00");
        zip.extend_from_slice(&[0u8; 8]);
        zip.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(gba.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(&packed);
        let path = std::env::temp_dir().join("Dragon Ball Z - Buu's Fury (USA).zip");
        std::fs::write(&path, &zip).unwrap();
        assert_eq!(rom_code(&path, "GBA").as_deref(), Some("BUFE"));
        assert_eq!(clean_rom_name(&path).unwrap(), "Dragon Ball Z - Buu's Fury");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn single_pass_scan_keeps_priority_and_mask() {
        // Switch ID appears before a PS2 serial in the buffer; the PS class still wins, as before.
        let mut buf = vec![0u8; 4096];
        buf[100..116].copy_from_slice(b"0100ABC123456000");
        buf[900..905].copy_from_slice(b"BOOT2");
        buf[910..921].copy_from_slice(b"SLUS_200.73");
        let det = scan_ram_chunk(&buf, "ram", "ram").unwrap();
        assert_eq!((det.system, det.game_id.as_str()), ("PS2", "SLUS-20073"));
        let det = scan_ram_chunk_masked(&buf, "ram", "ram", SIG_SWITCH).unwrap();
        assert_eq!(det.game_id, "0100ABC123456000");
        assert!(scan_ram_chunk_masked(&buf, "ram", "ram", SIG_NDS | SIG_N64).is_none());
        buf[2000..2009].copy_from_slice(b"ULUS10202");
        assert_eq!(scan_ram_chunk_masked(&buf, "ram", "ram", SIG_PSP).unwrap().game_id, "ULUS-10202");
    }

    #[test]
    fn package_names_narrow_signatures() {
        assert_eq!(signatures_for_package("org.ppsspp.ppsspp"), SIG_PSP);
        assert_eq!(signatures_for_package("com.github.stenzek.duckstation"), SIG_PS);
        assert_eq!(signatures_for_package("me.magnum.melonds"), SIG_NDS);
        assert_eq!(signatures_for_package("com.retroarch"), SIG_ALL);
        assert_eq!(signatures_for_package("com.thormodding.valuelab"), SIG_ALL);
    }

    #[test]
    fn title_needles_match_binary_and_ascii_in_one_pass() {
        let id = 0x01006D0017F7A000u64;
        let needles = vec![(id.to_le_bytes(), "01006d0017f7a000".to_string(), 1usize)];
        let mut hay = vec![0u8; 256];
        hay[40..48].copy_from_slice(&id.to_le_bytes());
        assert_eq!(find_title_needle(&hay, &needles), Some(1));
        let mut ascii = vec![b'x'; 256];
        ascii[10..26].copy_from_slice(b"01006D0017F7A000");
        assert_eq!(find_title_needle(&ascii, &needles), Some(1));
        assert_eq!(find_title_needle(&[0u8; 64], &needles), None);
    }

    #[test]
    fn detects_gamecube_and_wii_headers() {
        let mut gc = vec![0u8; 0x200];
        gc[0..6].copy_from_slice(b"GALE01");
        gc[0x1C..0x20].copy_from_slice(&[0xC2, 0x33, 0x9F, 0x3D]);
        gc[0x20..0x2D].copy_from_slice(b"Super Smash B");
        let det = detect_from_reader(&mut Cursor::new(gc), "/roms/melee.iso").unwrap();
        assert_eq!(det.system, "GameCube");
        assert_eq!(det.profile, "gc");
        assert_eq!(det.game_id, "GALE01");
        assert_eq!(det.title, "Super Smash B");
    }

    #[test]
    fn detects_nds_header_with_valid_crc() {
        let mut nds = vec![0u8; 0x200];
        nds[0x00..0x0B].copy_from_slice(b"NEW MARIO  ");
        nds[0x0C..0x10].copy_from_slice(b"A2DE");
        let crc = crc16_modbus(&nds[0..0x15E]).to_le_bytes();
        nds[0x15E] = crc[0];
        nds[0x15F] = crc[1];
        let det = detect_from_reader(&mut Cursor::new(nds), "/roms/nsmb.nds").unwrap();
        assert_eq!(det.system, "NDS");
        assert_eq!(det.profile, "ds");
        assert_eq!(det.game_id, "A2DE");
        assert_eq!(det.title, "NEW MARIO");
    }

    #[test]
    fn detects_gba_and_n64_headers() {
        let mut gba = vec![0u8; 0x200];
        gba[0x04..0x0C].copy_from_slice(&[0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21]);
        gba[0xA0..0xAA].copy_from_slice(b"POKEMON EM");
        gba[0xAC..0xB0].copy_from_slice(b"BPEE");
        gba[0xB2] = 0x96;
        let det = detect_from_reader(&mut Cursor::new(gba), "/roms/emerald.gba").unwrap();
        assert_eq!(det.system, "GBA");
        assert_eq!(det.game_id, "BPEE");

        let mut v64 = vec![0u8; 0x200];
        v64[0..4].copy_from_slice(&[0x37, 0x80, 0x40, 0x12]); // byte-swapped .v64
        v64[0x20..0x2E].copy_from_slice(b"USPER MARIO 64"); // swapped pairs of "SUPER MARIO 64"
        v64[0x3A..0x3E].copy_from_slice(b"SNEM"); // swapped pairs of "\0NSME" -> 0x3B..0x3F
        let mut z64 = vec![0u8; 0x200];
        z64[0..4].copy_from_slice(&[0x80, 0x37, 0x12, 0x40]);
        z64[0x20..0x2E].copy_from_slice(b"SUPER MARIO 64");
        z64[0x3B..0x3F].copy_from_slice(b"NSME");
        let det_n64 = detect_from_reader(&mut Cursor::new(z64), "/roms/sm64.z64").unwrap();
        assert_eq!(det_n64.system, "N64");
        assert_eq!(det_n64.game_id, "NSME");
        assert_eq!(det_n64.title, "SUPER MARIO 64");
    }

    #[test]
    fn detects_psp_iso9660_umd_data() {
        let mut iso = vec![0u8; 32 * 2048];
        // PVD at sector 16 (0x8000)
        iso[0x8000] = 1;
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        iso[0x809C + 2..0x809C + 6].copy_from_slice(&17u32.to_le_bytes());
        iso[0x809C + 10..0x809C + 14].copy_from_slice(&2048u32.to_le_bytes());
        // Root dir at sector 17
        let dir = 17 * 2048;
        let name = b"UMD_DATA.BIN;1";
        iso[dir] = (33 + name.len()) as u8;
        iso[dir + 2..dir + 6].copy_from_slice(&18u32.to_le_bytes());
        iso[dir + 10..dir + 14].copy_from_slice(&32u32.to_le_bytes());
        iso[dir + 32] = name.len() as u8;
        iso[dir + 33..dir + 33 + name.len()].copy_from_slice(name);
        // UMD_DATA.BIN at sector 18
        iso[18 * 2048..18 * 2048 + 16].copy_from_slice(b"UCUS-98645|0001|");

        let det = detect_from_reader(&mut Cursor::new(iso), "/roms/socom.iso").unwrap();
        assert_eq!(det.system, "PSP");
        assert_eq!(det.profile, "psp");
        assert_eq!(det.game_id, "UCUS-98645");
    }

    #[test]
    fn detects_ps2_and_psp_from_ram_fallback() {
        let ps2 = scan_ram_chunk(b"BOOT2 = cdrom0:\\SLUS_203.12;1", "[anon:ee]", "ram").unwrap();
        assert_eq!(ps2.system, "PS2");
        assert_eq!(ps2.game_id, "SLUS-20312");
        assert_eq!(ps2.source, "ram");

        let psp = scan_ram_chunk(b"...UCUS98645|1.00...", "[anon:psp]", "ram").unwrap();
        assert_eq!(psp.system, "PSP");
        assert_eq!(psp.game_id, "UCUS-98645");
        assert_eq!(psp.source, "ram");

        let sw = scan_ram_chunk(b"/shader/01006d0017e08000/cache", "[anon:switch]", "ram").unwrap();
        assert_eq!(sw.system, "Switch");
        assert_eq!(sw.game_id, "01006D0017E08000");
        assert_eq!(sw.source, "ram");
    }

    #[test]
    fn detects_switch_nsp_pfs0_title_id() {
        let mut nsp = vec![0u8; 512];
        nsp[0..4].copy_from_slice(b"PFS0");
        nsp[4..8].copy_from_slice(&1u32.to_le_bytes());
        nsp[8..12].copy_from_slice(&40u32.to_le_bytes());
        let name = b"01006d0017e080000000000000000000.tik\0";
        nsp[16 + 24..16 + 24 + name.len()].copy_from_slice(name);
        let det = detect_from_reader(&mut Cursor::new(nsp), "/roms/brothership.nsp").unwrap();
        assert_eq!(det.system, "Switch");
        assert_eq!(det.profile, "switch");
        assert_eq!(det.game_id, "01006D0017E08000");
    }

    #[test]
    fn detects_xbox_xbe_header() {
        let mut xbe = vec![0u8; 0x300];
        xbe[0..4].copy_from_slice(b"XBEH");
        xbe[0x104..0x108].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        xbe[0x118..0x11C].copy_from_slice(&0x0001_0200u32.to_le_bytes());
        xbe[0x208..0x20C].copy_from_slice(&0x4D53_001Du32.to_le_bytes());
        for (i, ch) in "MechAssault".encode_utf16().enumerate() {
            xbe[0x20C + i * 2..0x20C + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let det = parse_xbe_header(&xbe, "[anon:xbox]", "ram").unwrap();
        assert_eq!(det.system, "Xbox");
        assert_eq!(det.game_id, "4D53001D");
        assert_eq!(det.title, "MechAssault");
    }

    #[test]
    fn detects_dolphin_rvz_header() {
        let mut rvz = vec![0u8; 0x200];
        rvz[0..4].copy_from_slice(b"RVZ\x01");
        rvz[0x58..0x5E].copy_from_slice(b"GOWE69");
        rvz[0x58 + 0x1C..0x58 + 0x20].copy_from_slice(&[0xC2, 0x33, 0x9F, 0x3D]);
        rvz[0x58 + 0x20..0x58 + 0x3A].copy_from_slice(b"Need for Speed Most Wanted");
        let det = detect_from_reader(&mut Cursor::new(rvz), "/roms/nfsmw.rvz").unwrap();
        assert_eq!(det.system, "GameCube");
        assert_eq!(det.profile, "gc");
        assert_eq!(det.game_id, "GOWE69");
        assert_eq!(det.title, "Need for Speed Most Wanted");
    }

    #[test]
    fn detects_nds_header_inside_ram_chunk() {
        let mut ram = vec![0u8; 0x500];
        let off = 0x120;
        ram[off..off + 10].copy_from_slice(b"POKEMON PL");
        ram[off + 0x0C..off + 0x10].copy_from_slice(b"CPUE");
        ram[off + 0xC0..off + 0xC8].copy_from_slice(&[0x24, 0xFF, 0xAE, 0x51, 0x69, 0x9A, 0xA2, 0x21]);
        let crc = crc16_modbus(&ram[off..off + 0x15E]).to_le_bytes();
        ram[off + 0x15E] = crc[0];
        ram[off + 0x15F] = crc[1];
        let det = scan_ram_chunk(&ram, "[anon:melonds]", "ram").unwrap();
        assert_eq!(det.system, "NDS");
        assert_eq!(det.profile, "ds");
        assert_eq!(det.game_id, "CPUE");
        assert_eq!(det.title, "POKEMON PL");
    }

    #[test]
    fn detects_n64_header_inside_ram_chunk() {
        let mut ram = vec![0u8; 0x200];
        let off = 0x40;
        ram[off..off + 4].copy_from_slice(&[0x40, 0x12, 0x37, 0x80]); // .n64 little-endian word-swapped
        let mut z64 = vec![0u8; 0x40];
        z64[0..4].copy_from_slice(&[0x80, 0x37, 0x12, 0x40]);
        z64[0x20..0x2B].copy_from_slice(b"MARIOKART64");
        z64[0x3B..0x3F].copy_from_slice(b"NKTE");
        for (i, w) in z64.chunks_exact(4).enumerate() {
            ram[off + i * 4..off + i * 4 + 4].copy_from_slice(&[w[3], w[2], w[1], w[0]]);
        }
        let det = scan_ram_chunk(&ram, "[anon:scudo:secondary]", "ram").unwrap();
        assert_eq!(det.system, "N64");
        assert_eq!(det.profile, "n64");
        assert_eq!(det.game_id, "NKTE");
        assert_eq!(det.title, "MARIOKART64");
    }

    #[test]
    fn detects_pc_steam_proton_game() {
        let env = b"PATH=/usr/bin\0SteamAppId=1942280\0WINELOADER=wine\0";
        let cmd = b"S:\\steamapps\\common\\Brotato\\Brotato.exe\0--rendering-driver\0vulkan\0";
        let det = parse_pc_steam_metadata(env, cmd, "", &[]).unwrap();
        assert_eq!(det.system, "PC / Steam");
        assert_eq!(det.profile, "pc");
        assert_eq!(det.game_id, "1942280");
        assert_eq!(det.title, "Brotato");
    }
}
