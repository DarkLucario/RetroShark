//! SR-01..SR-04: GameGuardian-compatible Lua scripts against the live target.
//! The script runs inside the root helper in a sandboxed Lua 5.4 state (no io, os.execute, require,
//! debug, dofile/loadfile or binary chunks). Memory functions reuse the guarded scan/refine engine and
//! only touch the checked target PID. UI, saved-list and speed calls go to the app over a line protocol:
//! helper → app: one JSON object per line ({"t":kind,...}); requests expecting a reply carry "r":true and
//! block until the app writes one JSON value line back.
use crate::process_advanced::{self, Query};
use crate::process_options;
use crate::process_regions;
use crate::process_scan::{self as scan, Match};
use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, Variadic, VmState};
use std::{cell::RefCell, fs, io::{self, Cursor, Read, Seek, SeekFrom, Write}, rc::Rc, time::{Duration, Instant}};

pub const RESULT_CAP: usize = 20_000_000;
const TYPE_FLAGS: [u32; 7] = [1, 2, 4, 32, 16, 64, 8];
const WIDTHS: [usize; 7] = [1, 2, 4, 8, 4, 8, 4];
pub const SIGN_EQUAL: i64 = 536870912;
pub const SIGN_NOT_EQUAL: i64 = 268435456;
pub const SIGN_LESS_OR_EQUAL: i64 = 134217728;
pub const SIGN_GREATER_OR_EQUAL: i64 = 67108864;
/// GG region flags, identical to process_regions masks.
const REGIONS: [(&str, i64); 15] = [("REGION_JAVA_HEAP", 2), ("REGION_C_HEAP", 1), ("REGION_C_ALLOC", 4), ("REGION_C_DATA", 8),
    ("REGION_C_BSS", 16), ("REGION_PPSSPP", 262144), ("REGION_ANONYMOUS", 32), ("REGION_JAVA", 65536), ("REGION_STACK", 64),
    ("REGION_ASHMEM", 524288), ("REGION_VIDEO", 1048576), ("REGION_OTHER", -2080896), ("REGION_BAD", 131072),
    ("REGION_CODE_APP", 16384), ("REGION_CODE_SYS", 32768)];
const DEFAULT_RANGES: i64 = 262207; // GG game-data preset, same as MemoryRegions.GAME

// ---------------------------------------------------------------- JSON (tiny, protocol only)
#[derive(Clone, Debug, PartialEq)]
pub enum J { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<J>), Obj(Vec<(String, J)>) }
impl J {
    pub fn get(&self, key: &str) -> Option<&J> { if let J::Obj(v) = self { v.iter().find(|(k, _)| k == key).map(|(_, v)| v) } else { None } }
}
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2); out.push('"');
    for c in s.chars() { match c { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"), c if (c as u32) < 32 => out.push_str(&format!("\\u{:04x}", c as u32)), c => out.push(c) } }
    out.push('"'); out
}
pub fn encode(j: &J) -> String {
    match j {
        J::Null => "null".into(), J::Bool(b) => b.to_string(),
        J::Num(n) => if n.fract() == 0.0 && n.abs() < 9.0e15 { format!("{}", *n as i64) } else if n.is_finite() { format!("{n}") } else { "null".into() },
        J::Str(s) => quote(s),
        J::Arr(a) => format!("[{}]", a.iter().map(encode).collect::<Vec<_>>().join(",")),
        J::Obj(o) => format!("{{{}}}", o.iter().map(|(k, v)| format!("{}:{}", quote(k), encode(v))).collect::<Vec<_>>().join(",")),
    }
}
pub fn parse_json(text: &str) -> io::Result<J> {
    let bad = || io::Error::other("Invalid reply from RetroShark.");
    let b = text.as_bytes(); let mut i = 0;
    fn ws(b: &[u8], i: &mut usize) { while *i < b.len() && b[*i].is_ascii_whitespace() { *i += 1; } }
    fn value(b: &[u8], i: &mut usize, depth: u32) -> Option<J> {
        if depth > 64 { return None; }
        ws(b, i);
        match *b.get(*i)? {
            b'n' if b[*i..].starts_with(b"null") => { *i += 4; Some(J::Null) }
            b't' if b[*i..].starts_with(b"true") => { *i += 4; Some(J::Bool(true)) }
            b'f' if b[*i..].starts_with(b"false") => { *i += 5; Some(J::Bool(false)) }
            b'"' => { *i += 1; let mut s = String::new();
                loop { let c = *b.get(*i)?; *i += 1; match c {
                    b'"' => return Some(J::Str(s)),
                    b'\\' => { let e = *b.get(*i)?; *i += 1; match e { b'n' => s.push('\n'), b't' => s.push('\t'), b'r' => s.push('\r'), b'b' => s.push('\u{8}'), b'f' => s.push('\u{c}'),
                        b'u' => { let h = std::str::from_utf8(b.get(*i..*i + 4)?).ok()?; *i += 4; let mut code = u32::from_str_radix(h, 16).ok()?;
                            if (0xD800..0xDC00).contains(&code) && b.get(*i..*i + 2) == Some(b"\\u") { let l = u32::from_str_radix(std::str::from_utf8(b.get(*i + 2..*i + 6)?).ok()?, 16).ok()?; *i += 6; code = 0x10000 + ((code - 0xD800) << 10) + (l - 0xDC00); }
                            s.push(char::from_u32(code).unwrap_or('\u{fffd}')); }
                        other => s.push(other as char) } }
                    _ => { let start = *i - 1; let mut end = *i; while end < b.len() && b[end] != b'"' && b[end] != b'\\' { end += 1; } s.push_str(std::str::from_utf8(&b[start..end]).ok()?); *i = end; }
                } } }
            b'[' => { *i += 1; let mut out = Vec::new(); ws(b, i); if b.get(*i) == Some(&b']') { *i += 1; return Some(J::Arr(out)); }
                loop { out.push(value(b, i, depth + 1)?); ws(b, i); match *b.get(*i)? { b',' => *i += 1, b']' => { *i += 1; return Some(J::Arr(out)); } _ => return None } } }
            b'{' => { *i += 1; let mut out = Vec::new(); ws(b, i); if b.get(*i) == Some(&b'}') { *i += 1; return Some(J::Obj(out)); }
                loop { let J::Str(k) = value(b, i, depth + 1)? else { return None }; ws(b, i); if *b.get(*i)? != b':' { return None; } *i += 1;
                    let v = value(b, i, depth + 1)?; out.push((k, v)); ws(b, i); match *b.get(*i)? { b',' => *i += 1, b'}' => { *i += 1; return Some(J::Obj(out)); } _ => return None } } }
            _ => { let start = *i; while *i < b.len() && matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') { *i += 1; } std::str::from_utf8(&b[start..*i]).ok()?.parse().ok().map(J::Num) }
        }
    }
    let v = value(b, &mut i, 0).ok_or_else(bad)?; ws(b, &mut i); if i != b.len() { return Err(bad()); } Ok(v)
}

// ---------------------------------------------------------------- host channel and target
pub trait Host {
    fn send(&mut self, line: &str) -> io::Result<()>;
    fn read_line(&mut self) -> io::Result<String>;
    fn send_bytes(&mut self, _bytes: &[u8]) -> io::Result<()> { Ok(()) }
}
pub struct Stdio<R: io::BufRead, W: Write> { pub input: R, pub output: W }
impl<R: io::BufRead, W: Write> Host for Stdio<R, W> {
    fn send(&mut self, line: &str) -> io::Result<()> { self.output.write_all(line.as_bytes())?; self.output.write_all(b"\n")?; self.output.flush() }
    fn read_line(&mut self) -> io::Result<String> { let mut s = String::new(); if self.input.read_line(&mut s)? == 0 { return Err(io::Error::other("RetroShark closed the script channel.")); } Ok(s.trim_end().to_string()) }
    fn send_bytes(&mut self, bytes: &[u8]) -> io::Result<()> { self.output.write_all(bytes)?; self.output.flush() }
}
pub struct Target { pub pid: u32, pub maps_path: String, pub mem: crate::process_target::TargetMem, pub check: Box<dyn Fn() -> io::Result<()>> }
impl Target {
    fn read(&mut self, address: u64, buf: &mut [u8]) -> io::Result<()> { self.mem.seek(SeekFrom::Start(address))?; self.mem.read_exact(buf) }
    fn write(&mut self, address: u64, data: &[u8]) -> io::Result<()> {
        if data.len()>4*1024*1024{return Err(io::Error::other("Script write exceeds 4 MiB."));}
        (self.check)()?;
        self.mem.seek(SeekFrom::Start(address))?;let mut before=vec![0;data.len()];self.mem.read_exact(&mut before)?;
        if let Err(error)=self.mem.seek(SeekFrom::Start(address)).and_then(|_|self.mem.write_all(data)){
            let rollback=self.mem.seek(SeekFrom::Start(address)).and_then(|_|self.mem.write_all(&before)).and_then(|_|self.mem.seek(SeekFrom::Start(address))).and_then(|_|{let mut got=vec![0;before.len()];self.mem.read_exact(&mut got)?;if got==before{Ok(())}else{Err(io::Error::other("rollback readback mismatch"))}});
            return Err(if let Err(rollback)=rollback{io::Error::other(format!("Script write failed ({error}); rollback failed ({rollback})."))}else{io::Error::other(format!("Script write failed; original bytes restored: {error}"))});
        }
        let mut actual=vec![0;data.len()];let verify=self.mem.seek(SeekFrom::Start(address)).and_then(|_|self.mem.read_exact(&mut actual));
        if let Err(error)=verify {
            let rollback=self.mem.seek(SeekFrom::Start(address)).and_then(|_|self.mem.write_all(&before)).and_then(|_|self.mem.seek(SeekFrom::Start(address))).and_then(|_|{let mut got=vec![0;before.len()];self.mem.read_exact(&mut got)?;if got==before{Ok(())}else{Err(io::Error::other("rollback readback mismatch"))}});
            return Err(if let Err(rollback)=rollback{io::Error::other(format!("Script readback failed ({error}); rollback failed ({rollback})."))}else{io::Error::other(format!("Script readback failed; original bytes restored: {error}"))});
        }
        if actual!=data {
            self.mem.seek(SeekFrom::Start(address))?;self.mem.write_all(&before)?;self.mem.seek(SeekFrom::Start(address))?;let mut restored=vec![0;before.len()];self.mem.read_exact(&mut restored)?;
            if restored!=before{return Err(io::Error::other("Script write readback differed and rollback failed."));}
            return Err(io::Error::other("Script write readback differed; original bytes restored."));
        }
        (self.check)()?;Ok(())
    }
    fn maps(&self) -> io::Result<String> { fs::read_to_string(&self.maps_path) }
}

struct State {
    target: Target, host: Box<dyn Host>, results: Vec<Match>, types: u8, ranges: i64, skip: u8, paused: bool, script_name: String,
    output: Vec<String>,
}
type S = Rc<RefCell<State>>;

fn err(text: impl Into<String>) -> mlua::Error { mlua::Error::RuntimeError(text.into()) }
fn io_err(e: io::Error) -> mlua::Error { err(e.to_string()) }
pub fn kind_of(flags: u32) -> Option<usize> { TYPE_FLAGS.iter().position(|&f| f == flags) }

/// Lua number/string → stored bytes for a type (GG accepts numbers and numeric strings, hex with h/r).
pub fn encode_value(kind: usize, address: u64, value: &Value) -> mlua::Result<Vec<u8>> {
    let text = match value {
        Value::Integer(i) => i.to_string(), Value::Number(n) => format!("{n}"),
        Value::String(s) => crate::process_query::literal(&s.to_string_lossy()).map_err(io_err)?,
        _ => return Err(err("Value must be a number.")),
    };
    let width = WIDTHS[kind];
    if kind == 4 || kind == 5 {
        let v: f64 = text.trim().parse().map_err(|_| err(format!("Invalid number '{text}'.")))?;
        return Ok(if kind == 4 { (v as f32).to_le_bytes().to_vec() } else { v.to_le_bytes().to_vec() });
    }
    let n: i128 = match text.trim().parse::<i128>() { Ok(n) => n, Err(_) => { let f: f64 = text.trim().parse().map_err(|_| err(format!("Invalid number '{text}'.")))?; if !f.is_finite() { return Err(err("Value is not finite.")); } f.trunc() as i128 } };
    let bits = width * 8;
    if n < -(1i128 << (bits - 1)) || n >= (1i128 << bits) { return Err(err(format!("Value {text} does not fit {width} bytes."))); }
    let mut raw = (n as u128 as u64).to_le_bytes()[..width].to_vec();
    if kind == 6 { for (i, b) in raw.iter_mut().enumerate() { *b ^= (address >> (8 * i)) as u8; } }
    Ok(raw)
}
/// Stored bytes → Lua value (signed integers, floats, decoded Xor), as gg.getValues returns them.
pub fn decode_value(kind: usize, address: u64, raw: &[u8]) -> Value {
    let mut b = [0u8; 8]; b[..WIDTHS[kind]].copy_from_slice(&raw[..WIDTHS[kind]]);
    let bits = u64::from_le_bytes(b);
    match kind {
        4 => Value::Number(f32::from_bits(bits as u32) as f64),
        5 => Value::Number(f64::from_bits(bits)),
        6 => Value::Integer(((bits as u32) ^ (address as u32)) as i32 as i64),
        _ => { let shift = 64 - WIDTHS[kind] * 8; Value::Integer(((bits << shift) as i64) >> shift) }
    }
}

fn mode_for(types: u32, sign: i64, encrypted: bool, from: u64, to: u64, limit: usize, ranges: i64, skip: u8, op_override: Option<u8>) -> mlua::Result<String> {
    let types = (types & 127) as u8;
    if types == 0 { return Err(err("Unknown data type.")); }
    let single = TYPE_FLAGS.iter().position(|&f| f as u8 == types);
    let kind = single.map(|k| k.to_string()).unwrap_or_else(|| "auto".into());
    let op = op_override.unwrap_or(match sign { SIGN_NOT_EQUAL => 3, SIGN_LESS_OR_EQUAL => 2, SIGN_GREATER_OR_EQUAL => 1, _ => 0 });
    let mut mode = format!("{kind}a{}c{op:x}s", if encrypted { "e" } else { "" });
    if limit > 0 { mode.push_str(&format!("l{limit}")); }
    if from > 0 || to != u64::MAX { if from >= to { return Err(err("memoryFrom must be below memoryTo.")); } mode.push_str(&format!("r{from:x}x{to:x}")); }
    let mask = ranges as u32; mode.push_str(&format!("m{:x}", if mask == 0 { DEFAULT_RANGES as u32 } else { mask }));
    if single.is_none() && types != 127 { mode.push_str(&format!("t{types:x}")); }
    if skip > 0 { mode.push_str(&format!("k{}", skip.min(2))); }
    Ok(mode)
}
fn candidates(rows: &[Match]) -> Vec<u8> {
    let mut sorted: Vec<&Match> = rows.iter().collect(); sorted.sort_by_key(|r| (r.address, r.kind));
    let mut out = Vec::with_capacity(12 + rows.len() * 17); out.extend_from_slice(b"DSQ2"); out.extend_from_slice(&(rows.len() as u64).to_le_bytes());
    for r in sorted { out.extend_from_slice(&r.address.to_le_bytes()); out.push(r.kind); out.extend_from_slice(&r.value); }
    out
}
/// New search when there are no results, otherwise a refinement — GG's searchNumber behavior.
fn search(st: &mut State, text: &str, mode: &str, refine: bool) -> mlua::Result<()> {
    let options = process_options::parse(mode).map_err(io_err)?;
    let maps = st.target.maps().map_err(io_err)?;
    let mut regions = if let Some(mask) = options.regions { process_regions::ranges(&maps, mask, false).map_err(io_err)? } else { scan::ranges(&maps).map_err(io_err)? };
    let readable = regions.clone(); process_options::clip(&mut regions, options.range);
    let is_refine = refine && !st.results.is_empty();
    if !is_refine && options.skip > 0 {
        if let Some(mut filter) = crate::process_pagemap::Filter::open(st.target.pid, options.skip) {
            regions = filter.apply(&regions);
        }
    }
    let query = Query::parse(text, &options).map_err(io_err)?;
    let mut found: Vec<Match> = Vec::new(); let mut overflow = false;
    let target = &mut st.target;
    let sink = |rows: &[Match]| -> io::Result<()> { if found.len() + rows.len() > RESULT_CAP { overflow = true; return Err(io::Error::other("Script result cap reached.")); } found.extend(rows.iter().map(|r| Match { address: r.address, kind: r.kind, value: r.value })); Ok(()) };
    let outcome = if is_refine {
        let mut input = Cursor::new(candidates(&st.results));
        process_advanced::refine(&query, &mut target.mem, &mut input, &regions, &readable, &options, sink)
    } else {
        if matches!(options.op, 4..=7 | 11..=15) { return Err(err("Fuzzy comparisons need gg.startFuzzy first.")); }
        process_advanced::first(&query, &mut target.mem, &regions, &readable, &options, sink)
    };
    if overflow { return Err(err(format!("More than {RESULT_CAP} results; narrow the search or set a limit."))); }
    outcome.map_err(io_err)?;
    (target.check)().map_err(io_err)?;
    found.sort_by_key(|r| (r.address, r.kind)); found.dedup_by_key(|r| (r.address, r.kind));
    st.types = query.types(); st.results = found;
    Ok(())
}
fn item(lua: &Lua, address: u64, kind: usize, value: Value) -> mlua::Result<Table> {
    let t = lua.create_table()?; t.set("address", address)?; t.set("flags", TYPE_FLAGS[kind])?; t.set("value", value)?; Ok(t)
}
fn read_item(st: &mut State, address: u64, kind: usize) -> Option<Vec<u8>> { let mut b = vec![0; WIDTHS[kind]]; st.target.read(address, &mut b).ok().map(|_| b) }
fn table_items(t: &Table) -> mlua::Result<Vec<(u64, usize, Table)>> {
    let mut out = Vec::new();
    for row in t.clone().pairs::<Value, Table>() { let (_, row) = row?; let address: u64 = row.get("address")?; let flags: u32 = row.get("flags")?;
        let kind = kind_of(flags).ok_or_else(|| err(format!("Unsupported flags {flags}.")))?; out.push((address, kind, row)); }
    Ok(out)
}
/// Shared-storage roots a script may use. The helper runs as root, so every script file call is confined here.
#[cfg(not(test))]
pub const STORAGE_ROOTS: [&str; 4] = ["/sdcard/", "/storage/emulated/0/", "/storage/self/primary/", "/data/media/0/"];
#[cfg(test)]
pub const STORAGE_ROOTS: [&str; 5] = ["/sdcard/", "/storage/emulated/0/", "/storage/self/primary/", "/data/media/0/", "/tmp/ds-script-storage/"];
/// Validates a script path: absolute, under a shared-storage root, no "."/".." components and no symlinks below the root.
/// Returns the accepted path plus its /data/media/0 backing alias (root may only see one of the two views).
pub fn storage_candidates(path: &str) -> io::Result<Vec<String>> {
    let refuse = || io::Error::other(format!("Script files must be inside shared storage (/sdcard/...): {path}"));
    if path.contains('\0') || path.len() > 4096 { return Err(refuse()); }
    let Some((root, rest)) = STORAGE_ROOTS.iter().find_map(|r| path.strip_prefix(r).map(|rest| (*r, rest))) else { return Err(refuse()); };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") { return Err(refuse()); }
    let rest = parts.join("/");
    let mut out = vec![format!("{root}{rest}")];
    if root != "/data/media/0/" { out.push(format!("/data/media/0/{rest}")); }
    Ok(out)
}
/// Refuses symlinks at any existing component below the storage root, and non-regular existing targets.
fn no_symlink_below_root(candidate: &str, target_is_dir: bool) -> io::Result<()> {
    let root = STORAGE_ROOTS.iter().find(|r| candidate.starts_with(**r)).ok_or_else(|| io::Error::other("Outside shared storage."))?;
    let mut current = root.trim_end_matches('/').to_string();
    let parts: Vec<&str> = candidate[root.len()..].split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        current.push('/'); current.push_str(part);
        match fs::symlink_metadata(&current) {
            Ok(m) if m.file_type().is_symlink() => return Err(io::Error::other(format!("Symbolic links are not allowed: {current}"))),
            Ok(m) if i + 1 < parts.len() && !m.is_dir() => return Err(io::Error::other(format!("Not a directory: {current}"))),
            Ok(m) if i + 1 == parts.len() && (if target_is_dir { !m.is_dir() } else { !m.is_file() }) => return Err(io::Error::other(format!("Unexpected file type: {current}"))),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn write_storage(path: &str, data: &[u8]) -> io::Result<()> {
    let mut last = io::Error::other("Cannot write file.");
    for p in storage_candidates(path)? {
        if let Err(e) = no_symlink_below_root(&p, false) { last = e; continue; }
        match fs::write(&p, data) { Ok(()) => return Ok(()), Err(e) => last = e }
    }
    Err(io::Error::other(format!("Cannot write {path}: {last}")))
}
fn read_storage(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut last = io::Error::other("Cannot read file.");
    for p in storage_candidates(path)? {
        if let Err(e) = no_symlink_below_root(&p, false) { last = e; continue; }
        match fs::metadata(&p) { Ok(m) if m.len() > limit => return Err(io::Error::other("File is too large.")), Ok(_) => return fs::read(&p), Err(e) => last = e }
    }
    Err(io::Error::other(format!("Cannot read {path}: {last}")))
}
fn make_storage_dir(path: &str) -> io::Result<()> {
    let mut last = io::Error::other("Cannot create directory.");
    for p in storage_candidates(path)? {
        if let Err(e) = no_symlink_below_root(&p, true) { last = e; continue; }
        match fs::create_dir_all(&p) { Ok(()) => match no_symlink_below_root(&p, true) { Ok(()) => return Ok(()), Err(e) => last = e }, Err(e) => last = e }
    }
    Err(io::Error::other(format!("Cannot create {path}: {last}")))
}
fn request(st: &mut State, line: String) -> mlua::Result<J> {
    st.host.send(&line).map_err(io_err)?; let reply = st.host.read_line().map_err(io_err)?; parse_json(&reply).map_err(io_err)
}
fn request_value(st:&mut State,line:String)->mlua::Result<J>{let reply=request(st,line)?;if reply.get("error").is_some(){return Ok(reply);}Ok(reply.get("value").cloned().unwrap_or(reply))}
fn lua_to_json(v: &Value, depth: u32) -> J {
    if depth > 8 { return J::Null; }
    match v { Value::Nil => J::Null, Value::Boolean(b) => J::Bool(*b), Value::Integer(i) => J::Num(*i as f64), Value::Number(n) => J::Num(*n),
        Value::String(s) => J::Str(s.to_string_lossy()),
        Value::Table(t) => { let len = t.raw_len(); if len > 0 { J::Arr((1..=len).map(|i| lua_to_json(&t.raw_get::<Value>(i).unwrap_or(Value::Nil), depth + 1)).collect()) }
            else { J::Obj(t.clone().pairs::<Value, Value>().filter_map(|p| p.ok()).map(|(k, v)| (match &k { Value::String(s) => s.to_string_lossy(), other => format!("{other:?}") }, lua_to_json(&v, depth + 1))).collect()) } }
        _ => J::Null }
}
fn json_to_lua(lua: &Lua, j: &J) -> mlua::Result<Value> {
    Ok(match j { J::Null => Value::Nil, J::Bool(b) => Value::Boolean(*b),
        J::Num(n) => if n.fract() == 0.0 && n.abs() < 9.0e15 { Value::Integer(*n as i64) } else { Value::Number(*n) },
        J::Str(s) => Value::String(lua.create_string(s)?),
        J::Arr(a) => { let t = lua.create_table()?; for (i, v) in a.iter().enumerate() { t.raw_set(i + 1, json_to_lua(lua, v)?)?; } Value::Table(t) }
        J::Obj(o) => { let t = lua.create_table()?; for (k, v) in o { match k.parse::<i64>() { Ok(n) => t.raw_set(n, json_to_lua(lua, v)?)?, Err(_) => t.raw_set(k.as_str(), json_to_lua(lua, v)?)? } } Value::Table(t) } })
}
fn value_text(v: &Value) -> String { match v { Value::String(s) => s.to_string_lossy(), Value::Integer(i) => i.to_string(), Value::Number(n) => format!("{n}"), Value::Boolean(b) => b.to_string(), Value::Nil => "nil".into(), other => format!("{other:?}") } }

/// Every gg name a script can see. Functions RetroShark cannot provide raise a clear error.
pub const UNSUPPORTED: [&str; 0] = [];

fn install(lua: &Lua, s: &S) -> mlua::Result<(Rc<RefCell<Vec<Table>>>,Rc<RefCell<Vec<Table>>>)> {
    let g = lua.globals();
    // Sandbox: drop file/loader access, keep a text-only load.
    for name in ["dofile", "loadfile", "require", "module"] { g.raw_set(name, Value::Nil)?; }
    let base_load: Function = g.get("load")?;
    g.set("load", lua.create_function(move |_, (chunk, name, _mode, env): (Value, Option<String>, Option<String>, Option<Value>)| {
        if let Value::String(text) = &chunk { if text.as_bytes().first() == Some(&0x1b) { return Err(err("Binary chunks are not allowed.")); } }
        base_load.call::<Variadic<Value>>((chunk, name, "t", env))
    })?)?;
    let os = lua.create_table()?;
    let started = std::time::Instant::now();
    os.set("clock", lua.create_function(move |_, ()| Ok(started.elapsed().as_secs_f64()))?)?;
    os.set("time", lua.create_function(|_, ()| Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)))?)?;
    os.set("difftime", lua.create_function(|_, (a, b): (f64, Option<f64>)| Ok(a - b.unwrap_or(0.0)))?)?;
    os.set("date", lua.create_function(|lua, (f, t): (Option<String>, Option<i64>)| { let secs = t.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)); date(lua, f.as_deref().unwrap_or("%c"), secs) })?)?;
    os.set("exit", lua.create_function(|_, _: Variadic<Value>| -> mlua::Result<()> { Err(err("\u{1}exit")) })?)?;
    g.set("os", os)?;
    let st = s.clone();
    g.set("print", lua.create_function(move |_, args: Variadic<Value>| { let text = args.iter().map(value_text).collect::<Vec<_>>().join("\t"); let mut st = st.borrow_mut(); st.output.push(text.clone()); st.host.send(&format!("{{\"t\":\"print\",\"text\":{}}}", quote(&text))).map_err(io_err) })?)?;

    let gg = lua.create_table()?;
    for (k, f) in ["BYTE", "WORD", "DWORD", "QWORD", "FLOAT", "DOUBLE", "XOR"].iter().zip(TYPE_FLAGS) { gg.set(format!("TYPE_{k}"), f)?; }
    gg.set("TYPE_AUTO", 127)?;
    for (k, v) in [("SIGN_EQUAL", SIGN_EQUAL), ("SIGN_NOT_EQUAL", SIGN_NOT_EQUAL), ("SIGN_LESS_OR_EQUAL", SIGN_LESS_OR_EQUAL), ("SIGN_GREATER_OR_EQUAL", SIGN_GREATER_OR_EQUAL),
        ("SIGN_FUZZY_EQUAL", SIGN_EQUAL), ("SIGN_FUZZY_NOT_EQUAL", SIGN_NOT_EQUAL), ("SIGN_FUZZY_LESS", SIGN_LESS_OR_EQUAL), ("SIGN_FUZZY_GREATER", SIGN_GREATER_OR_EQUAL),
        ("FREEZE_NORMAL", 0), ("FREEZE_MAY_INCREASE", 1), ("FREEZE_MAY_DECREASE", 2), ("FREEZE_IN_RANGE", 3),
        ("TAB_SETTINGS", 0), ("TAB_SEARCH", 1), ("TAB_SAVED_LIST", 2), ("TAB_MEMORY_EDITOR", 3),
        // GG 102 values captured by work/partials-20261130/gg-api-probe.lua.
        ("SIGN_LARGER", SIGN_GREATER_OR_EQUAL), ("SIGN_SMALLER", SIGN_LESS_OR_EQUAL), ("SIGN_INEQUAL", SIGN_NOT_EQUAL),
        ("PROT_NONE", 0), ("PROT_WRITE", 1), ("PROT_READ", 2), ("PROT_EXEC", 4), ("ASM_ARM", 4), ("ASM_THUMB", 5), ("ASM_ARM64", 6),
        ("LOAD_VALUES", 2), ("LOAD_VALUES_FREEZE", 3), ("LOAD_APPEND", 8), ("SAVE_AS_TEXT", 1), ("DUMP_SKIP_SYSTEM_LIBS", 1),
        ("POINTER_EXECUTABLE_WRITABLE", 1), ("POINTER_EXECUTABLE", 2), ("POINTER_NO", 4), ("POINTER_READ_ONLY", 8), ("POINTER_WRITABLE", 16)] { gg.set(k, v)?; }
    for (k, v) in REGIONS { gg.set(k, v)?; }
    gg.set("VERSION", "102.0")?; gg.set("VERSION_INT", 10200)?; gg.set("BUILD", 16157)?; gg.set("PACKAGE", "com.retroshark.app")?;
    gg.set("ANDROID_SDK_INT", std::process::Command::new("getprop").arg("ro.build.version.sdk").output().ok().and_then(|o| String::from_utf8(o.stdout).ok()).and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0))?;
    gg.set("CACHE_DIR", "")?; gg.set("FILES_DIR", "")?; gg.set("EXT_STORAGE", "")?;

    macro_rules! f { ($name:expr, $body:expr) => { gg.set($name, lua.create_function($body)?)?; } }
    let st = s.clone();
    f!("searchNumber", move |_, (text, flags, enc, sign, from, to, limit): (Value, Option<u32>, Option<bool>, Option<i64>, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); let text = value_text(&text);
        let mode = mode_for(flags.unwrap_or(127), sign.unwrap_or(SIGN_EQUAL), enc.unwrap_or(false), from.unwrap_or(0), to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX), limit.unwrap_or(0), st.ranges, st.skip, None)?;
        let refine = !st.results.is_empty(); search(&mut st, &text, &mode, refine).map(|_| true) });
    let st = s.clone();
    f!("refineNumber", move |_, (text, flags, enc, sign, from, to, limit): (Value, Option<u32>, Option<bool>, Option<i64>, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); if st.results.is_empty() { return Ok(true); } let text = value_text(&text);
        let mode = mode_for(flags.unwrap_or(127), sign.unwrap_or(SIGN_EQUAL), enc.unwrap_or(false), from.unwrap_or(0), to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX), limit.unwrap_or(0), st.ranges, st.skip, None)?;
        search(&mut st, &text, &mode, true).map(|_| true) });
    let st = s.clone();
    f!("startFuzzy", move |_, (flags, from, to, limit): (Option<u32>, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); st.results.clear();
        let mode = mode_for(flags.unwrap_or(127), SIGN_EQUAL, false, from.unwrap_or(0), to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX), limit.unwrap_or(0), st.ranges, st.skip, Some(8))?;
        search(&mut st, "0", &mode, false).map(|_| true) });
    let st = s.clone();
    f!("searchFuzzy", move |_, (diff, sign, flags, from, to, limit): (Option<Value>, Option<i64>, Option<u32>, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); if st.results.is_empty() { return Err(err("Use gg.startFuzzy before gg.searchFuzzy.")); }
        let diff = diff.map(|d| value_text(&d)).unwrap_or_else(|| "0".into()); let zero = diff.trim().parse::<f64>().map(|d| d == 0.0).unwrap_or(false);
        let sign = sign.unwrap_or(SIGN_EQUAL);
        let op = if zero { match sign { SIGN_NOT_EQUAL => 6, SIGN_GREATER_OR_EQUAL => 4, SIGN_LESS_OR_EQUAL => 5, _ => 7 } } else { match sign { SIGN_NOT_EQUAL => 12, SIGN_GREATER_OR_EQUAL => 14, SIGN_LESS_OR_EQUAL => 15, _ => 11 } };
        let types = flags.unwrap_or(st.types as u32);
        let mode = mode_for(types, SIGN_EQUAL, false, from.unwrap_or(0), to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX), limit.unwrap_or(0), st.ranges, st.skip, Some(op))?;
        search(&mut st, if zero { "0" } else { &diff }, &mode, true).map(|_| true) });
    let st = s.clone();
    f!("getResultsCount", move |_, ()| Ok(st.borrow().results.len()));
    let st = s.clone();
    f!("clearResults", move |_, ()| { st.borrow_mut().results.clear(); Ok(()) });
    let st = s.clone();
    f!("getResults", move |lua, (max, skip, amin, amax, vmin, vmax, flags): (usize, Option<usize>, Option<u64>, Option<u64>, Option<f64>, Option<f64>, Option<u32>)| {
        let mut st = st.borrow_mut(); let out = lua.create_table()?; let rows: Vec<(u64, usize)> = st.results.iter().map(|r| (r.address, r.kind as usize)).collect();
        let mut n = 0; let mut skipped = 0;
        for (address, kind) in rows { if n >= max { break; }
            if amin.is_some_and(|a| address < a) || amax.is_some_and(|a| address > a) || flags.is_some_and(|f| f & TYPE_FLAGS[kind] == 0) { continue; }
            let Some(raw) = read_item(&mut st, address, kind) else { continue };
            let value = decode_value(kind, address, &raw);
            let number = match &value { Value::Integer(i) => *i as f64, Value::Number(x) => *x, _ => 0.0 };
            if vmin.is_some_and(|v| number < v) || vmax.is_some_and(|v| number > v) { continue; }
            if skipped < skip.unwrap_or(0) { skipped += 1; continue; }
            n += 1; out.raw_set(n, item(lua, address, kind, value)?)?; }
        Ok(out) });
    let st = s.clone();
    f!("getValues", move |lua, items: Table| {
        let mut st = st.borrow_mut(); let out = lua.create_table()?;
        for (i, (address, kind, row)) in table_items(&items)?.into_iter().enumerate() {
            let copy = lua.create_table()?; for p in row.pairs::<Value, Value>() { let (k, v) = p?; copy.raw_set(k, v)?; }
            match read_item(&mut st, address, kind) { Some(raw) => copy.set("value", decode_value(kind, address, &raw))?, None => copy.set("value", Value::Nil)? }
            out.raw_set(i + 1, copy)?; }
        Ok(out) });
    let st = s.clone();
    f!("setValues", move |lua, items: Table| {
        let mut st = st.borrow_mut(); let mut failed = 0;
        for (address, kind, row) in table_items(&items)? { let value: Value = row.get("value")?; if let Value::Nil = value { continue; }
            let bytes = encode_value(kind, address, &value)?; if st.target.write(address, &bytes).is_err() { failed += 1; } }
        if failed > 0 { Ok(Value::String(lua.create_string(format!("{failed} values could not be written."))?)) } else { Ok(Value::Boolean(true)) } });
    let st = s.clone();
    f!("editAll", move |_, (value, flags): (Value, u32)| {
        let mut st = st.borrow_mut(); let rows: Vec<(u64, usize)> = st.results.iter().filter(|r| flags & TYPE_FLAGS[r.kind as usize] != 0).map(|r| (r.address, r.kind as usize)).collect();
        let mut count = 0; for (address, kind) in rows { let bytes = encode_value(kind, address, &value)?; if st.target.write(address, &bytes).is_ok() { count += 1; } }
        Ok(count) });
    let st = s.clone();
    f!("loadResults", move |_, items: Table| {
        let mut st = st.borrow_mut(); let mut rows = Vec::new();
        for (address, kind, _) in table_items(&items)? { let mut value = [0u8; 8]; if let Some(raw) = read_item(&mut st, address, kind) { value[..raw.len()].copy_from_slice(&raw); } rows.push(Match { address, kind: kind as u8, value }); }
        if rows.len() > RESULT_CAP { return Err(err("Too many results.")); }
        rows.sort_by_key(|r| (r.address, r.kind)); rows.dedup_by_key(|r| (r.address, r.kind)); st.types = rows.iter().fold(0, |m, r| m | TYPE_FLAGS[r.kind as usize] as u8); st.results = rows; Ok(true) });
    let st = s.clone();
    f!("removeResults", move |_, items: Table| {
        let remove: std::collections::HashSet<(u64, u8)> = table_items(&items)?.into_iter().map(|(a, k, _)| (a, k as u8)).collect();
        st.borrow_mut().results.retain(|r| !remove.contains(&(r.address, r.kind))); Ok(true) });
    let st = s.clone();
    f!("searchAddress", move |_, (text, mask, flags, _sign, from, to, limit): (String, Option<i64>, Option<u32>, Option<i64>, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); let want = u64::from_str_radix(text.trim().trim_start_matches("0x"), 16).map_err(|_| err("searchAddress expects hex digits."))?;
        let mask = mask.map(|m| m as u64).unwrap_or(u64::MAX); let from = from.unwrap_or(0); let to = to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX); let limit = limit.filter(|&l| l > 0).unwrap_or(usize::MAX);
        if st.results.is_empty() { return Err(err("gg.searchAddress refines existing results in RetroShark; search a value first.")); }
        let flags = flags.unwrap_or(127); let mut kept = Vec::new();
        for r in st.results.iter() { if kept.len() >= limit { break; } if r.address & mask == want & mask && r.address >= from && r.address <= to && flags & TYPE_FLAGS[r.kind as usize] != 0 { kept.push(Match { address: r.address, kind: r.kind, value: r.value }); } }
        st.results = kept; Ok(true) });
    let st = s.clone();
    f!("searchPointer", move |_, (max_offset, from, to, limit): (u64, Option<u64>, Option<i64>, Option<usize>)| {
        let mut st = st.borrow_mut(); if st.results.is_empty() { return Err(err("gg.searchPointer needs results to point at.")); }
        let mut targets: Vec<u64> = st.results.iter().map(|r| r.address).collect(); targets.sort_unstable(); targets.dedup();
        let maps = st.target.maps().map_err(io_err)?; let wide = maps.lines().any(|l| l.split('-').next().is_some_and(|a| a.len() > 8));
        let width = if wide { 8 } else { 4 }; let kind: u8 = if wide { 3 } else { 2 };
        let mut regions = process_regions::ranges(&maps, if st.ranges == 0 { DEFAULT_RANGES as u32 } else { st.ranges as u32 }, false).map_err(io_err)?;
        process_options::clip(&mut regions, Some((from.unwrap_or(0), to.filter(|&t| t >= 0).map(|t| t as u64).unwrap_or(u64::MAX))));
        let limit = limit.filter(|&l| l > 0).unwrap_or(RESULT_CAP); let mut found = Vec::new(); let mut buf = vec![0u8; 1 << 16];
        'outer: for (a, b) in regions { let mut at = a; while at < b { let n = ((b - at) as usize).min(buf.len()); let chunk = &mut buf[..n];
            if st.target.read(at, chunk).is_ok() { for off in (0..n.saturating_sub(width - 1)).step_by(width) { let mut v = [0u8; 8]; v[..width].copy_from_slice(&chunk[off..off + width]); let p = u64::from_le_bytes(v) & 0x00ff_ffff_ffff_ffff;
                let i = targets.partition_point(|&t| t < p); if targets.get(i).is_some_and(|&t| t - p <= max_offset) { found.push(Match { address: at + off as u64, kind, value: v }); if found.len() >= limit { break 'outer; } } } }
            at += n as u64; } }
        (st.target.check)().map_err(io_err)?; st.types = TYPE_FLAGS[kind as usize] as u8; st.results = found; Ok(true) });
    let st = s.clone();
    f!("copyMemory", move |_, (from, to, size): (u64, u64, usize)| {
        if size == 0 || size > 1 << 20 { return Err(err("copyMemory copies 1 byte to 1 MiB.")); } let mut st = st.borrow_mut(); let mut buf = vec![0; size];
        st.target.read(from, &mut buf).map_err(io_err)?; st.target.write(to, &buf).map_err(io_err)?; Ok(true) });
    let st = s.clone();
    f!("getRanges", move |_, ()| Ok(st.borrow().ranges));
    let st = s.clone();
    f!("setRanges", move |_, mask: i64| { st.borrow_mut().ranges = mask; Ok(()) });
    let st = s.clone();
    f!("getRangesList", move |lua, filter: Option<String>| {
        let maps = st.borrow().target.maps().map_err(io_err)?; let out = lua.create_table()?; let mut n = 0;
        for r in process_regions::parse(&maps).map_err(io_err)? { if let Some(f) = &filter { if !wildcard(f, &r.name) { continue; } }
            let t = lua.create_table()?; t.set("state", r.label)?; t.set("start", r.start)?; t.set("end", r.end)?; t.set("type", r.access.clone())?; t.set("name", r.name.clone())?; t.set("internalName", r.name.clone())?;
            n += 1; out.raw_set(n, t)?; }
        Ok(out) });
    let st = s.clone();
    f!("getTargetInfo", move |lua, ()| { let st = st.borrow(); let t = lua.create_table()?; t.set("pid", st.target.pid)?;
        let cmd = fs::read_to_string(format!("/proc/{}/cmdline", st.target.pid)).unwrap_or_default(); let name = cmd.split('\0').next().unwrap_or("").to_string();
        t.set("packageName", name.clone())?; t.set("processName", name)?; t.set("x64", st.target.maps().map(|m| m.lines().any(|l| l.split('-').next().is_some_and(|a| a.len() > 8))).unwrap_or(true))?; Ok(t) });
    let st = s.clone();
    f!("getTargetPackage", move |_, ()| { let pid = st.borrow().target.pid; Ok(fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default().split('\0').next().unwrap_or("").to_string()) });
    for (name, signal) in [("processPause", "-STOP"), ("processResume", "-CONT"), ("processKill", "-KILL")] {
        let st = s.clone();
        f!(name, move |_, ()| { let mut st = st.borrow_mut(); (st.target.check)().map_err(io_err)?;
            let ok = std::process::Command::new("/system/bin/kill").args([signal, &st.target.pid.to_string()]).status().map(|s| s.success()).unwrap_or(false);
            if ok && signal != "-KILL" { st.paused = signal == "-STOP"; } Ok(ok) });
    }
    let st = s.clone();
    f!("processToggle", move |_, ()| { let mut st = st.borrow_mut(); let sig = if st.paused { "-CONT" } else { "-STOP" };
        let ok = std::process::Command::new("/system/bin/kill").args([sig, &st.target.pid.to_string()]).status().map(|s| s.success()).unwrap_or(false); if ok { st.paused = !st.paused; } Ok(ok) });
    let st = s.clone();
    f!("isProcessPaused", move |_, ()| Ok(st.borrow().paused));
    f!("sleep", |_, ms: u64| { std::thread::sleep(std::time::Duration::from_millis(ms.min(3_600_000))); Ok(()) });
    let st = s.clone();
    f!("getFile", move |_, ()| Ok(st.borrow().script_name.clone()));
    f!("getLine", |lua, ()| Ok(lua.inspect_stack(1, |d| d.current_line()).flatten().unwrap_or(0) as i64));
    f!("getLocale", |_, ()| Ok("en_US"));
    f!("getActiveTab", |_, ()| Ok(1));
    f!("numberToLocale", |_, v: Value| Ok(value_text(&v)));
    f!("numberFromLocale", |_, v: String| Ok(v));
    f!("require", |_, (_v, _b): (Option<String>, Option<i64>)| Ok(()));
    f!("skipRestoreState", |_, ()| Ok(()));
    f!("bytes", |lua, (text, encoding): (String, Option<String>)| { let t = lua.create_table()?;
        let bytes: Vec<u8> = match encoding.as_deref().unwrap_or("UTF-8").to_ascii_uppercase().as_str() { "UTF-16LE" | "UTF-16" => text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect(), "UTF-8" => text.into_bytes(), other => return Err(err(format!("Unsupported encoding {other}."))) };
        for (i, b) in bytes.iter().enumerate() { t.raw_set(i + 1, *b as i64)?; } Ok(t) });
    // App-side calls.
    let ask = |name: &'static str, fields: Vec<&'static str>, reply: bool| { let st = s.clone(); lua.create_function(move |lua, args: Variadic<Value>| {
        let mut obj = vec![("t".to_string(), J::Str(name.into()))]; if reply { obj.push(("r".into(), J::Bool(true))); }
        for (k, v) in fields.iter().zip(args.iter()) { obj.push((k.to_string(), lua_to_json(v, 0))); }
        let line = encode(&J::Obj(obj)); let mut st = st.borrow_mut();
        if reply { let j = request(&mut st, line)?; if let Some(J::Str(e)) = j.get("error") { return Err(err(e.clone())); } json_to_lua(lua, j.get("value").unwrap_or(&j)) }
        else { st.host.send(&line).map_err(io_err)?; Ok(Value::Nil) } }) };
    gg.set("toast", ask("toast", vec!["text", "fast"], false)?)?;
    gg.set("alert", ask("alert", vec!["text", "positive", "negative", "neutral"], true)?)?;
    gg.set("prompt", ask("prompt", vec!["prompts", "defaults", "types"], true)?)?;
    gg.set("choice", ask("choice", vec!["items", "selected", "message"], true)?)?;
    gg.set("multiChoice", ask("multiChoice", vec!["items", "selection", "message"], true)?)?;
    gg.set("copyText", ask("copyText", vec!["text", "fixLocale"], false)?)?;
    gg.set("isVisible", ask("isVisible", vec![], true)?)?;
    gg.set("setVisible", ask("setVisible", vec!["visible"], true)?)?;
    gg.set("showUiButton", ask("showUiButton", vec![], true)?)?;
    gg.set("hideUiButton", ask("hideUiButton", vec![], true)?)?;
    gg.set("isClickedUiButton", ask("isClickedUiButton", vec![], true)?)?;
    gg.set("getListItems", ask("getListItems", vec![], true)?)?;
    gg.set("addListItems", ask("addListItems", vec!["items"], true)?)?;
    gg.set("removeListItems", ask("removeListItems", vec!["items"], true)?)?;
    gg.set("clearList", ask("clearList", vec![], true)?)?;
    gg.set("getSelectedListItems", ask("getSelectedListItems", vec![], true)?)?;
    gg.set("gotoAddress", ask("gotoAddress", vec!["address"], true)?)?;
    gg.set("getSpeed", ask("getSpeed", vec![], true)?)?;
    gg.set("setSpeed", ask("setSpeed", vec!["speed"], true)?)?;
    gg.set("timeJump", ask("timeJump", vec!["time"], true)?)?;
    gg.set("unrandomizer", ask("unrandomizer", vec!["qword", "qincr", "double", "dincr"], true)?)?;
    // SR-03: remaining GG calls. App-side ones go through the script channel; file work runs here as root.
    gg.set("allocatePage", ask("allocatePage", vec!["mode", "address"], true)?)?;
    gg.set("disasm", ask("disasm", vec!["type", "address", "opcode"], true)?)?;
    gg.set("makeRequest", ask("makeRequest", vec!["url", "headers", "data"], true)?)?;
    gg.set("getSelectedResults", ask("getSelectedResults", vec![], true)?)?;
    gg.set("getSelectedElements", ask("getSelectedElements", vec![], true)?)?;
    let st = s.clone();
    f!("saveList", move |_, (file, flags): (String, Option<i64>)| {
        let mut st = st.borrow_mut();
        let j = request(&mut st, encode(&J::Obj(vec![("t".into(), J::Str("saveListText".into())), ("r".into(), J::Bool(true)), ("flags".into(), J::Num(flags.unwrap_or(0) as f64))])))?;
        if let Some(J::Str(e)) = j.get("error") { return Err(err(e.clone())); }
        let Some(J::Str(text)) = j.get("value") else { return Err(err("RetroShark did not return the saved list.")); };
        write_storage(&file, text.as_bytes()).map_err(io_err)?; Ok(true) });
    let st = s.clone();
    f!("loadList", move |_, (file, flags): (String, Option<i64>)| {
        let bytes = read_storage(&file, 32 << 20).map_err(io_err)?;
        let mut st = st.borrow_mut(); let pid = st.target.pid;
        let j = request(&mut st, encode(&J::Obj(vec![("t".into(), J::Str("loadListText".into())), ("r".into(), J::Bool(true)), ("pid".into(), J::Num(pid as f64)),
            ("text".into(), J::Str(String::from_utf8_lossy(&bytes).into_owned())), ("flags".into(), J::Num(flags.unwrap_or(0) as f64))])))?;
        if let Some(J::Str(e)) = j.get("error") { return Err(err(e.clone())); }
        // LOAD_VALUES / LOAD_VALUES_FREEZE: the app returns [address, hex bytes] pairs to write.
        if let Some(J::Obj(o)) = j.get("value") { if let Some((_, J::Arr(writes))) = o.iter().find(|(k, _)| k == "writes") {
            for w in writes { if let J::Arr(pair) = w { if let (Some(J::Num(a)), Some(J::Str(h))) = (pair.first(), pair.get(1)) {
                let raw: Vec<u8> = (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
                if !raw.is_empty() && raw.len() <= 8 { st.target.write(*a as u64, &raw).map_err(io_err)?; } } } } } }
        Ok(true) });
    let st = s.clone();
    f!("dumpMemory", move |_, (from, to, dir, flags): (u64, u64, String, Option<i64>)| {
        let mut st = st.borrow_mut(); let pid = st.target.pid;
        let package = fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default().split('\0').next().unwrap_or("").to_string();
        let package = if package.is_empty() { pid.to_string() } else { package.replace('/', "_") };
        let maps = st.target.maps().map_err(io_err)?;
        let dir = dir.trim_end_matches('/').to_string(); make_storage_dir(&dir).map_err(io_err)?;
        write_storage(&format!("{dir}/{package}-maps.txt"), maps.as_bytes()).map_err(io_err)?;
        let skip_system = flags.unwrap_or(0) & 1 != 0;
        for line in maps.lines() {
            let mut f = line.split_whitespace(); let (Some(range), Some(perms)) = (f.next(), f.next()) else { continue };
            let path = f.nth(3).unwrap_or("").trim();
            let Some((a, b)) = range.split_once('-') else { continue }; let (Ok(start), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else { continue };
            if end <= from || start >= to || !perms.starts_with('r') { continue; }
            if skip_system && ["/system/", "/apex/", "/vendor/", "/product/", "/system_ext/"].iter().any(|p| path.starts_with(p)) { continue; }
            if end - start > 1 << 30 { continue; }
            let mut data = vec![0u8; (end - start) as usize]; let mut good = 0usize;
            for (i, chunk) in data.chunks_mut(1 << 16).enumerate() { if st.target.read(start + (i << 16) as u64, chunk).is_err() { break; } good += chunk.len(); }
            if good == 0 { continue; } data.truncate(good);
            write_storage(&format!("{dir}/{package}-{start:x}-{end:x}.bin"), &data).map_err(io_err)?;
        }
        Ok(true) });
    for name in UNSUPPORTED { f!(name, move |_, _: Variadic<Value>| -> mlua::Result<()> { Err(err(format!("gg.{name} is not available in RetroShark."))) }); }
    g.set("gg", gg)?;
    install_ce_live(lua,&g,s)
}

fn install_ce_live(lua:&Lua,g:&Table,s:&S)->mlua::Result<(Rc<RefCell<Vec<Table>>>,Rc<RefCell<Vec<Table>>>)>{
    let st=s.clone();g.set("readByte",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0];st.target.read(address,&mut b).map_err(io_err)?;Ok(b[0])})?)?;
    let st=s.clone();g.set("readSmallInteger",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0;2];st.target.read(address,&mut b).map_err(io_err)?;Ok(i16::from_le_bytes(b))})?)?;
    let st=s.clone();g.set("readInteger",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0;4];st.target.read(address,&mut b).map_err(io_err)?;Ok(i32::from_le_bytes(b))})?)?;
    let st=s.clone();g.set("readQword",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0;8];st.target.read(address,&mut b).map_err(io_err)?;Ok(i64::from_le_bytes(b))})?)?;
    let st=s.clone();g.set("readFloat",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0;4];st.target.read(address,&mut b).map_err(io_err)?;Ok(f32::from_le_bytes(b) as f64)})?)?;
    let st=s.clone();g.set("readDouble",lua.create_function(move |_,address:u64|{let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut b=[0;8];st.target.read(address,&mut b).map_err(io_err)?;Ok(f64::from_le_bytes(b))})?)?;
    let st=s.clone();g.set("readBytes",lua.create_function(move |lua,(address,count):(u64,usize)|{if count>1024*1024{return Err(err("readBytes is limited to 1 MiB per call."));}let mut st=st.borrow_mut();(st.target.check)().map_err(io_err)?;let mut bytes=vec![0;count];st.target.read(address,&mut bytes).map_err(io_err)?;let out=lua.create_table()?;for (i,b) in bytes.into_iter().enumerate(){out.raw_set(i+1,b)?;}Ok(out)})?)?;
    let st=s.clone();g.set("writeByte",lua.create_function(move |_,(address,value):(u64,i64)|{st.borrow_mut().target.write(address,&[value as u8]).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeSmallInteger",lua.create_function(move |_,(address,value):(u64,i64)|{st.borrow_mut().target.write(address,&(value as i16).to_le_bytes()).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeInteger",lua.create_function(move |_,(address,value):(u64,i32)|{st.borrow_mut().target.write(address,&value.to_le_bytes()).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeQword",lua.create_function(move |_,(address,value):(u64,i64)|{st.borrow_mut().target.write(address,&value.to_le_bytes()).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeFloat",lua.create_function(move |_,(address,value):(u64,f64)|{st.borrow_mut().target.write(address,&(value as f32).to_le_bytes()).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeDouble",lua.create_function(move |_,(address,value):(u64,f64)|{st.borrow_mut().target.write(address,&value.to_le_bytes()).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("writeBytes",lua.create_function(move |_,(address,values):(u64,Variadic<i64>)|{if values.len()>1024*1024{return Err(err("writeBytes is limited to 1 MiB per call."));}let bytes=values.iter().map(|v|*v as u8).collect::<Vec<_>>();st.borrow_mut().target.write(address,&bytes).map_err(io_err)?;Ok(true)})?)?;
    let st=s.clone();g.set("AOBScan",lua.create_function(move |lua,args:Variadic<Value>|{let(pattern,flags,alignment,param)=ce_aob_args(&args,0)?;ce_aob_scan(lua,&st,None,&pattern,flags.as_deref(),alignment,param.as_deref())})?)?;
    let st=s.clone();g.set("AOBScanModule",lua.create_function(move |lua,args:Variadic<Value>|{let module=match args.first(){Some(Value::String(v))=>v.to_string_lossy(),_=>return Err(err("AOBScanModule requires a module name."))};let(pattern,flags,alignment,param)=ce_aob_args(&args,1)?;ce_aob_scan(lua,&st,Some(&module),&pattern,flags.as_deref(),alignment,param.as_deref())})?)?;
    let st=s.clone();g.set("getOpenedProcessID",lua.create_function(move |_,()|Ok(st.borrow().target.pid))?)?;
    let st=s.clone();g.set("getAddress",lua.create_function(move |_,expression:Value|{let expression=value_text(&expression);let st=st.borrow();ce_resolve_address(&st,&expression).map_err(io_err)})?)?;
    let st=s.clone();g.set("getAddressSafe",lua.create_function(move |_,expression:Value|{let expression=value_text(&expression);let st=st.borrow();Ok(ce_resolve_address(&st,&expression).ok())})?)?;
    let timers=Rc::new(RefCell::new(Vec::<Table>::new()));
    let registered=timers.clone();
    g.set("createTimer",lua.create_function(move |lua,owner:Option<Value>|{
        let timer=lua.create_table()?;
        timer.set("Enabled",false)?;timer.set("Interval",1000u64)?;timer.set("OnTimer",Value::Nil)?;timer.set("_retroshark_destroyed",false)?;
        if let Some(owner)=owner{timer.set("Owner",owner)?;}
        let destroy=timer.clone();timer.set("destroy",lua.create_function(move |_,_:Variadic<Value>|{destroy.set("Enabled",false)?;destroy.set("OnTimer",Value::Nil)?;destroy.set("_retroshark_destroyed",true)?;Ok(())})?)?;
        let enable=timer.clone();timer.set("setEnabled",lua.create_function(move |_,args:Variadic<Value>|{let enabled=matches!(args.last(),Some(Value::Boolean(true)));if !enable.get::<bool>("_retroshark_destroyed").unwrap_or(false){enable.set("Enabled",enabled)?;}Ok(())})?)?;
        registered.borrow_mut().push(timer.clone());Ok(timer)
    })?)?;
    let form_state=s.clone();let registered_forms=Rc::new(RefCell::new(Vec::<Table>::new()));let form_list=registered_forms.clone();let form_ids=Rc::new(RefCell::new(0u64));let next_form_id=form_ids.clone();
    g.set("createForm",lua.create_function(move |lua,args:Variadic<Value>|{
        let mut id=next_form_id.borrow_mut();*id=id.saturating_add(1);let form_id=id.to_string();drop(id);
        let form=lua.create_table()?;form.set("Caption","Cheat Engine")?;form.set("Visible",false)?;form.set("_controls",lua.create_table()?)?;form.set("_retroshark_id",form_id)?;form.set("OnClose",Value::Nil)?;
        if let Some(owner)=args.first(){form.set("Owner",owner.clone())?;}
        let st=form_state.clone();let show=form.clone();let modeless_forms=form_list.clone();form.set("show",lua.create_function(move |lua,_args:Variadic<Value>|{
            let controls:Table=show.get("_controls")?;let title=show.get::<String>("Caption").unwrap_or_else(|_|"Cheat Engine".to_string());let id=show.get::<String>("_retroshark_id")?;
            let message=J::Obj(vec![("t".into(),J::Str("ceFormShow".into())),("r".into(),J::Bool(true)),("id".into(),J::Str(id.clone())),("title".into(),J::Str(title)),("controls".into(),lua_to_json(&Value::Table(controls.clone()),0))]);
            let reply=request_value(&mut st.borrow_mut(),encode(&message))?;if let Some(J::Str(e))=reply.get("error"){return Err(err(e.clone()));}
            show.set("Visible",true)?;if !modeless_forms.borrow().iter().any(|f|f.get::<String>("_retroshark_id").ok().as_deref()==Some(id.as_str())){modeless_forms.borrow_mut().push(show.clone());}Ok(())
        })?)?;
        let st=form_state.clone();let modal=form.clone();form.set("showModal",lua.create_function(move |lua,_args:Variadic<Value>|{
            let controls:Table=modal.get("_controls")?;let title=modal.get::<String>("Caption").unwrap_or_else(|_|"Cheat Engine".to_string());
            let message=J::Obj(vec![("t".into(),J::Str("ceForm".into())),("r".into(),J::Bool(true)),("title".into(),J::Str(title)),("controls".into(),lua_to_json(&Value::Table(controls.clone()),0))]);
            let reply=request_value(&mut st.borrow_mut(),encode(&message))?;
            if let Some(J::Str(e))=reply.get("error"){return Err(err(e.clone()));}
            if let Some(J::Arr(values))=reply.get("values"){
                for (i,value) in values.iter().enumerate(){let component:Table=controls.raw_get(i+1)?;match value{J::Bool(v)=>component.set("Checked",*v)?,J::Str(v)=>component.set("Text",v.clone())?,J::Num(v)=>component.set("Text",v.to_string())?,_=>{}}}
            }
            if let Some(J::Num(index))=reply.get("button"){
                let component:Table=controls.raw_get(*index as usize)?;
                if let Ok(callback)=component.get::<Function>("OnClick"){callback.call::<()>(component)?;}
            }
            modal.set("Visible",false)?;Ok(1)
        })?)?;
        let st=form_state.clone();let hide=form.clone();form.set("hide",lua.create_function(move |_,_:Variadic<Value>|{let id=hide.get::<String>("_retroshark_id")?;let message=J::Obj(vec![("t".into(),J::Str("ceFormHide".into())),("r".into(),J::Bool(true)),("id".into(),J::Str(id))]);let _=request(&mut st.borrow_mut(),encode(&message))?;hide.set("Visible",false)?;Ok(())})?)?;
        let st=form_state.clone();let close=form.clone();form.set("close",lua.create_function(move |_,_:Variadic<Value>|{let id=close.get::<String>("_retroshark_id")?;let message=J::Obj(vec![("t".into(),J::Str("ceFormHide".into())),("r".into(),J::Bool(true)),("id".into(),J::Str(id))]);let _=request(&mut st.borrow_mut(),encode(&message))?;close.set("Visible",false)?;if let Ok(callback)=close.get::<Function>("OnClose"){callback.call::<()>(close.clone())?;}Ok(())})?)?;
        Ok(form)
    })?)?;
    for (function,kind) in [("createLabel","label"),("createEdit","edit"),("createCheckBox","checkbox"),("createButton","button")] {
        let kind=kind.to_string();g.set(function,lua.create_function(move |lua,args:Variadic<Value>|{
            let form=args.iter().find_map(|v|if let Value::Table(t)=v{Some(t.clone())}else{None}).ok_or_else(||err("CE form control requires its parent form."))?;
            let controls:Table=form.get("_controls")?;let control=lua.create_table()?;control.set("ClassName",kind.as_str())?;control.set("Caption","")?;control.set("Text","")?;control.set("Checked",false)?;control.set("Enabled",true)?;control.set("Visible",true)?;
            controls.raw_set(controls.raw_len()+1,control.clone())?;Ok(control)
        })?)?;
    }
    Ok((timers,registered_forms))
}

fn ce_resolve_address(st:&State,expression:&str)->io::Result<u64>{
    let expression=expression.trim();
    let parse_hex=|text:&str|->Option<u64>{let text=text.trim().trim_start_matches("0x").trim_start_matches("0X");u64::from_str_radix(text,16).ok()};
    if let Some(value)=parse_hex(expression){return Ok(value);}
    let (module,offset)=expression.split_once('+').ok_or_else(||io::Error::other(format!("Unknown CE address '{expression}'.")))?;
    let offset=parse_hex(offset).ok_or_else(||io::Error::other("Invalid module offset."))?;
    if let Some(base)=parse_hex(module){return base.checked_add(offset).ok_or_else(||io::Error::other("Address overflow."));}
    let maps=st.target.maps()?;let regions=process_regions::parse(&maps)?;let module=module.to_ascii_lowercase();
    let base=regions.iter().filter(|r|{let name=r.name.rsplit('/').next().unwrap_or(&r.name).trim_end_matches(" (deleted)").to_ascii_lowercase();name==module}).map(|r|r.start).min().ok_or_else(||io::Error::other(format!("Module '{module}' is not mapped.")))?;
    base.checked_add(offset).ok_or_else(||io::Error::other("Address overflow."))
}

fn ce_aob_args(args:&[Value],pattern_index:usize)->mlua::Result<(String,Option<String>,i64,Option<String>)>{
    if args.len()<=pattern_index{return Err(err("AOBScan requires a pattern."));}
    let string_form=matches!(args.get(pattern_index),Some(Value::String(_)));
    let pattern=if let Some(Value::String(v))=args.get(pattern_index){v.to_string_lossy()}else{
        args[pattern_index..].iter().map(|v|match v{Value::Integer(n) if (0..=255).contains(n)=>format!("{n:02X}"),Value::Number(n) if n.is_finite()&&n.fract()==0.0&&(0.0..=255.0).contains(n)=>format!("{:02X}",*n as u8),_=>"??".into()}).collect::<Vec<_>>().join(" ")
    };
    let mut flags=None;let mut alignment=0;let mut param=None;
    if string_form {
        if let Some(v)=args.get(pattern_index+1){match v{Value::String(s)=>flags=Some(s.to_string_lossy()),Value::Nil=>{},_=>return Err(err("AOBScan protection flags must be text."))}}
        if let Some(v)=args.get(pattern_index+2){alignment=match v{Value::Integer(n)=>*n,Value::Number(n) if n.fract()==0.0=>*n as i64,Value::Nil=>0,_=>return Err(err("Invalid AOBScan alignment type."))};}
        if let Some(v)=args.get(pattern_index+3){match v{Value::String(s)=>param=Some(s.to_string_lossy()),Value::Nil=>{},_=>return Err(err("AOBScan alignment parameter must be text."))}}
        if args.len()>pattern_index+4{return Err(err("Too many AOBScan arguments."));}
    }
    if !(0..=2).contains(&alignment){return Err(err("AOBScan alignment type must be 0, 1, or 2."));}
    if alignment!=0&&param.is_none(){return Err(err("AOBScan alignment parameter is required."));}
    Ok((pattern,flags,alignment,param))
}

fn ce_aob_scan(lua:&Lua,s:&S,module:Option<&str>,pattern:&str,flags:Option<&str>,alignment:i64,param:Option<&str>)->mlua::Result<Value>{
    let pattern=crate::auto_assembler::parse_aob(pattern).map_err(err)?;let mut st=s.borrow_mut();(st.target.check)().map_err(io_err)?;
    let maps=st.target.maps().map_err(io_err)?;let regions=process_regions::parse(&maps).map_err(io_err)?;
    let module=module.map(str::to_ascii_lowercase);
    let requirements=ce_parse_protection(flags)?;
    let ranges=regions.iter().filter(|r|r.access.contains('r')&&module.as_ref().map_or(true,|m|{let name=r.name.rsplit('/').next().unwrap_or(&r.name).trim_end_matches(" (deleted)").to_ascii_lowercase();name==m.as_str()})&&ce_region_protection(r,&requirements)).map(|r|(r.start,r.end)).collect::<Vec<_>>();
    let align_param=param.unwrap_or("").trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
    let alignment_filter=|address:u64|match alignment{0=>true,1=>{let value=param.and_then(|p|p.trim().parse::<u64>().ok().or_else(||u64::from_str_radix(p.trim().trim_start_matches("0x").trim_start_matches("0X"),16).ok()));value.is_some_and(|v|v!=0&&address%v==0)},2=>format!("{address:x}").ends_with(&align_param),_=>false};
    let report=crate::process_aob::first_filtered(&mut st.target.mem,&ranges,&pattern,Some(2_000_000),&alignment_filter).map_err(io_err)?;(st.target.check)()?;
    let out=lua.create_table()?;for(i,row)in report.rows.iter().enumerate(){out.raw_set(i,format!("{:X}",row.address))?;}
    out.raw_set("Count",report.rows.len())?;
    out.raw_set("destroy",lua.create_function(|_,():()|Ok(()))?)?;
    Ok(Value::Table(out))
}

fn ce_parse_protection(flags:Option<&str>)->mlua::Result<[Option<bool>;3]>{
    let Some(flags)=flags.filter(|f|!f.is_empty())else{return Ok([None,None,None]);};let mut out=[None,None,None];let mut op=None;
    for c in flags.chars(){if matches!(c,'+'|'-'|'*'){op=Some(c);continue;}let i=match c.to_ascii_uppercase(){'X'=>0,'W'=>1,'C'=>2,_=>return Err(err(format!("Unknown AOBScan protection flag '{c}'.")))};let operator=op.take().ok_or_else(||err("Each AOBScan protection flag needs +, -, or *."))?;out[i]=match operator{'+'=>Some(true),'-'=>Some(false),_=>None};}
    if op.is_some(){return Err(err("Incomplete AOBScan protection flags."));}if out[2].is_some(){return Err(err("Copy-on-write protection filtering is not available for Android mappings."));}Ok(out)
}
fn ce_region_protection(region:&process_regions::Region,requirements:&[Option<bool>;3])->bool{
    requirements[0].map_or(true,|want|region.access.contains('x')==want)&&requirements[1].map_or(true,|want|region.access.contains('w')==want)
}
/// Minimal os.date: UTC, "*t"/"!*t" tables and %Y %m %d %H %M %S %y %p %I %j %% / default "%c"-like text.
fn date(lua: &Lua, format: &str, secs: i64) -> mlua::Result<Value> {
    let days = secs.div_euclid(86400); let rem = secs.rem_euclid(86400); let (h, mi, se) = (rem / 3600, rem % 3600 / 60, rem % 60);
    let z = days + 719468; let era = z.div_euclid(146097); let doe = z - era * 146097; let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 }; if m <= 2 { y += 1; }
    let yday = { let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; let cum = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]; cum[(m - 1) as usize] + d + if leap && m > 2 { 1 } else { 0 } };
    let f = format.trim_start_matches('!');
    if f == "*t" { let t = lua.create_table()?; for (k, v) in [("year", y), ("month", m), ("day", d), ("hour", h), ("min", mi), ("sec", se), ("yday", yday), ("wday", (days + 4).rem_euclid(7) + 1)] { t.set(k, v)?; } t.set("isdst", false)?; return Ok(Value::Table(t)); }
    let f = if f.is_empty() || f == "%c" { "%Y-%m-%d %H:%M:%S" } else { f };
    let mut out = String::new(); let mut chars = f.chars();
    while let Some(c) = chars.next() { if c != '%' { out.push(c); continue; }
        match chars.next() { Some('Y') => out.push_str(&y.to_string()), Some('y') => out.push_str(&format!("{:02}", y % 100)), Some('m') => out.push_str(&format!("{m:02}")), Some('d') => out.push_str(&format!("{d:02}")),
            Some('H') => out.push_str(&format!("{h:02}")), Some('I') => out.push_str(&format!("{:02}", if h % 12 == 0 { 12 } else { h % 12 })), Some('p') => out.push_str(if h < 12 { "AM" } else { "PM" }),
            Some('M') => out.push_str(&format!("{mi:02}")), Some('S') => out.push_str(&format!("{se:02}")), Some('j') => out.push_str(&format!("{yday:03}")), Some('%') => out.push('%'), Some(o) => { out.push('%'); out.push(o); } None => out.push('%') } }
    Ok(Value::String(lua.create_string(out)?))
}
/// gg.getRangesList filter: * any run, ? one char; whole-name match.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    fn m(p: &[u8], n: &[u8]) -> bool { match p.first() { None => n.is_empty(), Some(b'*') => (0..=n.len()).any(|i| m(&p[1..], &n[i..])), Some(b'?') => !n.is_empty() && m(&p[1..], &n[1..]), Some(c) => n.first() == Some(c) && m(&p[1..], &n[1..]) } }
    m(pattern.as_bytes(), name.as_bytes())
}

/// Runs one script to completion. Returns Ok on success or os.exit(); script errors are reported in "done".
pub fn run(target: Target, host: Box<dyn Host>, name: &str, source: &str) -> io::Result<()> { run_with(target, host, name, source, Vec::new(), 127) }
/// Reads the app's current Search results (u32 count, u8 type mask, rows address8|kind1|value8) sent after the source.
/// A missing block (older callers that close stdin) means no current results.
pub fn read_seed(input: &mut impl Read, limit: usize) -> io::Result<(Vec<Match>, u8)> {
    let mut n = [0u8; 4];
    match input.read_exact(&mut n) { Ok(()) => {}, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok((Vec::new(), 127)), Err(e) => return Err(e) }
    let count = u32::from_le_bytes(n) as usize; if count > limit { return Err(io::Error::other("Too many current results.")); }
    let mut t = [0u8; 1]; input.read_exact(&mut t)?;
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count { let mut r = [0u8; 17]; input.read_exact(&mut r)?; if r[8] >= 7 { return Err(io::Error::other("Invalid result type.")); }
        let mut value = [0u8; 8]; value.copy_from_slice(&r[9..17]); rows.push(Match { address: u64::from_le_bytes(r[..8].try_into().unwrap()), kind: r[8], value }); }
    Ok((rows, if t[0] & 127 == 0 { 127 } else { t[0] & 127 }))
}
fn same_results(a: &[Match], b: &[Match]) -> bool { a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.address == y.address && x.kind == y.kind && x.value == y.value) }
pub fn run_with(target: Target, host: Box<dyn Host>, name: &str, source: &str, seed: Vec<Match>, seed_types: u8) -> io::Result<()> {
    run_with_skip(target, host, name, source, seed, seed_types, 0)
}
pub fn run_with_skip(target: Target, host: Box<dyn Host>, name: &str, source: &str, seed: Vec<Match>, seed_types: u8, skip: u8) -> io::Result<()> {
    let original: Vec<Match> = seed.iter().map(|r| Match { address: r.address, kind: r.kind, value: r.value }).collect();
    let lua = Lua::new_with(StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8 | StdLib::COROUTINE, LuaOptions::new()).map_err(|e| io::Error::other(e.to_string()))?;
    lua.set_memory_limit(256 * 1024 * 1024).map_err(|e| io::Error::other(e.to_string()))?;
    let state: S = Rc::new(RefCell::new(State { target, host, results: seed, types: seed_types, ranges: DEFAULT_RANGES, skip: skip.min(2), paused: false, script_name: name.to_string(), output: Vec::new() }));
    let (ce_timers,ce_forms) = install(&lua, &state).map_err(|e| io::Error::other(e.to_string()))?;
    let timer_clock = Rc::new(RefCell::new(Instant::now()));
    let hook_timers = ce_timers.clone();
    let hook_clock = timer_clock.clone();
    let hook_forms=ce_forms.clone();let hook_state=state.clone();let hook_poll=Rc::new(RefCell::new(Instant::now()));let hook_poll_clock=hook_poll.clone();
    lua.set_hook(HookTriggers::new().every_nth_instruction(10_000), move |lua, _| {
        ce_tick_timers(&hook_timers, *hook_clock.borrow())?;
        if hook_poll_clock.borrow().elapsed()>=Duration::from_millis(50){ce_poll_forms(lua,&hook_state,&hook_forms)?;*hook_poll_clock.borrow_mut()=Instant::now();}
        Ok(VmState::Continue)
    }).map_err(|e|io::Error::other(e.to_string()))?;
    let outcome = lua.load(source).set_name(format!("@{name}")).set_mode(mlua::ChunkMode::Text).exec();
    let mut timer_error = None;
    if outcome.is_ok() {
        loop {
            match ce_tick_timers(&ce_timers, *timer_clock.borrow()).and_then(|active|ce_poll_forms(&lua,&state,&ce_forms).map(|forms|active||forms)) {
                Ok(true) => std::thread::sleep(Duration::from_millis(10)),
                Ok(false) => break,
                Err(error) => { timer_error = Some(error.to_string()); break; }
            }
        }
    }
    let (ok, message) = if let Some(error) = timer_error { (false, error) } else { match outcome { Ok(()) => (true, String::new()), Err(e) => { let text = e.to_string(); if text.contains('\u{1}') && text.contains("exit") { (true, String::new()) } else { (false, text) } } } };
    let mut st = state.borrow_mut();
    let count = st.results.len();
    // SR-04: the script starts from the app's Search results (like GG) and any change, including clearing them,
    // is sent back as a DSW3 stream after the done line. Unchanged results send no stream.
    let stream = !same_results(&st.results, &original);
    let line = format!("{{\"t\":\"done\",\"ok\":{ok},\"error\":{},\"results\":{count},\"stream\":{stream}}}", quote(&message));
    st.host.send(&line)?;
    if stream { let bytes = results_stream(&st.results, st.types); st.host.send_bytes(&bytes)?; }
    Ok(())
}

/// Runs due CE-style timers and reports whether any timer remains enabled.
fn ce_tick_timers(timers:&Rc<RefCell<Vec<Table>>>,clock:Instant)->mlua::Result<bool>{
    let elapsed=clock.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let mut callbacks=Vec::new();let mut active=false;
    {
        let mut timers=timers.borrow_mut();
        for timer in timers.iter_mut(){
            if timer.get::<bool>("_retroshark_destroyed").unwrap_or(false){continue;}
            let enabled=timer.get::<bool>("Enabled").unwrap_or(false);
            if !enabled{timer.set("_retroshark_due_ms",Value::Nil)?;continue;}
            active=true;
            let interval=timer.get::<u64>("Interval").unwrap_or(1000).clamp(1,60_000);
            let due=timer.get::<u64>("_retroshark_due_ms").unwrap_or(0);
            if due==0||elapsed>=due{
                timer.set("_retroshark_due_ms",elapsed.saturating_add(interval))?;
                if let Ok(callback)=timer.get::<Function>("OnTimer"){callbacks.push((callback,timer.clone()));}
            }
        }
    }
    for (callback,timer) in callbacks{if let Err(error)=callback.call::<()>(timer.clone()){timer.set("Enabled",false)?;timer.set("OnTimer",Value::Nil)?;return Err(error);}}
    Ok(active)
}

fn ce_poll_forms(lua:&Lua,state:&S,forms:&Rc<RefCell<Vec<Table>>>)->mlua::Result<bool>{
    let ids=forms.borrow().iter().filter(|f|f.get::<bool>("Visible").unwrap_or(false)).filter_map(|f|f.get::<String>("_retroshark_id").ok()).collect::<Vec<_>>();
    if ids.is_empty(){return Ok(false);}
    let message=J::Obj(vec![("t".into(),J::Str("ceFormPoll".into())),("r".into(),J::Bool(true))]);
    let reply=request_value(&mut state.borrow_mut(),encode(&message))?;
    let mut active=false;
    if let Some(J::Arr(events))=reply.get("events") { for event in events {
        let Some(J::Str(id))=event.get("id") else{continue};
        let form=forms.borrow().iter().find(|f|f.get::<String>("_retroshark_id").ok().as_deref()==Some(id.as_str())).cloned();let Some(form)=form else{continue};
        if let (Some(J::Arr(values)),Ok(controls))=(event.get("values"),form.get::<Table>("_controls")) { for(i,value)in values.iter().enumerate(){if let Ok(component)=controls.raw_get::<Table>(i+1){let changed=match value{J::Bool(v)=>{let old=component.get::<bool>("Checked").unwrap_or(false);component.set("Checked",*v)?;old!=*v},J::Str(v)=>{let old=component.get::<String>("Text").unwrap_or_default();component.set("Text",v.clone())?;old!=*v},J::Num(v)=>{let value=v.to_string();let old=component.get::<String>("Text").unwrap_or_default();component.set("Text",value.clone())?;old!=value},_=>false};if changed{if let Ok(callback)=component.get::<Function>("OnChange"){callback.call::<()>(component.clone())?;}}}} }
        if let Some(J::Num(index))=event.get("button") {let controls:Table=form.get("_controls")?;if let Ok(component)=controls.raw_get::<Table>(*index as usize){if let Ok(callback)=component.get::<Function>("OnClick"){callback.call::<()>(component)?;}}}
        if matches!(event.get("closed"),Some(J::Bool(true))){form.set("Visible",false)?;if let Ok(callback)=form.get::<Function>("OnClose"){callback.call::<()>(form.clone())?;}}
    }}
    for id in ids{if forms.borrow().iter().any(|f|f.get::<String>("_retroshark_id").ok().as_deref()==Some(id.as_str())&&f.get::<bool>("Visible").unwrap_or(false)){active=true;}}
    let _=lua;Ok(active)
}

/// DSW3 result stream (NumericResults.decode): magic, type mask, sorted rows kind|address|value, 255, read, skipped, count.
pub fn results_stream(results: &[Match], types: u8) -> Vec<u8> {
    let mut rows: Vec<&Match> = results.iter().collect();
    rows.sort_by_key(|r| (r.address, r.kind)); rows.dedup_by_key(|r| (r.address, r.kind));
    let mask = rows.iter().fold(0u8, |m, r| m | TYPE_FLAGS[r.kind as usize] as u8);
    let mask = if types & 127 != 0 && types & mask == mask { types & 127 } else if mask != 0 { mask } else { 127 };
    let mut out = Vec::with_capacity(4 + 1 + rows.len() * 17 + 25);
    out.extend_from_slice(b"DSW3"); out.push(mask);
    for r in &rows { out.push(r.kind); out.extend_from_slice(&r.address.to_le_bytes()); out.extend_from_slice(&r.value); }
    out.push(255); out.extend_from_slice(&0u64.to_le_bytes()); out.extend_from_slice(&0u64.to_le_bytes()); out.extend_from_slice(&(rows.len() as u64).to_le_bytes());
    out
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))] mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct Mock { replies: VecDeque<String>, sent: Rc<RefCell<Vec<String>>> }
    impl Host for Mock {
        fn send(&mut self, line: &str) -> io::Result<()> { self.sent.borrow_mut().push(line.to_string()); Ok(()) }
        fn read_line(&mut self) -> io::Result<String> { self.replies.pop_front().ok_or_else(|| io::Error::other("no reply")) }
        fn send_bytes(&mut self, bytes: &[u8]) -> io::Result<()> { STREAM.with(|s| *s.borrow_mut() = bytes.to_vec()); Ok(()) }
    }
    thread_local! { static STREAM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }
    fn exec(source: &str, replies: &[&str]) -> Vec<String> { exec_seeded(source, replies, Vec::new()) }
    fn exec_seeded(source: &str, replies: &[&str], seed: Vec<Match>) -> Vec<String> {
        let sent = Rc::new(RefCell::new(Vec::new()));
        let mem = crate::process_target::TargetMem::open(std::process::id(), true).unwrap();
        let target = Target { pid: std::process::id(), maps_path: "/proc/self/maps".into(), mem, check: Box::new(|| Ok(())) };
        run_with(target, Box::new(Mock { replies: replies.iter().map(|s| s.to_string()).collect(), sent: sent.clone() }), "test.lua", source, seed, 127).unwrap();
        let out = sent.borrow().clone(); out
    }
    fn done(lines: &[String]) -> J { parse_json(lines.last().unwrap()).unwrap() }
    #[test] fn ce_timer_callback_errors_are_reported_after_chunk_and_disable_timer() {
        let lines=exec("local t=createTimer(); t.Interval=1; t.OnTimer=function() error('timer exploded') end; t.Enabled=true",&[]);
        let result=done(&lines);
        assert_eq!(result.get("ok"),Some(&J::Bool(false)));
        assert!(matches!(result.get("error"),Some(J::Str(text)) if text.contains("timer exploded")));
    }
    #[test] fn ce_modeless_form_show_polls_values_and_runs_button_callback() {
        let script="local f=createForm(false); local e=createEdit(f); e.Text='initial'; local changes=0; e.OnChange=function(sender) changes=changes+1 end; local c=createCheckBox(f); c.OnChange=function(sender) changes=changes+1 end; local b=createButton(f); b.Caption='Apply'; b.OnClick=function(sender) assert(e.Text=='typed' and c.Checked and changes==2); f.close() end; f.show()";
        let replies=[r#"{"value":true}"#,r#"{"value":{"events":[{"id":"1","button":3,"values":["typed",true,null]}]}}"#,r#"{"value":true}"#];
        let lines=exec(script,&replies);let result=done(&lines);
        assert_eq!(result.get("ok"),Some(&J::Bool(true)),"{lines:?}");
        assert!(lines.iter().any(|line|line.contains("\"t\":\"ceFormShow\"")&&line.contains("Apply")),"{lines:?}");
        assert!(lines.iter().any(|line|line.contains("\"t\":\"ceFormPoll\"")),"{lines:?}");
        assert!(lines.iter().any(|line|line.contains("\"t\":\"ceFormHide\"")),"{lines:?}");
    }
    #[test] fn ce_modeless_form_close_event_runs_onclose_and_finishes_runner() {
        let script="local closed=false; local ticks=0; local t=createTimer(); t.Interval=1; t.OnTimer=function() ticks=ticks+1; if closed then t.Enabled=false elseif ticks>10 then error('OnClose was not delivered') end end; t.Enabled=true; local f=createForm(false); f.OnClose=function(sender) closed=true end; f.show()";
        let replies=[r#"{"value":true}"#,r#"{"value":{"events":[{"id":"1","closed":true,"values":[]}]}}"#];
        let lines=exec(script,&replies);assert_eq!(done(&lines).get("ok"),Some(&J::Bool(true)),"{lines:?}");
    }
    #[test] fn json_round_trip() {
        let j = parse_json(r#"{"a":[1,2.5,"x\n\"y\u00e9\ud83d\ude00"],"b":null,"c":true,"d":{}}"#).unwrap();
        assert_eq!(j.get("a"), Some(&J::Arr(vec![J::Num(1.0), J::Num(2.5), J::Str("x\n\"y\u{e9}\u{1f600}".into())])));
        assert_eq!(parse_json(&encode(&j)).unwrap(), j);
        assert!(parse_json("[1,]").is_err() && parse_json("{\"a\" 1}").is_err() && parse_json("1 2").is_err());
    }
    #[test] fn values_encode_and_decode() {
        for (kind, text) in [(0, "-5"), (1, "65535"), (2, "-123456"), (3, "1099511627776"), (6, "777")] {
            let v = Value::Integer(text.parse().unwrap()); let raw = encode_value(kind, 0x1234_5678, &v).unwrap();
            let back = decode_value(kind, 0x1234_5678, &raw); let want: i64 = text.parse().unwrap();
            let shift = 64 - WIDTHS[kind] * 8; let wrapped = (want << shift) >> shift; assert_eq!(back, Value::Integer(if kind == 6 { want } else { wrapped }));
        }
        assert_eq!(decode_value(4, 0, &encode_value(4, 0, &Value::Number(1.5)).unwrap()), Value::Number(1.5));
        assert!(encode_value(0, 0, &Value::Integer(256)).is_err() && encode_value(0, 0, &Value::Integer(-129)).is_err());
        assert_eq!(encode_value(2, 0, &Value::Number(7.9)).unwrap(), vec![7, 0, 0, 0]);
        assert_eq!(mode_for(4, SIGN_EQUAL, false, 0, u64::MAX, 0, DEFAULT_RANGES, 0, None).unwrap(), "2ac0sm4003f");
        assert_eq!(mode_for(20, SIGN_NOT_EQUAL, true, 0x1000, 0x2000, 5, 4, 2, None).unwrap(), "autoaec3sl5r1000x2000m4t14k2");
        assert!(wildcard("*libc.so", "/apex/x/libc.so") && wildcard("lib?.so", "libz.so") && !wildcard("libc", "libc.so"));
    }
    #[test] fn live_search_refine_edit_and_ui() {
        let buffer: Box<[u32; 64]> = Box::new([0x5A5A_0000; 64]);
        let base = buffer.as_ptr() as u64 & 0x00FF_FFFF_FFFF_FFFF /* Android tags heap pointers; the tag overflows a Lua integer literal */; let end = base + 256;
        let mut values = buffer; values[3] = 0x5A5A_1234; values[40] = 0x5A5A_1234; values[41] = 0x5A5A_1235;
        let script = format!(r#"
            gg.setRanges(-1)
            assert(gg.searchNumber("{a}", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, {base}, {end}) == true)
            assert(gg.getResultsCount() == 2, "two hits " .. gg.getResultsCount())
            local r = gg.getResults(10)
            assert(r[1].address == {base} + 12 and r[1].flags == gg.TYPE_DWORD and r[1].value == {a})
            gg.searchNumber("{a}~{b}", gg.TYPE_DWORD, false, gg.SIGN_EQUAL, {base}, {end})
            assert(gg.getResultsCount() == 2, "range refine keeps both")
            gg.editAll("{c}", gg.TYPE_DWORD)
            local v = gg.getValues({{{{address = {base} + 160, flags = gg.TYPE_DWORD}}}})
            assert(v[1].value == {c}, "edited")
            gg.setValues({{{{address = {base} + 164, flags = gg.TYPE_WORD, value = 7}}}})
            gg.startFuzzy(gg.TYPE_DWORD, {base}, {end})
            assert(gg.getResultsCount() == 64, "fuzzy capture " .. gg.getResultsCount())
            gg.setValues({{{{address = {base} + 8, flags = gg.TYPE_DWORD, value = 99}}}})
            gg.searchFuzzy("0", gg.SIGN_FUZZY_NOT_EQUAL)
            assert(gg.getResultsCount() == 1, "changed " .. gg.getResultsCount())
            local pick = gg.choice({{"a","b"}}, nil, "Pick")
            assert(pick == 2)
            local p = gg.prompt({{"x"}}, {{"1"}}, {{"number"}})
            assert(p[1] == "42")
            gg.toast("hi")
            print("done", 1)
            assert(gg.getRangesList("*")[1].start ~= nil)
            local ok, e = pcall(gg.allocatePage, gg.PROT_READ | gg.PROT_WRITE)
            assert(not ok and gg.PROT_READ == 2 and gg.LOAD_APPEND == 8 and gg.ASM_ARM64 == 6, "app-side call without a reply fails")
            assert(io == nil and dofile == nil and os.execute == nil)
            assert(not pcall(load, string.dump(function() end)))
            assert(os.date("!%Y-%m-%d", 0) == "1970-01-01")
            os.exit()
            error("not reached")
        "#, a = 0x5A5A_1234u32, b = 0x5A5A_1235u32, c = 0x1111_2222u32, base = base, end = end);
        let sent = exec(&script, &[r#"{"value":2}"#, r#"{"value":["42"]}"#]);
        let d = done(&sent); assert_eq!(d.get("ok"), Some(&J::Bool(true)), "{sent:?}");
        assert_eq!(values[40], 0x1111_2222); assert_eq!(values[41] & 0xffff, 7); assert_eq!(values[2], 99);
        assert!(sent.iter().any(|l| l.contains("\"t\":\"choice\"") && l.contains("\"r\":true")));
        assert!(sent.iter().any(|l| l.contains("\"t\":\"toast\"") && l.contains("hi")));
        assert!(sent.iter().any(|l| l.contains("\"print\"") && l.contains("done\\t1")));
        // SR-04: the one remaining result is streamed after done for the Search tab.
        assert_eq!(d.get("results"), Some(&J::Num(1.0))); assert_eq!(d.get("stream"), Some(&J::Bool(true)));
        let bin = STREAM.with(|s| s.borrow().clone());
        assert_eq!(&bin[..5], b"DSW3\x04"); assert_eq!(bin.len(), 5 + 17 + 25); assert_eq!(bin[5], 2);
        assert_eq!(u64::from_le_bytes(bin[6..14].try_into().unwrap()), base + 8); assert_eq!(&bin[14..18], &99u32.to_le_bytes());
        assert_eq!(bin[22], 255); assert_eq!(u64::from_le_bytes(bin[39..47].try_into().unwrap()), 1);
    }
    #[test] fn list_files_and_dump_memory() {
        let buffer: Box<[u8; 4096]> = Box::new([0x11; 4096]); let base = buffer.as_ptr() as u64;
        let dir = std::path::PathBuf::from(format!("/tmp/ds-script-storage/sr03-{}", std::process::id())); let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy().to_string();
        let script = format!(r#"
            assert(gg.saveList("{d}/list.txt", 0) == true)
            assert(gg.loadList("{d}/list.txt", gg.LOAD_VALUES) == true)
            assert(gg.dumpMemory({base}, {base} + 16, "{d}/dump", gg.DUMP_SKIP_SYSTEM_LIBS) == true)
        "#);
        let sent = exec(&script, &[r#"{"value":"123\nprobe|1000|4|7|1|0|0|0|||0\n"}"#, &format!(r#"{{"value":{{"writes":[[{},"2a000000"]]}}}}"#, base + 8)]);
        assert_eq!(done(&sent).get("ok"), Some(&J::Bool(true)), "{sent:?}");
        assert_eq!(fs::read_to_string(dir.join("list.txt")).unwrap(), "123\nprobe|1000|4|7|1|0|0|0|||0\n");
        assert!(sent.iter().any(|l| l.contains("\"loadListText\"") && l.contains("probe|1000")));
        assert_eq!(&buffer[8..12], &[0x2a, 0, 0, 0]);
        let dumps: Vec<String> = fs::read_dir(dir.join("dump")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(dumps.iter().any(|n| n.ends_with("-maps.txt")), "{dumps:?}");
        let bin = dumps.iter().find(|n| n.ends_with(".bin")).expect("region dump");
        let data = fs::read(dir.join("dump").join(bin)).unwrap(); let (a, _) = bin.trim_end_matches(".bin").rsplit_once('-').unwrap(); let start = u64::from_str_radix(a.rsplit_once('-').unwrap().1, 16).unwrap();
        assert_eq!(&data[(base + 8 - start) as usize..(base + 12 - start) as usize], &[0x2a, 0, 0, 0]);
        let _ = fs::remove_dir_all(&dir);
    }
    #[test] fn script_storage_is_confined() {
        for bad in ["/etc/ds-x", "relative/x", "/sdcard/../etc/x", "/sdcard/a//b", "/sdcard/./x", "/tmp/ds-script-storage/"] { assert!(storage_candidates(bad).is_err(), "{bad}"); }
        assert_eq!(storage_candidates("/sdcard/Download/a.txt").unwrap(), vec!["/sdcard/Download/a.txt".to_string(), "/data/media/0/Download/a.txt".to_string()]);
        let root = format!("/tmp/ds-script-storage/link-{}", std::process::id()); let _ = fs::remove_dir_all(&root); fs::create_dir_all(&root).unwrap();
        let outside = std::env::temp_dir().join(format!("ds-outside-{}", std::process::id())); fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, format!("{root}/escape")).unwrap();
        assert!(write_storage(&format!("{root}/escape/x.txt"), b"no").is_err());
        assert!(!outside.join("x.txt").exists(), "symlink escape wrote outside");
        std::os::unix::fs::symlink(outside.join("y.txt"), format!("{root}/y.txt")).unwrap();
        assert!(write_storage(&format!("{root}/y.txt"), b"no").is_err() && !outside.join("y.txt").exists());
        assert!(write_storage(&format!("{root}/ok.txt"), b"yes").is_ok());
        let sent = exec(r#"local ok, e = pcall(gg.saveList, "/data/local/tmp/x.txt", 0) assert(not ok and tostring(e):find("shared storage"), tostring(e))"#, &[r#"{"value":"1\n"}"#]);
        assert_eq!(done(&sent).get("ok"), Some(&J::Bool(true)), "{sent:?}");
        let _ = fs::remove_dir_all(&root); let _ = fs::remove_dir_all(&outside);
    }
    #[test] fn seeded_results_and_empty_streams() {
        let seed = || vec![Match { address: 0x1000, kind: 2, value: [7, 0, 0, 0, 0, 0, 0, 0] }, Match { address: 0x1004, kind: 2, value: [8, 0, 0, 0, 0, 0, 0, 0] }];
        STREAM.with(|s| s.borrow_mut().clear());
        let sent = exec_seeded("assert(gg.getResultsCount() == 2) local r = gg.getResults(2) assert(r[1].address == 0x1000)", &[], seed());
        assert_eq!(done(&sent).get("stream"), Some(&J::Bool(false)), "untouched results send no stream");
        let sent = exec_seeded("gg.clearResults()", &[], seed());
        let d = done(&sent); assert_eq!(d.get("stream"), Some(&J::Bool(true))); assert_eq!(d.get("results"), Some(&J::Num(0.0)));
        let bin = STREAM.with(|s| s.borrow().clone()); assert_eq!(&bin[..4], b"DSW3"); assert_eq!(bin[5], 255); assert_eq!(&bin[22..30], &0u64.to_le_bytes());
        let sent = exec_seeded("gg.removeResults({{address = 0x1004, flags = gg.TYPE_DWORD}})", &[], seed());
        assert_eq!(done(&sent).get("results"), Some(&J::Num(1.0))); assert_eq!(done(&sent).get("stream"), Some(&J::Bool(true)));
        let mut wire = Vec::new(); wire.extend_from_slice(&2u32.to_le_bytes()); wire.push(4);
        for m in seed() { wire.extend_from_slice(&m.address.to_le_bytes()); wire.push(m.kind); wire.extend_from_slice(&m.value); }
        let (rows, types) = read_seed(&mut Cursor::new(wire), 10).unwrap(); assert_eq!((rows.len(), types, rows[1].address), (2, 4, 0x1004));
        assert_eq!(read_seed(&mut Cursor::new(Vec::<u8>::new()), 10).unwrap().0.len(), 0, "missing block = no seed");
    }
    #[test] fn errors_are_reported() {
        let sent = exec("gg.searchFuzzy()", &[]);
        let d = done(&sent); assert_eq!(d.get("ok"), Some(&J::Bool(false))); assert!(matches!(d.get("error"), Some(J::Str(e)) if e.contains("startFuzzy")));
        let sent = exec("local x = gg.alert('q') error('after ' .. tostring(x))", &[r#"{"error":"Script stopped by the user."}"#]);
        assert!(matches!(done(&sent).get("error"), Some(J::Str(e)) if e.contains("stopped by the user")));
    }
}
