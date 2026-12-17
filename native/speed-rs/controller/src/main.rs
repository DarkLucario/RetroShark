//! RetroShark speed controller (Rust port of native/speed/controller.cpp, ABI 4 / agent v5).
//! Built as a PIE executable named libretroshark_speed_control.so, once per ABI (ARM64, ARM32).
//! Command line, stdout protocol and error texts match the C++ controller.
#![allow(clippy::too_many_arguments, non_camel_case_types)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
#[cfg(target_arch = "aarch64")]
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

// ---- protocol.h -------------------------------------------------------------------------------
const DS_MAGIC: u64 = 0x4453_5350_4545_4431;
const DS_ABI: u32 = 4;
const DS_MAX_SPEED: f64 = 1000.0;
const DS_ONE: u64 = 1 << 32;
const DS_MONO: u32 = 1;
const DS_BOOT: u32 = 2;
const DS_REAL: u32 = 4;
const DS_TIMERS: u32 = 31;
const DS_RNG_QWORD: u32 = 1;
const DS_RNG_DOUBLE: u32 = 2;
const DS_HOOKS: usize = 10;
const DS_TIME_HOOKS: usize = 3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DsConfig {
    sequence: u32,
    mask: u32,
    rate: u64,
    changed: u64,
    expires: u64,
    offset: i64,
    rng: u32,
    rng_epoch: u32,
    q_value: u64,
    q_step: u64,
    d_value: u64,
    d_step: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct DsControl {
    magic: u64,
    abi: u32,
    size: u32,
    original: [u64; DS_HOOKS],
    config: DsConfig,
    calls: [u64; DS_HOOKS],
    q_counter: u64,
    d_counter: u64,
    rng_seen: u32,
    reserved: u32,
}
const _: () = assert!(size_of::<DsControl>() == 280);

const HOOK_NAMES: [&str; DS_HOOKS] = [
    "clock_gettime", "gettimeofday", "time", "rand", "random", "lrand48", "mrand48", "drand48",
    "arc4random", "arc4random_uniform",
];
const HOOK_EXPORTS: [&str; DS_HOOKS] = [
    "retroshark_clock_gettime", "retroshark_gettimeofday", "retroshark_time", "retroshark_rand",
    "retroshark_random", "retroshark_lrand48", "retroshark_mrand48", "retroshark_drand48",
    "retroshark_arc4random", "retroshark_arc4random_uniform",
];

// ---- errors (message + errno, like fail()/std::runtime_error) --------------------------------
#[derive(Debug)]
struct Error {
    msg: String,
    errno: i32,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
type R<T> = Result<T, Error>;
fn err<T>(msg: impl Into<String>) -> R<T> {
    Err(Error { msg: msg.into(), errno: 0 })
}
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
fn with_errno(msg: &str, code: i32) -> Error {
    if code != 0 {
        let text = std::io::Error::from_raw_os_error(code);
        // std appends " (os error N)"; keep only strerror text like the C++ build.
        let s = text.to_string();
        let s = s.split(" (os error").next().unwrap_or(&s).to_string();
        Error { msg: format!("{msg}: {s}"), errno: code }
    } else {
        Error { msg: msg.to_string(), errno: 0 }
    }
}
/// fail(): message plus the current errno.
fn fail<T>(msg: &str) -> R<T> {
    Err(with_errno(msg, errno()))
}

// ---- libc imports (dynamic, so the fixture's calls are hookable like the C++ fixture) --------
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}
extern "C" {
    fn clock_gettime(id: c_int, t: *mut Timespec) -> c_int;
    fn gettimeofday(t: *mut Timeval, z: *mut c_void) -> c_int;
    fn time(t: *mut c_long) -> c_long;
    fn rand() -> c_int;
    fn drand48() -> f64;
    fn ptrace(request: c_int, ...) -> c_long;
}
const CLOCK_MONOTONIC: c_int = 1;
const CLOCK_PROCESS_CPUTIME_ID: c_int = 2;
const PTRACE_SINGLESTEP: c_int = 9;
const PTRACE_ATTACH: c_int = 16;
const PTRACE_DETACH: c_int = 17;
const PTRACE_GETREGSET: c_int = 0x4204;
const PTRACE_SETREGSET: c_int = 0x4205;
const NT_PRSTATUS: usize = 1;
const PR_SET_VMA: u64 = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: u64 = 0;

#[cfg(target_arch = "aarch64")]
mod nr {
    pub const MMAP: u64 = 222;
    pub const MPROTECT: u64 = 226;
    pub const MUNMAP: u64 = 215;
    pub const PRCTL: u64 = 167;
}
#[cfg(target_arch = "arm")]
mod nr {
    pub const MMAP: u64 = 192; // mmap2
    pub const MPROTECT: u64 = 125;
    pub const MUNMAP: u64 = 91;
    pub const PRCTL: u64 = 172;
}

fn mono() -> R<u64> {
    let mut t = Timespec::default();
    // Raw syscall: never routed through a hooked import.
    if unsafe { libc::syscall(libc::SYS_clock_gettime, CLOCK_MONOTONIC as c_long, &mut t as *mut Timespec) } != 0 {
        return fail("Monotonic clock");
    }
    Ok((t.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(t.tv_nsec as u64))
}

// ---- process identity -------------------------------------------------------------------------
fn token(pid: i32) -> R<String> {
    let line = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let line = line.lines().next().unwrap_or("");
    let Some(end) = line.rfind(") ") else { return err("Process no longer exists") };
    // Field 22 (starttime) = the 20th item after "comm".
    match line[end + 2..].split_whitespace().nth(19) {
        Some(item) => Ok(item.to_string()),
        None => err("Invalid process identity"),
    }
}
fn identity(pid: i32, t: &str) -> R<()> {
    if pid < 2 || token(pid)? != t {
        return err("Process identity changed");
    }
    Ok(())
}
fn target_identity(pid: i32, t: &str) -> R<()> {
    identity(pid, t).or_else(|_| err("STALE_TARGET: The attached process exited or restarted. Choose the running app again."))
}
fn uid_of(pid: i32) -> i32 {
    let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { return -1 };
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(-1);
        }
    }
    -1
}

#[derive(Clone)]
struct Map {
    start: u64,
    end: u64,
    offset: u64,
    perms: String,
    name: String,
}
fn maps(pid: i32) -> R<Vec<Map>> {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else { return fail("Read mappings") };
    let mut out = Vec::new();
    for line in text.lines() {
        // bounds perms offset dev inode [name]
        let mut rest = line;
        let mut fields = [""; 5];
        let mut ok = true;
        for f in fields.iter_mut() {
            rest = rest.trim_start_matches(' ');
            let n = rest.find(' ').unwrap_or(rest.len());
            if n == 0 {
                ok = false;
                break;
            }
            *f = &rest[..n];
            rest = &rest[n..];
        }
        if !ok {
            continue;
        }
        let Some((a, b)) = fields[0].split_once('-') else { continue };
        let (Ok(start), Ok(end), Ok(offset)) =
            (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16), u64::from_str_radix(fields[2], 16))
        else {
            continue;
        };
        out.push(Map { start, end, offset, perms: fields[1].to_string(), name: rest.trim_start_matches(' ').to_string() });
    }
    Ok(out)
}
fn covers(ranges: &[Map], at: u64, n: u64) -> bool {
    n != 0 && at <= u64::MAX - n && ranges.iter().any(|m| at >= m.start && at + n <= m.end)
}
fn perm_r(m: &Map) -> bool {
    m.perms.as_bytes().first() == Some(&b'r')
}

// ---- remote memory ----------------------------------------------------------------------------
/// Marker for plain-old-data structs that may be read from raw bytes.
unsafe trait Pod: Copy {}
unsafe impl Pod for u8 {}
unsafe impl Pod for u16 {}
unsafe impl Pod for u32 {}
unsafe impl Pod for u64 {}
unsafe impl Pod for DsControl {}
unsafe impl Pod for DsConfig {}

fn bytes_of<T: Pod>(v: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }
}
fn from_bytes<T: Pod>(b: &[u8]) -> T {
    assert!(b.len() >= size_of::<T>());
    unsafe { std::ptr::read_unaligned(b.as_ptr() as *const T) }
}

struct Memory {
    file: File,
}
impl Memory {
    fn new(pid: i32) -> R<Memory> {
        match OpenOptions::new().read(true).write(true).custom_flags(libc::O_CLOEXEC).open(format!("/proc/{pid}/mem")) {
            Ok(file) => Ok(Memory { file }),
            Err(e) => Err(with_errno("Open target memory", e.raw_os_error().unwrap_or(0))),
        }
    }
    fn read(&self, at: u64, out: &mut [u8]) -> R<()> {
        match self.file.read_at(out, at) {
            Ok(n) if n == out.len() => Ok(()),
            Ok(_) => err("Read target memory"),
            Err(e) => Err(with_errno("Read target memory", e.raw_os_error().unwrap_or(0))),
        }
    }
    fn write(&self, at: u64, data: &[u8]) -> R<()> {
        match self.file.write_at(data, at) {
            Ok(n) if n == data.len() => Ok(()),
            Ok(_) => err("Write target memory"),
            Err(e) => Err(with_errno("Write target memory", e.raw_os_error().unwrap_or(0))),
        }
    }
    fn get<T: Pod>(&self, at: u64) -> R<T> {
        let mut v = MaybeUninit::<T>::zeroed();
        let buf = unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr() as *mut u8, size_of::<T>()) };
        self.read(at, buf)?;
        Ok(unsafe { v.assume_init() })
    }
    fn put<T: Pod>(&self, at: u64, v: &T) -> R<()> {
        self.write(at, bytes_of(v))
    }
}

// ---- ELF layouts for the controller's own ABI -------------------------------------------------
#[cfg(target_pointer_width = "64")]
mod elf {
    pub type Addr = u64;
    pub const CLASS: u8 = 2; // ELFCLASS64
    pub const MACHINE: u16 = 183; // EM_AARCH64
    pub const JUMP_SLOT: u32 = 1026;
    pub const GLOB_DAT: u32 = 1025;
    pub const RELATIVE: u32 = 1027;
    pub const ABSOLUTE: u32 = 257; // R_AARCH64_ABS64
    pub const REL_TABLE: i64 = 7; // DT_RELA
    pub const REL_SIZE: i64 = 8; // DT_RELASZ
    pub const ANDROID_REL: i64 = 0x6000_0011;
    pub const ANDROID_RELSZ: i64 = 0x6000_0012;
    pub fn rel_type(info: u64) -> u32 { (info & 0xffff_ffff) as u32 }
    pub fn rel_sym(info: u64) -> u32 { (info >> 32) as u32 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Ehdr { pub e_ident: [u8; 16], pub e_type: u16, pub e_machine: u16, pub e_version: u32, pub e_entry: u64, pub e_phoff: u64, pub e_shoff: u64, pub e_flags: u32, pub e_ehsize: u16, pub e_phentsize: u16, pub e_phnum: u16, pub e_shentsize: u16, pub e_shnum: u16, pub e_shstrndx: u16 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Phdr { pub p_type: u32, pub p_flags: u32, pub p_offset: u64, pub p_vaddr: u64, pub p_paddr: u64, pub p_filesz: u64, pub p_memsz: u64, pub p_align: u64 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Shdr { pub sh_name: u32, pub sh_type: u32, pub sh_flags: u64, pub sh_addr: u64, pub sh_offset: u64, pub sh_size: u64, pub sh_link: u32, pub sh_info: u32, pub sh_addralign: u64, pub sh_entsize: u64 }
    #[repr(C)] #[derive(Clone, Copy, Default)]
    pub struct Sym { pub st_name: u32, pub st_info: u8, pub st_other: u8, pub st_shndx: u16, pub st_value: u64, pub st_size: u64 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Dyn { pub d_tag: i64, pub d_val: u64 }
    /// DT_RELA record.
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Rel { pub r_offset: u64, pub r_info: u64, pub r_addend: i64 }
}
#[cfg(target_pointer_width = "32")]
mod elf {
    pub type Addr = u32;
    pub const CLASS: u8 = 1; // ELFCLASS32
    pub const MACHINE: u16 = 40; // EM_ARM
    pub const JUMP_SLOT: u32 = 22;
    pub const GLOB_DAT: u32 = 21;
    pub const RELATIVE: u32 = 23;
    pub const ABSOLUTE: u32 = 2; // R_ARM_ABS32
    pub const REL_TABLE: i64 = 17; // DT_REL
    pub const REL_SIZE: i64 = 18; // DT_RELSZ
    pub const ANDROID_REL: i64 = 0x6000_000f;
    pub const ANDROID_RELSZ: i64 = 0x6000_0010;
    pub fn rel_type(info: u64) -> u32 { (info & 0xff) as u32 }
    pub fn rel_sym(info: u64) -> u32 { ((info as u32) >> 8) as u32 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Ehdr { pub e_ident: [u8; 16], pub e_type: u16, pub e_machine: u16, pub e_version: u32, pub e_entry: u32, pub e_phoff: u32, pub e_shoff: u32, pub e_flags: u32, pub e_ehsize: u16, pub e_phentsize: u16, pub e_phnum: u16, pub e_shentsize: u16, pub e_shnum: u16, pub e_shstrndx: u16 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Phdr { pub p_type: u32, pub p_offset: u32, pub p_vaddr: u32, pub p_paddr: u32, pub p_filesz: u32, pub p_memsz: u32, pub p_flags: u32, pub p_align: u32 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Shdr { pub sh_name: u32, pub sh_type: u32, pub sh_flags: u32, pub sh_addr: u32, pub sh_offset: u32, pub sh_size: u32, pub sh_link: u32, pub sh_info: u32, pub sh_addralign: u32, pub sh_entsize: u32 }
    #[repr(C)] #[derive(Clone, Copy, Default)]
    pub struct Sym { pub st_name: u32, pub st_value: u32, pub st_size: u32, pub st_info: u8, pub st_other: u8, pub st_shndx: u16 }
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Dyn { pub d_tag: i32, pub d_val: u32 }
    /// DT_REL record (no addend).
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct Rel { pub r_offset: u32, pub r_info: u32 }
}
use elf::{Addr, Dyn, Ehdr, Phdr, Rel, Shdr, Sym};
unsafe impl Pod for Ehdr {}
unsafe impl Pod for Phdr {}
unsafe impl Pod for Shdr {}
unsafe impl Pod for Sym {}
unsafe impl Pod for Dyn {}
unsafe impl Pod for Rel {}

const ELFMAG: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const ET_DYN: u16 = 3;
const SHT_DYNSYM: u32 = 11;
const SHN_UNDEF: u16 = 0;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_INIT_ARRAY: i64 = 25;
const DT_RELR: i64 = 36;
const DT_ANDROID_RELR: i64 = 0x6fff_e000;
const ELF_MAGIC_WORD: u32 = 0x464c_457f;

#[derive(PartialEq, Clone, Copy)]
enum Arch {
    Unknown,
    Arm,
    Aarch64,
}
fn detect_arch(mem: &Memory, base: u64) -> R<Arch> {
    let mut ident = [0u8; 16];
    mem.read(base, &mut ident)?;
    if ident[..4] != ELFMAG || ident[5] != 1 {
        return Ok(Arch::Unknown);
    }
    let machine: u16 = mem.get(base + 18)?;
    Ok(match (ident[4], machine) {
        (2, 183) => Arch::Aarch64,
        (1, 40) => Arch::Arm,
        _ => Arch::Unknown,
    })
}
fn target_arch(pid: i32, mem: &Memory) -> R<Arch> {
    for m in maps(pid)? {
        if m.offset == 0 && perm_r(&m) && m.name.contains("libc.so") {
            let arch = detect_arch(mem, m.start)?;
            if arch != Arch::Unknown {
                return Ok(arch);
            }
        }
    }
    err("Cannot detect target architecture")
}
fn ehdr_ok(e: &Ehdr) -> bool {
    e.e_ident[..4] == ELFMAG && e.e_ident[4] == elf::CLASS && e.e_machine == elf::MACHINE
}

/// A same-ABI helper resolves offsets against its own identical mapped libc.
fn remote_symbol(pid: i32, mem: &Memory, name: &str) -> R<u64> {
    let cname = CString::new(name).unwrap();
    let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, cname.as_ptr()) };
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    if symbol.is_null() || unsafe { libc::dladdr(symbol, &mut info) } == 0 || info.dli_fbase.is_null() {
        return err("Cannot resolve local libc symbol");
    }
    let fname = unsafe { CStr::from_ptr(info.dli_fname as *const c_char) }.to_string_lossy().into_owned();
    let local: Ehdr = unsafe { std::ptr::read_unaligned(info.dli_fbase as *const Ehdr) };
    let target = maps(pid)?;
    for m in &target {
        if m.offset != 0 || !perm_r(m) || m.name != fname {
            continue;
        }
        let e: Ehdr = mem.get(m.start)?;
        if !ehdr_ok(&e) {
            continue;
        }
        // Compare header and mapped immutable ELF metadata before reusing offsets.
        if bytes_of(&e) != bytes_of(&local) {
            continue;
        }
        let result = m.start + (symbol as usize as u64 - info.dli_fbase as usize as u64);
        if covers(&target, result & !1, 4) {
            return Ok(result);
        }
    }
    err("Target uses a different or unsupported libc layout")
}

// ---- ptrace remote syscalls -------------------------------------------------------------------
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}
#[cfg(target_arch = "arm")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Regs {
    uregs: [u32; 18], // R0-R15, CPSR, ORIG_R0
}
unsafe impl Pod for Regs {}

struct Trace<'a> {
    pid: i32,
    mem: &'a Memory,
    saved: Regs,
    attached: bool,
    svc: u64,
    #[allow(dead_code)]
    svc_thumb: bool,
}
impl<'a> Trace<'a> {
    fn new(pid: i32, mem: &'a Memory) -> R<Trace<'a>> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat.rfind(") ").and_then(|e| stat.as_bytes().get(e + 2).copied());
        if matches!(state, None | Some(b'T') | Some(b't')) {
            return err("Resume the target before enabling speed control");
        }
        let arch = target_arch(pid, mem)?;
        let mut svc = 0u64;
        #[allow(unused_mut, unused_assignments)]
        let mut svc_thumb = false;
        #[cfg(target_arch = "aarch64")]
        {
            if arch != Arch::Aarch64 {
                return err("Use the ARM32 speed helper for this target");
            }
            let remote = remote_symbol(pid, mem, "syscall")?;
            let mut code = [0u8; 128];
            mem.read(remote, &mut code)?;
            for i in 0..32 {
                if u32::from_le_bytes(code[i * 4..i * 4 + 4].try_into().unwrap()) == 0xd400_0001 {
                    svc = remote + 4 * i as u64;
                    break;
                }
            }
        }
        #[cfg(target_arch = "arm")]
        {
            if arch != Arch::Arm {
                return err("Use the ARM64 speed helper for this target");
            }
            let mut remote = remote_symbol(pid, mem, "syscall")?;
            svc_thumb = remote & 1 != 0;
            remote &= !1;
            let mut code = [0u8; 128];
            mem.read(remote, &mut code)?;
            if svc_thumb {
                for i in 0..64 {
                    if u16::from_le_bytes([code[i * 2], code[i * 2 + 1]]) == 0xdf00 {
                        svc = remote + 2 * i as u64;
                        break;
                    }
                }
            } else {
                for i in 0..32 {
                    if u32::from_le_bytes(code[i * 4..i * 4 + 4].try_into().unwrap()) == 0xef00_0000 {
                        svc = remote + 4 * i as u64;
                        break;
                    }
                }
            }
        }
        if svc == 0 {
            return err("No supported syscall entry");
        }
        if unsafe { ptrace(PTRACE_ATTACH, pid, 0usize, 0usize) } != 0 {
            return fail("Attach for native clock setup");
        }
        let mut t = Trace { pid, mem, saved: unsafe { std::mem::zeroed() }, attached: true, svc, svc_thumb };
        // Until registers are saved, failures detach directly instead of restoring zeroed registers.
        if let Err(e) = t.wait() {
            unsafe { ptrace(PTRACE_DETACH, pid, 0usize, 0usize) };
            t.attached = false;
            return Err(e);
        }
        let mut saved: Regs = unsafe { std::mem::zeroed() };
        if let Err(e) = t.getregs(&mut saved, if cfg!(target_arch = "aarch64") { "Read ARM64 registers" } else { "Read ARM registers" }) {
            unsafe { ptrace(PTRACE_DETACH, pid, 0usize, 0usize) };
            t.attached = false;
            return Err(e);
        }
        t.saved = saved;
        Ok(t)
    }
    fn getregs(&self, regs: &mut Regs, what: &str) -> R<()> {
        let mut io = libc::iovec { iov_base: regs as *mut Regs as *mut c_void, iov_len: size_of::<Regs>() };
        if unsafe { ptrace(PTRACE_GETREGSET, self.pid, NT_PRSTATUS, &mut io as *mut libc::iovec) } != 0 || io.iov_len != size_of::<Regs>() {
            return fail(what);
        }
        Ok(())
    }
    fn setregs(&self, regs: &Regs) -> c_long {
        let mut copy = *regs;
        let mut io = libc::iovec { iov_base: &mut copy as *mut Regs as *mut c_void, iov_len: size_of::<Regs>() };
        unsafe { ptrace(PTRACE_SETREGSET, self.pid, NT_PRSTATUS, &mut io as *mut libc::iovec) }
    }
    fn wait(&self) -> R<()> {
        let deadline = mono()? + 2_000_000_000;
        let mut status: c_int = 0;
        while mono()? < deadline {
            let r = unsafe { libc::waitpid(self.pid, &mut status, libc::__WALL | libc::WNOHANG) };
            if r == self.pid {
                if !libc::WIFSTOPPED(status) {
                    return err("Target exited during clock setup");
                }
                return Ok(());
            }
            if r < 0 && errno() != libc::EINTR {
                return fail("Wait for target");
            }
            unsafe { libc::usleep(1000) };
        }
        err("Native clock setup timed out")
    }
    fn call(&self, nr: u64, args: [u64; 6]) -> R<u64> {
        let mut regs = self.saved;
        #[cfg(target_arch = "aarch64")]
        {
            regs.regs[..6].copy_from_slice(&args);
            regs.regs[8] = nr;
            regs.pc = self.svc;
            regs.pstate &= !0xc00u64;
        }
        #[cfg(target_arch = "arm")]
        {
            for i in 0..6 {
                regs.uregs[i] = args[i] as u32;
            }
            regs.uregs[7] = nr as u32;
            regs.uregs[15] = self.svc as u32;
            regs.uregs[16] = (regs.uregs[16] & !0x0600_fc20u32) | if self.svc_thumb { 0x20 } else { 0 };
        }
        if self.setregs(&regs) != 0 || unsafe { ptrace(PTRACE_SINGLESTEP, self.pid, 0usize, 0usize) } != 0 {
            return fail("Run native setup syscall");
        }
        self.wait()?;
        let ok = self.getregs(&mut regs, "Unexpected native setup stop").is_ok();
        #[cfg(target_arch = "aarch64")]
        {
            if !ok || regs.pc != self.svc + 4 {
                return err("Unexpected native setup stop");
            }
            let result = regs.regs[0];
            if result >= (-4095i64) as u64 {
                return Err(with_errno("Native setup syscall rejected", -(result as i64) as i32));
            }
            Ok(result)
        }
        #[cfg(target_arch = "arm")]
        {
            let step = if self.svc_thumb { 2 } else { 4 };
            if !ok || regs.uregs[15] as u64 != self.svc + step {
                return err("Unexpected native setup stop");
            }
            let result = regs.uregs[0];
            if result >= (-4095i32) as u32 {
                return Err(with_errno("Native setup syscall rejected", -(result as i32)));
            }
            Ok(result as u64)
        }
    }
}
impl Drop for Trace<'_> {
    fn drop(&mut self) {
        if self.attached {
            self.setregs(&self.saved);
            unsafe { ptrace(PTRACE_DETACH, self.pid, 0usize, 0usize) };
        }
        let _ = self.mem;
    }
}

// ---- agent image (file) -----------------------------------------------------------------------
struct Image {
    bytes: Vec<u8>,
    ph: Vec<Phdr>,
    symbols: BTreeMap<String, u64>,
    span: u64,
}
impl Image {
    fn load(path: &str) -> R<Image> {
        let bytes = std::fs::read(path).unwrap_or_default();
        if bytes.len() < size_of::<Ehdr>() || bytes.len() > 4 * 1024 * 1024 {
            return err("Invalid speed agent file");
        }
        let len = bytes.len() as u64;
        let header: Ehdr = from_bytes(&bytes);
        if !ehdr_ok(&header) || header.e_type != ET_DYN || header.e_phentsize as usize != size_of::<Phdr>() || header.e_phnum > 32 {
            return err("Speed agent must match controller ABI");
        }
        if header.e_phoff as u64 + header.e_phnum as u64 * size_of::<Phdr>() as u64 > len {
            return err("Agent header bounds");
        }
        let ph: Vec<Phdr> = (0..header.e_phnum as usize)
            .map(|i| from_bytes(&bytes[header.e_phoff as usize + i * size_of::<Phdr>()..]))
            .collect();
        let mut span = 0u64;
        for p in &ph {
            if p.p_type == PT_LOAD {
                if p.p_filesz > p.p_memsz || p.p_offset as u64 + p.p_filesz as u64 > len || p.p_vaddr as u64 + p.p_memsz as u64 > 4 * 1024 * 1024 {
                    return err("Agent segment bounds");
                }
                span = span.max(p.p_vaddr as u64 + p.p_memsz as u64);
            }
        }
        if span == 0 {
            return err("Empty agent");
        }
        if header.e_shentsize as usize != size_of::<Shdr>() || header.e_shnum > 64 || header.e_shoff as u64 + header.e_shnum as u64 * size_of::<Shdr>() as u64 > len {
            return err("Agent section bounds");
        }
        let sh: Vec<Shdr> = (0..header.e_shnum as usize)
            .map(|i| from_bytes(&bytes[header.e_shoff as usize + i * size_of::<Shdr>()..]))
            .collect();
        let mut symbols = BTreeMap::new();
        for s in sh.iter().filter(|s| s.sh_type == SHT_DYNSYM) {
            if s.sh_link as usize >= sh.len() || s.sh_offset as u64 + s.sh_size as u64 > len {
                return err("Agent symbols");
            }
            let strings = &sh[s.sh_link as usize];
            if strings.sh_offset as u64 + strings.sh_size as u64 > len {
                return err("Agent strings");
            }
            let strtab = &bytes[strings.sh_offset as usize..(strings.sh_offset + strings.sh_size) as usize];
            for j in 0..(s.sh_size as usize / size_of::<Sym>()) {
                let v: Sym = from_bytes(&bytes[s.sh_offset as usize + j * size_of::<Sym>()..]);
                if v.st_name as usize >= strtab.len() {
                    continue;
                }
                let tail = &strtab[v.st_name as usize..];
                let Some(nul) = tail.iter().position(|&b| b == 0) else { return err("Unterminated agent symbol") };
                let n = &tail[..nul];
                if v.st_shndx == SHN_UNDEF && !n.is_empty() {
                    return err("Agent must not import external symbols");
                }
                if v.st_shndx != SHN_UNDEF && !n.is_empty() {
                    symbols.insert(String::from_utf8_lossy(n).into_owned(), v.st_value as u64);
                }
            }
        }
        Ok(Image { bytes, ph, symbols, span })
    }
}

// ---- mapped modules ---------------------------------------------------------------------------
struct Module {
    base: u64,
    ph: Vec<Phdr>,
    dyn_: BTreeMap<i64, u64>,
}
impl Module {
    fn owns(&self, relative: u64, n: u64) -> bool {
        self.ph.iter().any(|p| {
            p.p_type == PT_LOAD && relative >= p.p_vaddr as u64 && relative <= u64::MAX - n && relative + n <= p.p_vaddr as u64 + p.p_memsz as u64
        })
    }
    fn d(&self, tag: i64) -> Option<u64> {
        self.dyn_.get(&tag).copied()
    }
}
fn module(mem: &Memory, at: u64) -> R<Module> {
    let h: Ehdr = mem.get(at)?;
    if !ehdr_ok(&h) || h.e_phnum > 64 || h.e_phentsize as usize != size_of::<Phdr>() {
        return err("ELF image does not match controller ABI");
    }
    let mut ph = Vec::with_capacity(h.e_phnum as usize);
    for i in 0..h.e_phnum as u64 {
        ph.push(mem.get::<Phdr>(at + h.e_phoff as u64 + i * size_of::<Phdr>() as u64)?);
    }
    let mut base = at;
    if let Some(p) = ph.iter().find(|p| p.p_type == PT_LOAD && p.p_offset == 0) {
        base = at.wrapping_sub(p.p_vaddr as u64);
    }
    let mut dyn_ = BTreeMap::new();
    for p in ph.iter().filter(|p| p.p_type == PT_DYNAMIC) {
        if p.p_memsz > 65536 {
            return err("Dynamic header cap");
        }
        for i in 0..(p.p_memsz as u64 / size_of::<Dyn>() as u64) {
            let d: Dyn = mem.get(base + p.p_vaddr as u64 + i * size_of::<Dyn>() as u64)?;
            if d.d_tag as i64 == DT_NULL {
                break;
            }
            dyn_.insert(d.d_tag as i64, d.d_val as u64);
        }
    }
    Ok(Module { base, ph, dyn_ })
}
fn symbol_name(mem: &Memory, m: &Module, index: u32, out: Option<&mut Sym>) -> String {
    let (Some(symtab), Some(strtab), Some(strsz)) = (m.d(DT_SYMTAB), m.d(DT_STRTAB), m.d(DT_STRSZ)) else { return String::new() };
    if index > 262_144 {
        return String::new();
    }
    let at = symtab + index as u64 * size_of::<Sym>() as u64;
    if !m.owns(at, size_of::<Sym>() as u64) {
        return String::new();
    }
    let Ok(s) = mem.get::<Sym>(m.base + at) else { return String::new() };
    if let Some(o) = out {
        *o = s;
    }
    if s.st_name as u64 >= strsz || !m.owns(strtab + s.st_name as u64, 1) {
        return String::new();
    }
    let mut name = Vec::new();
    for i in 0..128u64 {
        if s.st_name as u64 + i >= strsz {
            break;
        }
        let Ok(c) = mem.get::<u8>(m.base + strtab + s.st_name as u64 + i) else { return String::new() };
        if c == 0 {
            return String::from_utf8_lossy(&name).into_owned();
        }
        name.push(c);
    }
    String::new()
}
fn exported(mem: &Memory, m: &Module, name: &str) -> R<u64> {
    let Some(hash) = m.d(DT_HASH) else { return err("Agent hash missing") };
    let n: u32 = mem.get(m.base + hash + 4)?;
    if n > 1024 {
        return err("Agent symbol cap");
    }
    for i in 0..n {
        let mut s = Sym::default();
        if symbol_name(mem, m, i, Some(&mut s)) == name && s.st_shndx != SHN_UNDEF && m.owns(s.st_value as u64, 1) {
            return Ok(m.base + s.st_value as u64);
        }
    }
    err("Agent export missing")
}

fn relocate(mem: &Memory, base: u64) -> R<()> {
    let m = module(mem, base)?;
    if m.d(DT_NEEDED).is_some() || m.d(DT_JMPREL).is_some() || m.d(DT_INIT_ARRAY).is_some() {
        return err("Agent must be freestanding without constructors");
    }
    // Rust addition: compact RELR tables would be silently skipped below, so refuse them.
    if m.d(DT_RELR).is_some() || m.d(DT_ANDROID_RELR).is_some() {
        return err("Agent must not use packed relative relocations");
    }
    let begin = m.d(elf::REL_TABLE).unwrap_or(0);
    let size = m.d(elf::REL_SIZE).unwrap_or(0);
    let rs = size_of::<Rel>() as u64;
    if size > 65536 || size % rs != 0 || (size != 0 && !m.owns(begin, size)) {
        return err("Agent relocation bounds");
    }
    for i in 0..size / rs {
        let r: Rel = mem.get(base + begin + i * rs)?;
        if !m.owns(r.r_offset as u64, size_of::<Addr>() as u64) {
            return err("Agent relocation outside image");
        }
        #[cfg(target_pointer_width = "64")]
        let addend = r.r_addend as u64;
        #[cfg(target_pointer_width = "32")]
        let addend = mem.get::<Addr>(base + r.r_offset as u64)? as u64;
        let info = r.r_info as u64;
        let ty = elf::rel_type(info);
        let value = if ty == elf::RELATIVE {
            base.wrapping_add(addend)
        } else if ty == elf::GLOB_DAT || ty == elf::ABSOLUTE {
            let Some(symtab) = m.d(DT_SYMTAB) else { return err("Agent relocation symbol bounds") };
            let at = symtab + elf::rel_sym(info) as u64 * size_of::<Sym>() as u64;
            if !m.owns(at, size_of::<Sym>() as u64) {
                return err("Agent relocation symbol bounds");
            }
            let symbol: Sym = mem.get(base + at)?;
            if symbol.st_shndx == SHN_UNDEF || !m.owns(symbol.st_value as u64, 1) {
                return err("Undefined agent relocation");
            }
            base.wrapping_add(symbol.st_value as u64).wrapping_add(addend)
        } else {
            return err("Unsupported agent relocation");
        };
        mem.put::<Addr>(base + r.r_offset as u64, &(value as Addr))?;
    }
    Ok(())
}

fn page_size() -> u64 {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}
fn load_agent(pid: i32, mem: &Memory, path: &str) -> R<u64> {
    let image = Image::load(path)?;
    let trace = Trace::new(pid, mem)?;
    let page = page_size();
    let total = (image.span + page - 1) & !(page - 1);
    let base = trace.call(nr::MMAP, [0, total, (libc::PROT_READ | libc::PROT_WRITE) as u64, (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64, u64::MAX, 0])?;
    let result = (|| -> R<u64> {
        for p in image.ph.iter().filter(|p| p.p_type == PT_LOAD && p.p_filesz != 0) {
            mem.write(base + p.p_vaddr as u64, &image.bytes[p.p_offset as usize..(p.p_offset + p.p_filesz) as usize])?;
        }
        relocate(mem, base)?;
        for p in image.ph.iter().filter(|p| p.p_type == PT_LOAD) {
            let prot = (if p.p_flags & PF_R != 0 { libc::PROT_READ } else { 0 })
                | (if p.p_flags & PF_W != 0 { libc::PROT_WRITE } else { 0 })
                | (if p.p_flags & PF_X != 0 { libc::PROT_EXEC } else { 0 });
            let begin = p.p_vaddr as u64 & !(page - 1);
            let end = (p.p_vaddr as u64 + p.p_memsz as u64 + page - 1) & !(page - 1);
            trace.call(nr::MPROTECT, [base + begin, end - begin, prot as u64, 0, 0, 0])?;
        }
        let Some(marker) = image.symbols.get("retroshark_agent_name") else { return err("Agent marker missing") };
        trace.call(nr::PRCTL, [PR_SET_VMA, PR_SET_VMA_ANON_NAME, base, total, base + marker, 0])?;
        Ok(base)
    })();
    if result.is_err() {
        let _ = trace.call(nr::MUNMAP, [base, total, 0, 0, 0, 0]);
    }
    result
}

// ---- import relocations of app modules (REL/RELA, PLT and Android APS2) ----------------------
struct Reloc {
    offset: u64,
    info: u64,
}
fn sleb(b: &[u8], pos: &mut usize) -> R<i64> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    let mut c;
    loop {
        if *pos >= b.len() || shift >= 64 {
            return err("Packed relocation bounds");
        }
        c = b[*pos];
        *pos += 1;
        v |= ((c & 127) as u64) << shift;
        shift += 7;
        if c & 128 == 0 {
            break;
        }
    }
    if shift < 64 && (c & 64) != 0 {
        v |= !0u64 << shift;
    }
    Ok(v as i64)
}
fn add_checked(a: i64, b: i64) -> R<i64> {
    a.checked_add(b).map_or_else(|| err("Packed relocation overflow"), Ok)
}
fn relocations(mem: &Memory, m: &Module) -> R<Vec<Reloc>> {
    let mut out = Vec::new();
    let rs = size_of::<Rel>() as u64;
    let plain = |addr: i64, size: i64, out: &mut Vec<Reloc>| -> R<()> {
        let (Some(begin), Some(bytes)) = (m.d(addr), m.d(size)) else { return Ok(()) };
        if bytes > 8 * 1024 * 1024 || bytes % rs != 0 || (bytes != 0 && !m.owns(begin, bytes)) {
            return err("Relocation cap");
        }
        let mut raw = vec![0u8; bytes as usize];
        if bytes != 0 {
            mem.read(m.base + begin, &mut raw)?;
        }
        for chunk in raw.chunks_exact(rs as usize) {
            let r: Rel = from_bytes(chunk);
            out.push(Reloc { offset: r.r_offset as u64, info: r.r_info as u64 });
        }
        Ok(())
    };
    if let Some(kind) = m.d(DT_PLTREL) {
        if kind != elf::REL_TABLE as u64 {
            return err("Unsupported PLT layout");
        }
    }
    plain(DT_JMPREL, DT_PLTRELSZ, &mut out)?;
    plain(elf::REL_TABLE, elf::REL_SIZE, &mut out)?;
    if let Some(begin) = m.d(elf::ANDROID_REL) {
        let size = m.d(elf::ANDROID_RELSZ).unwrap_or(0);
        if size < 4 || size > 8 * 1024 * 1024 || !m.owns(begin, size) {
            return err("Packed relocation cap");
        }
        let mut b = vec![0u8; size as usize];
        mem.read(m.base + begin, &mut b)?;
        if &b[..4] != b"APS2" {
            return err("Packed relocation format");
        }
        let mut pos = 4usize;
        let count = sleb(&b, &mut pos)?;
        let mut offset = sleb(&b, &mut pos)?;
        let mut addend: i64 = 0;
        if !(0..=262_144).contains(&count) {
            return err("Packed relocation count");
        }
        let mut done = 0i64;
        while done < count {
            let n = sleb(&b, &mut pos)?;
            let flags = sleb(&b, &mut pos)?;
            let (mut delta, mut info, mut group_add) = (0i64, 0i64, 0i64);
            if n <= 0 || n > count - done || !(0..=15).contains(&flags) {
                return err("Packed relocation group");
            }
            if flags & 2 != 0 {
                delta = sleb(&b, &mut pos)?;
            }
            if flags & 1 != 0 {
                info = sleb(&b, &mut pos)?;
            }
            if flags & 12 == 12 {
                group_add = sleb(&b, &mut pos)?;
            }
            if flags & 8 == 0 {
                addend = 0;
            }
            for _ in 0..n {
                let step = if flags & 2 != 0 { delta } else { sleb(&b, &mut pos)? };
                offset = add_checked(offset, step)?;
                if flags & 1 == 0 {
                    info = sleb(&b, &mut pos)?;
                }
                if flags & 8 != 0 {
                    let a = if flags & 4 != 0 { group_add } else { sleb(&b, &mut pos)? };
                    addend = add_checked(addend, a)?;
                }
                if offset < 0 {
                    return err("Packed relocation offset");
                }
                out.push(Reloc { offset: offset as u64, info: info as u64 });
            }
            done += n;
        }
    }
    Ok(out)
}

// ---- speed engine -----------------------------------------------------------------------------
struct Engine {
    pid: i32,
    start: String,
    memory: Memory,
    control: u64,
    original: [u64; DS_HOOKS],
    replacement: [u64; DS_HOOKS],
    wine_replacements: [u64; 4],
    patched: BTreeSet<u64>,
    system_slots: BTreeMap<u64, usize>,
    system: bool,
    sequence: u32,
    mask: u32,
    rng: u32,
    rng_epoch: u32,
    rate: u64,
    changed: u64,
    q_value: u64,
    q_step: u64,
    d_value: u64,
    d_step: u64,
    offset: i64,
    /// Set once construction finished; C++ never runs ~Engine for a throwing constructor.
    armed: bool,
}
const CONFIG_AT: u64 = offset_of!(DsControl, config) as u64;
const ORIGINAL_AT: u64 = offset_of!(DsControl, original) as u64;

impl Engine {
    fn new(pid: i32, t: &str, agent: &str) -> R<Engine> {
        let memory = Memory::new(pid)?;
        target_identity(pid, t)?;
        let ranges = maps(pid)?;
        let mut base = 0u64;
        for m in &ranges {
            if m.name.contains("retroshark-speed-v5") && perm_r(m) && memory.get::<u32>(m.start).ok() == Some(ELF_MAGIC_WORD) {
                base = m.start;
                break;
            }
        }
        if base == 0 {
            if ranges.iter().any(|m| m.name.contains("retroshark-speed-v")) {
                return err("Native speed engine updated: restart the target app once");
            }
            base = load_agent(pid, &memory, agent)?;
        }
        let module = module(&memory, base)?;
        let control = exported(&memory, &module, "retroshark_speed_control")?;
        let c: DsControl = memory.get(control)?;
        if c.magic != DS_MAGIC || c.abi != DS_ABI || c.size as usize != size_of::<DsControl>() {
            return err("Incompatible existing speed agent");
        }
        let mut original = [0u64; DS_HOOKS];
        let mut replacement = [0u64; DS_HOOKS];
        for i in 0..DS_HOOKS {
            match remote_symbol(pid, &memory, HOOK_NAMES[i]) {
                Ok(v) => original[i] = v,
                Err(e) => {
                    if i < DS_TIME_HOOKS {
                        return Err(e);
                    }
                    continue;
                }
            }
            replacement[i] = exported(&memory, &module, HOOK_EXPORTS[i])?;
            if c.original[i] != 0 && c.original[i] != original[i] {
                return err("Existing timer or random hooks are incompatible");
            }
            memory.put(control + ORIGINAL_AT + 8 * i as u64, &original[i])?;
        }
        let wine_replacements = [
            exported(&memory, &module, "retroshark_GetTickCount").unwrap_or(0),
            exported(&memory, &module, "retroshark_GetTickCount64").unwrap_or(0),
            exported(&memory, &module, "retroshark_timeGetTime").unwrap_or(0),
            exported(&memory, &module, "retroshark_QueryPerformanceCounter").unwrap_or(0),
        ];
        let mut e = Engine {
            pid,
            start: t.to_string(),
            memory,
            control,
            original,
            replacement,
            wine_replacements,
            patched: BTreeSet::new(),
            system_slots: BTreeMap::new(),
            system: false,
            sequence: c.config.sequence & !1,
            mask: DS_MONO | DS_BOOT,
            rng: 0,
            rng_epoch: c.config.rng_epoch,
            rate: DS_ONE,
            changed: mono()?,
            q_value: 0,
            q_step: 0,
            d_value: 0,
            d_step: 0,
            offset: c.config.offset,
            armed: false,
        };
        e.set(1.0, e.mask)?;
        e.refresh()?;
        if e.patched.is_empty() {
            return err("This target has no supported native timer or random-number imports");
        }
        e.armed = true;
        Ok(e)
    }
    fn set(&mut self, speed: f64, timers: u32) -> R<()> {
        if !speed.is_finite() || speed < 0.1 || speed > DS_MAX_SPEED || timers == 0 || (timers & !DS_TIMERS) != 0 {
            return err("Use speed 0.1-1000 and at least one supported timer");
        }
        let next = (speed * DS_ONE as f64).round() as u64;
        if next != self.rate || timers != self.mask {
            self.changed = mono()?;
        }
        self.rate = next;
        self.mask = timers;
        self.ping()
    }
    fn ping(&mut self) -> R<()> {
        target_identity(self.pid, &self.start)?;
        let odd = self.sequence + 1;
        self.memory.put(self.control + CONFIG_AT, &odd)?;
        let c = DsConfig {
            sequence: self.sequence + 2,
            mask: self.mask,
            rate: self.rate,
            changed: self.changed,
            expires: mono()? + 5_000_000_000,
            offset: self.offset,
            rng: self.rng,
            rng_epoch: self.rng_epoch,
            q_value: self.q_value,
            q_step: self.q_step,
            d_value: self.d_value,
            d_step: self.d_step,
        };
        self.memory.write(self.control + CONFIG_AT + 4, &bytes_of(&c)[4..])?;
        self.memory.put(self.control + CONFIG_AT, &c.sequence)?;
        self.sequence = c.sequence;
        Ok(())
    }
    fn refresh(&mut self) -> R<()> {
        target_identity(self.pid, &self.start)?;
        for map in maps(self.pid)? {
            let app = map.name.starts_with("/data/");
            let lib = self.system
                && (map.name.starts_with("/system/") || map.name.starts_with("/apex/") || map.name.starts_with("/vendor/"))
                && !map.name.contains("/libc.so")
                && !map.name.contains("/libdl.so")
                && !map.name.contains("/linker");
            if !perm_r(&map) || (!app && !lib) {
                continue;
            }
            // Any failure skips this mapping, like the C++ try/catch.
            let _ = self.patch_module(&map, app);
        }
        Ok(())
    }
    fn patch_module(&mut self, map: &Map, app: bool) -> R<()> {
        if self.memory.get::<u32>(map.start)? != ELF_MAGIC_WORD {
            return Ok(());
        }
        let m = module(&self.memory, map.start)?;
        for r in relocations(&self.memory, &m)? {
            let ty = elf::rel_type(r.info);
            if ty != elf::JUMP_SLOT && ty != elf::GLOB_DAT {
                continue;
            }
            if r.offset & (size_of::<Addr>() as u64 - 1) != 0 || !m.owns(r.offset, size_of::<Addr>() as u64) {
                continue;
            }
            let name = symbol_name(&self.memory, &m, elf::rel_sym(r.info), None);
            let wine_idx = match name.as_str() {
                "GetTickCount" => Some(0),
                "GetTickCount64" => Some(1),
                "timeGetTime" => Some(2),
                "QueryPerformanceCounter" => Some(3),
                _ => None,
            };
            if let Some(wi) = wine_idx {
                let rep = self.wine_replacements[wi];
                if rep == 0 { continue; }
                let at = m.base + r.offset;
                let current = self.memory.get::<Addr>(at)? as u64;
                if current == rep { self.patched.insert(at); continue; }
                if current == 0 { continue; }
                self.memory.put::<Addr>(at, &(rep as Addr))?;
                if self.memory.get::<Addr>(at)? as u64 != rep { return err("Wine hook readback failed"); }
                self.patched.insert(at);
                continue;
            }
            let vdso_alias = match name.as_str() {
                "__vdso_clock_gettime" | "__kernel_clock_gettime" => Some(0usize),
                "__vdso_gettimeofday" => Some(1usize),
                _ => None,
            };
            let Some(index) = vdso_alias.or_else(|| (0..DS_HOOKS).find(|&h| self.original[h] != 0 && name == HOOK_NAMES[h])) else { continue };
            let at = m.base + r.offset;
            let current = self.memory.get::<Addr>(at)? as u64;
            if current == self.replacement[index] {
                self.patched.insert(at);
                continue;
            }
            if vdso_alias.is_none() && current != self.original[index] {
                continue;
            }
            self.memory.put::<Addr>(at, &(self.replacement[index] as Addr))?;
            if self.memory.get::<Addr>(at)? as u64 != self.replacement[index] {
                return err("Hook readback failed");
            }
            self.patched.insert(at);
            if !app {
                self.system_slots.insert(at, index);
            }
        }
        Ok(())
    }
    /// SR-07: cumulative virtual-time offset, ±10 years per jump; persists after the lease.
    fn jump(&mut self, seconds: f64) -> R<()> {
        if !seconds.is_finite() || seconds.abs() > 315_576_000.0 {
            return err("Jump up to 10 years at a time");
        }
        let delta = (seconds * 1e9).round() as i64;
        let Some(next) = self.offset.checked_add(delta) else { return err("Time offset limit") };
        self.offset = next;
        self.ping()
    }
    /// SR-08: integer functions return qv + qs*n, drand48 returns dv + ds*n; mask 0 restores libc.
    fn randomize(&mut self, m: u32, qv: i64, qs: i64, dv: f64, ds: f64) -> R<()> {
        if m & !(DS_RNG_QWORD | DS_RNG_DOUBLE) != 0 {
            return err("Invalid unrandomizer mask");
        }
        if m & DS_RNG_DOUBLE != 0 && (!dv.is_finite() || !ds.is_finite()) {
            return err("Double value and step must be finite");
        }
        self.rng = m;
        self.q_value = qv as u64;
        self.q_step = qs as u64;
        self.d_value = dv.to_bits();
        self.d_step = ds.to_bits();
        self.rng_epoch = self.rng_epoch.wrapping_add(1);
        self.ping()
    }
    /// SR-05: optionally hook the target's own system libraries; off restores their slots.
    fn scope(&mut self, all: bool) -> R<()> {
        if all == self.system {
            return Ok(());
        }
        self.system = all;
        if !all {
            for (&at, &index) in &self.system_slots {
                if self.memory.get::<Addr>(at).ok().map(|v| v as u64) == Some(self.replacement[index]) {
                    let _ = self.memory.put::<Addr>(at, &(self.original[index] as Addr));
                }
                self.patched.remove(&at);
            }
            self.system_slots.clear();
        }
        self.refresh()
    }
    fn status(&self) -> R<()> {
        let c: DsControl = self.memory.get(self.control)?;
        let rng_calls: u64 = c.calls[DS_TIME_HOOKS..].iter().fold(0u64, |a, v| a.wrapping_add(*v));
        out(&format!(
            "OK {:.6} {} {} {} {} {} {} {} {}",
            self.rate as f64 / DS_ONE as f64,
            self.mask,
            self.patched.len(),
            c.calls[0],
            c.calls[1],
            c.calls[2],
            self.offset,
            self.rng,
            rng_calls
        ));
        Ok(())
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        if self.armed {
            self.rng = 0;
            let mask = self.mask;
            let _ = self.set(1.0, mask);
            let _ = self.scope(false);
        }
    }
}

fn out(line: &str) {
    let mut s = std::io::stdout().lock();
    let _ = writeln!(s, "{line}");
    let _ = s.flush();
}

// ---- self-test fixture ------------------------------------------------------------------------
fn fixture() -> R<()> {
    let me = std::process::id() as i32;
    out(&format!("READY {} {}", me, token(me)?));
    unsafe {
        let mut prev = Timespec::default();
        let mut raw_prev = Timespec::default();
        let mut wall_prev = Timeval::default();
        clock_gettime(CLOCK_MONOTONIC, &mut prev);
        libc::syscall(libc::SYS_clock_gettime, CLOCK_MONOTONIC as c_long, &mut raw_prev as *mut Timespec);
        gettimeofday(&mut wall_prev, std::ptr::null_mut());
        loop {
            libc::usleep(100_000);
            let (mut now, mut cpu, mut raw, mut wall) = (Timespec::default(), Timespec::default(), Timespec::default(), Timeval::default());
            clock_gettime(CLOCK_MONOTONIC, &mut now);
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut cpu);
            libc::syscall(libc::SYS_clock_gettime, CLOCK_MONOTONIC as c_long, &mut raw as *mut Timespec);
            gettimeofday(&mut wall, std::ptr::null_mut());
            time(std::ptr::null_mut());
            let delta = (now.tv_sec - prev.tv_sec) as f64 + (now.tv_nsec - prev.tv_nsec) as f64 / 1e9;
            let real = (raw.tv_sec - raw_prev.tv_sec) as f64 + (raw.tv_nsec - raw_prev.tv_nsec) as f64 / 1e9;
            let wall_delta = (wall.tv_sec - wall_prev.tv_sec) as f64 + (wall.tv_usec - wall_prev.tv_usec) as f64 / 1e6;
            prev = now;
            raw_prev = raw;
            wall_prev = wall;
            out(&format!("TICK {:.9} {:.9} {:.9} {} {} {:.6}", delta, real, wall_delta, cpu.tv_sec as i64, rand(), drand48()));
        }
    }
}

struct Fixture {
    child: Child,
    fd: c_int,
    pending: Vec<u8>,
}
impl Fixture {
    fn start() -> R<Fixture> {
        Self::start_command("fixture")
    }
    fn start_command(command: &str) -> R<Fixture> {
        let child = match Command::new("/proc/self/exe").arg(command).stdout(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => return Err(with_errno("Fixture fork", e.raw_os_error().unwrap_or(0))),
        };
        let fd = child.stdout.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1);
        let mut f = Fixture { child, fd, pending: Vec::new() };
        f.line()?;
        Ok(f)
    }
    fn pid(&self) -> i32 {
        self.child.id() as i32
    }
    fn line(&mut self) -> R<String> {
        let until = mono()? + 3_000_000_000;
        loop {
            if let Some(n) = self.pending.iter().position(|&b| b == b'\n') {
                let s = String::from_utf8_lossy(&self.pending[..n]).into_owned();
                self.pending.drain(..=n);
                return Ok(s);
            }
            if mono()? > until {
                return err("Fixture response timed out");
            }
            let mut p = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut p, 1, 100) } > 0 {
                let mut b = [0u8; 4096];
                let n = unsafe { libc::read(self.fd, b.as_mut_ptr() as *mut c_void, b.len()) };
                if n <= 0 {
                    return err("Fixture exited");
                }
                self.pending.extend_from_slice(&b[..n as usize]);
            }
        }
    }
    /// Parses "TICK virtual raw wall cpu [rand drand]".
    fn tick(l: &str) -> Option<(f64, f64, f64, i64, Option<(i64, f64)>)> {
        let mut it = l.split_whitespace();
        if it.next()? != "TICK" {
            return None;
        }
        let a = it.next()?.parse().ok()?;
        let b = it.next()?.parse().ok()?;
        let c = it.next()?.parse().ok()?;
        let cpu = it.next()?.parse().ok()?;
        let rng = match (it.next().and_then(|v| v.parse().ok()), it.next().and_then(|v| v.parse().ok())) {
            (Some(r), Some(d)) => Some((r, d)),
            _ => None,
        };
        Some((a, b, c, cpu, rng))
    }
    fn check(&mut self, expected: f64, wall_expected: f64, label: &str) -> R<()> {
        let (mut total, mut wall_total) = (0.0, 0.0);
        for i in 0..9 {
            let l = self.line()?;
            let Some((v, r, w, cpu, _)) = Self::tick(&l) else { return err("Invalid fixture timer output") };
            if v < 0.0 || r <= 0.0 || cpu > 2 {
                return err("Invalid fixture timer output");
            }
            if i >= 3 {
                total += v / r;
                wall_total += w / r;
            }
        }
        let (ratio, wall) = (total / 6.0, wall_total / 6.0);
        out(&format!("TEST {label} mono={ratio:.3} wall={wall:.3}"));
        if (ratio - expected).abs() > 0.12 || (wall - wall_expected).abs() > 0.12 {
            return err(format!("Timer ratio failed: {label}"));
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn selftest(agent: &str) -> R<()> {
    let mut f = Fixture::start()?;
    let t = token(f.pid())?;
    {
        let memory = Memory::new(f.pid())?;
        let trace = Trace::new(f.pid(), &memory)?;
        let rejected = match trace.call(nr::MPROTECT, [1, 4096, libc::PROT_READ as u64, 0, 0, 0]) {
            Ok(_) => false,
            Err(e) => e.errno == libc::EINVAL,
        };
        if !rejected {
            return err("Remote syscall error was not propagated");
        }
        out("TEST remote-syscall-error PASS");
    }
    {
        let mut e = Engine::new(f.pid(), &t, agent)?;
        e.status()?;
        let mb = DS_MONO | DS_BOOT;
        f.check(1.0, 1.0, "baseline")?;
        e.set(2.0, mb)?;
        f.check(2.0, 1.0, "double")?;
        e.set(0.5, mb)?;
        f.check(0.5, 1.0, "half")?;
        e.set(1.0, mb)?;
        f.check(1.0, 1.0, "reset")?;
        for speed in [5.0, 10.0, 100.0, 1000.0] {
            e.set(speed, mb)?;
            f.check(speed, 1.0, &format!("preset-{}", speed as i32))?;
        }
        e.set(1.0, mb)?;
        f.check(1.0, 1.0, "high-rate-reset")?;
        e.set(2.0, DS_REAL)?;
        f.check(1.0, 2.0, "wall-only")?;
        e.set(2.0, mb)?;
        let deadline = mono()? + 5_500_000_000;
        while mono()? < deadline {
            f.line()?;
        }
        f.check(1.0, 1.0, "lease-expired")?;
        e.set(2.0, mb)?;
        f.check(2.0, 1.0, "lease-recovered")?;
        let odd = e.sequence + 1;
        e.memory.put(e.control + CONFIG_AT, &odd)?;
        f.check(1.0, 1.0, "interrupted-config-write")?;
        e.set(1.0, mb)?;
        {
            e.randomize(DS_RNG_QWORD | DS_RNG_DOUBLE, 100, 1, 0.25, 0.0)?;
            let (mut previous, mut seen) = (-1i64, 0);
            for i in 0..6 {
                let l = f.line()?;
                let Some((_, _, _, _, Some((r, d)))) = Fixture::tick(&l) else { return err("Invalid fixture random output") };
                if i < 2 {
                    continue;
                }
                if r < 100 || (d - 0.25).abs() > 1e-9 || (previous >= 0 && r != previous + 1) {
                    return err("Unrandomizer sequence failed");
                }
                previous = r;
                seen += 1;
            }
            out(&format!("TEST unrandomizer value=100 step=1 double=0.25 PASS ({seen} calls)"));
            e.randomize(0, 0, 0, 0.0, 0.0)?;
            let mut fixed = 0;
            for i in 0..6 {
                let l = f.line()?;
                if let Some((_, _, _, _, Some((_, d)))) = Fixture::tick(&l) {
                    if i >= 2 && (d - 0.25).abs() < 1e-9 {
                        fixed += 1;
                    }
                }
            }
            if fixed > 2 {
                return err("Unrandomizer did not restore real functions");
            }
            out("TEST unrandomizer-off PASS");
            e.jump(3600.0)?;
            let mut jumped = false;
            for _ in 0..6 {
                if jumped {
                    break;
                }
                let l = f.line()?;
                if let Some((v, _, _, _, _)) = Fixture::tick(&l) {
                    if v > 3599.0 && v < 3602.0 {
                        jumped = true;
                    }
                }
            }
            if !jumped {
                return err("Time jump not observed");
            }
            f.check(1.0, 1.0, "after-time-jump")?;
            out("TEST time-jump 3600s PASS");
            if e.jump(1e12).is_ok() {
                return err("Oversized time jump accepted");
            }
        }
        let mut rejected = 0;
        for speed in [0.0, 1001.0, f64::NAN, f64::INFINITY] {
            if e.set(speed, 3).is_err() {
                rejected += 1;
            }
        }
        if e.set(1.0, 0).is_err() {
            rejected += 1;
        }
        if rejected != 5 {
            return err("Invalid rates or masks accepted");
        }
        e.status()?;
    }
    f.check(1.0, 1.0, "destructor-reset")?;
    {
        let _reused = Engine::new(f.pid(), &t, agent)?;
        f.check(1.0, 1.0, "agent-reused")?;
    }
    let stale = matches!(target_identity(f.pid(), "0"), Err(e) if e.msg.starts_with("STALE_TARGET:"));
    if !stale {
        return err("Stale identity accepted");
    }
    out("PASS speed selftest");
    Ok(())
}

// ---- session ----------------------------------------------------------------------------------
// Separate from the original selftest to preserve its protocol and timing checks.
fn fixture_contended() -> R<()> {
    use std::sync::{Arc, atomic::AtomicU64};
    let calls = Arc::new([const { AtomicU64::new(0) }; 4]);
    let failures = Arc::new(AtomicU64::new(0));
    for worker in 0..4 {
        let calls = Arc::clone(&calls);
        let failures = Arc::clone(&failures);
        std::thread::spawn(move || {
            let mut previous = 0i128;
            loop {
                for _ in 0..4096 {
                    let mut now = Timespec::default();
                    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut now) };
                    let ns = now.tv_sec as i128 * 1_000_000_000 + now.tv_nsec as i128;
                    if rc != 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 || ns < previous {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                    previous = ns;
                }
                calls[worker].fetch_add(4096, Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
    }
    let me = std::process::id() as i32;
    out(&format!("READY {} {}", me, token(me)?));
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        out(&format!("STRESS {} {} {} {} {}",
            calls[0].load(Ordering::Relaxed), calls[1].load(Ordering::Relaxed),
            calls[2].load(Ordering::Relaxed), calls[3].load(Ordering::Relaxed),
            failures.load(Ordering::Relaxed)));
    }
}

fn selftest_contention(agent: &str) -> R<()> {
    let mut f = Fixture::start_command("fixture-contended")?;
    let t = token(f.pid())?;
    let mut e = Engine::new(f.pid(), &t, agent)?;
    let mut previous = [0u64; 4];
    for speed in [1.0, 2.0, 0.5, 1000.0, 1.0] {
        e.set(speed, DS_MONO | DS_BOOT)?;
        let mut current = previous;
        for _ in 0..8 {
            let line = f.line()?;
            let mut parts = line.split_whitespace();
            if parts.next() != Some("STRESS") { return err("Invalid contention fixture output"); }
            let values = parts.map(str::parse::<u64>).collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error { msg: "Invalid contention counters".into(), errno: 0 })?;
            if values.len() != 5 || values[4] != 0 { return err("Concurrent timer calls failed or moved backwards"); }
            current.copy_from_slice(&values[..4]);
        }
        if current.iter().zip(previous).any(|(now, old)| *now <= old) {
            return err("A contention worker stopped making progress");
        }
        previous = current;
        out(&format!("TEST contention rate={speed} workers=4 calls={} PASS", current.iter().sum::<u64>()));
    }
    let c: DsControl = e.memory.get(e.control)?;
    if c.calls[0] < 1000 { return err("Contention test did not reach injected clock hook"); }
    out(&format!("TEST contention injected-clock-calls={} PASS", c.calls[0]));
    drop(e);
    out("PASS speed contention selftest");
    Ok(())
}

static ENDING: AtomicBool = AtomicBool::new(false);
extern "C" fn ended(_: c_int) {
    ENDING.store(true, Ordering::SeqCst);
}

fn session(pid: i32, t: &str, agent: &str, owner: i32, owner_token: &str) -> R<()> {
    target_identity(pid, t)?;
    let uid = uid_of(pid);
    if uid < 0 {
        return err("Cannot inspect target process credentials");
    }
    if uid < 10000 || pid == owner {
        return err("Speed control supports app processes, not system services or RetroShark itself");
    }
    identity(owner, owner_token)?;
    let lock = format!("/data/local/tmp/retroshark-speed-{pid}-{t}.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&lock);
    let Ok(lock_file) = lock_file else { return err("Another speed session owns this target") };
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return err("Another speed session owns this target");
    }
    let mut e = Engine::new(pid, t, agent)?;
    out(&format!("READY {} {}", std::process::id(), e.patched.len()));
    let mut input = String::new();
    let mut refreshed = mono()?;
    let stdin = std::io::stdin();
    let fd = stdin.as_raw_fd();
    while !ENDING.load(Ordering::SeqCst) {
        identity(owner, owner_token)?;
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let result = unsafe { libc::poll(&mut p, 1, 500) };
        if result < 0 && errno() != libc::EINTR {
            return fail("Read speed commands");
        }
        if result > 0 && (p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
        if result > 0 && (p.revents & libc::POLLIN) != 0 {
            let mut buffer = [0u8; 256];
            let n = unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut c_void, buffer.len()) };
            if n <= 0 {
                break;
            }
            input.push_str(&String::from_utf8_lossy(&buffer[..n as usize]));
            if input.len() > 1024 {
                return err("Speed command cap");
            }
            while let Some(end) = input.find('\n') {
                let line: String = input[..end].to_string();
                input.drain(..=end);
                if line == "QUIT" || line == "RESET" {
                    e.rng = 0;
                    let mask = e.mask;
                    e.set(1.0, mask)?;
                    e.status()?;
                    if line == "QUIT" {
                        return Ok(());
                    }
                } else if line == "PING" || line == "STATUS" {
                    e.ping()?;
                    e.status()?;
                } else if let Some(rest) = line.strip_prefix("JUMP ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    let Some(seconds) = (parts.len() == 1).then(|| parts[0].parse::<f64>().ok()).flatten() else {
                        return err("Invalid time jump command");
                    };
                    e.jump(seconds)?;
                    e.status()?;
                } else if line == "SCOPE 1" || line == "SCOPE 0" {
                    e.scope(line == "SCOPE 1")?;
                    e.status()?;
                } else if let Some(rest) = line.strip_prefix("RNG ") {
                    let p: Vec<&str> = rest.split_whitespace().collect();
                    let bad = || err::<()>("Invalid unrandomizer command");
                    let Some(m) = p.first().and_then(|v| v.parse::<u32>().ok()) else { return bad() };
                    let (mut qv, mut qs, mut dv, mut ds) = (0i64, 0i64, 0f64, 0f64);
                    if m != 0 {
                        if p.len() != 5 {
                            return bad();
                        }
                        let (Ok(a), Ok(b), Ok(c), Ok(d)) = (p[1].parse(), p[2].parse(), p[3].parse(), p[4].parse()) else { return bad() };
                        (qv, qs, dv, ds) = (a, b, c, d);
                    } else if p.len() != 1 {
                        return bad();
                    }
                    e.randomize(m, qv, qs, dv, ds)?;
                    e.refresh()?;
                    e.status()?;
                } else {
                    let p: Vec<&str> = line.split_whitespace().collect();
                    let parsed = if p.len() == 3 && p[0] == "SET" { p[1].parse::<f64>().ok().zip(p[2].parse::<u32>().ok()) } else { None };
                    let Some((speed, mask)) = parsed else { return err("Invalid speed command") };
                    e.set(speed, mask)?;
                    e.refresh()?;
                    e.status()?;
                }
            }
        }
        if mono()? - refreshed > 2_000_000_000 {
            e.refresh()?;
            refreshed = mono()?;
        }
    }
    drop(lock_file);
    Ok(())
}

/// SR-03 gg.allocatePage: one anonymous page in an app process. Prints "PAGE <decimal>".
fn allocate_region(pid: i32, t: &str, gg: u32, hint: u64, requested: usize) -> R<()> {
    target_identity(pid, t)?;
    if uid_of(pid) < 10000 {
        return err("App processes only");
    }
    if gg & !7 != 0 {
        return err("Invalid page protection");
    }
    let prot = (if gg & 2 != 0 { libc::PROT_READ } else { 0 }) | (if gg & 1 != 0 { libc::PROT_WRITE } else { 0 }) | (if gg & 4 != 0 { libc::PROT_EXEC } else { 0 });
    let mem = Memory::new(pid)?;
    let page = page_size();
    if requested == 0 || requested > 64 * 1024 * 1024 { return err("Remote allocation size must be 1 byte to 64 MiB"); }
    let length = requested.checked_add(page as usize - 1).ok_or_else(||Error{msg:"Remote allocation size overflow".into(),errno:0})? & !(page as usize - 1);
    let hint = hint & !(page - 1);
    let base = {let trace=Trace::new(pid,&mem)?;let base=trace.call(nr::MMAP,[hint,length as u64,prot as u64,(libc::MAP_PRIVATE|libc::MAP_ANONYMOUS) as u64,u64::MAX,0])?;
        if hint!=0&&base.abs_diff(hint)>i32::MAX as u64{let _=trace.call(nr::MUNMAP,[base,length as u64,0,0,0,0]);return err("Could not allocate within 2 GiB of the requested address");}base};
    target_identity(pid, t)?;
    out(&format!("PAGE {base} {length}"));
    Ok(())
}

fn allocate_page(pid:i32,t:&str,gg:u32,hint:u64)->R<()>{allocate_region(pid,t,gg,hint,page_size() as usize)}

fn deallocate_region(pid:i32,t:&str,address:u64,requested:usize)->R<()>{
    target_identity(pid,t)?;if uid_of(pid)<10000{return err("App processes only");}
    let page=page_size();if address==0||address%page!=0||requested==0||requested>64*1024*1024{return err("Invalid remote allocation range");}
    let length=requested.checked_add(page as usize-1).ok_or_else(||Error{msg:"Remote allocation size overflow".into(),errno:0})?&!(page as usize-1);
    let mem=Memory::new(pid)?;let result={let trace=Trace::new(pid,&mem)?;trace.call(nr::MUNMAP,[address,length as u64,0,0,0,0])?};
    if result!=0{return err("Remote munmap returned an unexpected result");}target_identity(pid,t)?;out("FREED");Ok(())
}

// ---- entry point ------------------------------------------------------------------------------
fn int(s: &str) -> R<i32> {
    s.trim().parse().or_else(|_| err("Invalid speed engine command"))
}
#[cfg(target_arch = "aarch64")]
fn exec_helper(helper: &str, args: &[&str], what: &str) -> R<()> {
    let e = Command::new(helper).args(args).exec();
    Err(with_errno(what, e.raw_os_error().unwrap_or(0)))
}

fn run(argv: &[String]) -> R<()> {
    let a: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    match (a.len(), a.get(1).copied()) {
        (3, Some("selftest")) => selftest(a[2]),
        (3, Some("selftest-contention")) => selftest_contention(a[2]),
        (2, Some("fixture")) => fixture(),
        (2, Some("fixture-contended")) => fixture_contended(),
        (9, Some("session")) => {
            let pid = int(a[2])?;
            target_identity(pid, a[3])?;
            identity(int(a[5])?, a[6])?;
            let mem = Memory::new(pid)?;
            let arch = target_arch(pid, &mem)?;
            #[cfg(target_arch = "aarch64")]
            if arch == Arch::Arm {
                return exec_helper(a[7], &["session", a[2], a[3], a[8], a[5], a[6]], "Start ARM32 speed helper");
            }
            #[cfg(target_arch = "arm")]
            if arch != Arch::Arm {
                return err("Use the ARM64 speed helper for this target");
            }
            drop(mem);
            session(pid, a[3], a[4], int(a[5])?, a[6])
        }
        (7, Some("session")) => session(int(a[2])?, a[3], a[4], int(a[5])?, a[6]),
        (7, Some("allocate")) => {
            let pid = int(a[2])?;
            target_identity(pid, a[3])?;
            let mem = Memory::new(pid)?;
            let arch = target_arch(pid, &mem)?;
            #[cfg(target_arch = "aarch64")]
            if arch == Arch::Arm {
                return exec_helper(a[6], &["allocate", a[2], a[3], a[4], a[5], "-"], "Start ARM32 speed helper");
            }
            #[cfg(target_arch = "arm")]
            if arch != Arch::Arm {
                return err("Use the ARM64 speed helper for this target");
            }
            drop(mem);
            let gg: u32 = a[4].trim().parse().or_else(|_| err("Invalid speed engine command"))?;
            let hint: u64 = a[5].trim().parse().or_else(|_| err("Invalid speed engine command"))?;
            allocate_page(pid, a[3], gg, hint)
        }
        (8, Some("allocate-bytes")) => {
            let pid=int(a[2])?;target_identity(pid,a[3])?;let mem=Memory::new(pid)?;let arch=target_arch(pid,&mem)?;
            #[cfg(target_arch="aarch64")]
            if arch==Arch::Arm{return exec_helper(a[7],&["allocate-bytes",a[2],a[3],a[4],a[5],a[6],"-"],"Start ARM32 allocation helper");}
            #[cfg(target_arch="arm")]
            if arch!=Arch::Arm{return err("Use the ARM64 speed helper for this target");}
            drop(mem);let prot:u32=a[4].parse().or_else(|_|err("Invalid protection"))?;let hint:u64=a[5].parse().or_else(|_|err("Invalid address hint"))?;let size:usize=a[6].parse().or_else(|_|err("Invalid allocation size"))?;
            allocate_region(pid,a[3],prot,hint,size)
        }
        (7, Some("deallocate")) => {
            let pid=int(a[2])?;target_identity(pid,a[3])?;let mem=Memory::new(pid)?;let arch=target_arch(pid,&mem)?;
            #[cfg(target_arch="aarch64")]
            if arch==Arch::Arm{return exec_helper(a[6],&["deallocate",a[2],a[3],a[4],a[5],"-"],"Start ARM32 deallocation helper");}
            #[cfg(target_arch="arm")]
            if arch!=Arch::Arm{return err("Use the ARM64 speed helper for this target");}
            drop(mem);let address:u64=a[4].parse().or_else(|_|err("Invalid allocation address"))?;let size:usize=a[5].parse().or_else(|_|err("Invalid allocation size"))?;
            deallocate_region(pid,a[3],address,size)
        }
        (5, Some("probe")) => {
            let pid = int(a[2])?;
            target_identity(pid, a[3])?;
            if uid_of(pid) < 10000 {
                return err("App processes only");
            }
            let e = Engine::new(pid, a[3], a[4])?;
            e.status()
        }
        _ => err("Invalid speed engine command"),
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGTERM, ended as extern "C" fn(c_int) as libc::sighandler_t);
        libc::signal(libc::SIGINT, ended as extern "C" fn(c_int) as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let argv: Vec<String> = std::env::args().collect();
    if let Err(e) = run(&argv) {
        let _ = writeln!(std::io::stderr(), "{e}");
        std::process::exit(1);
    }
}
