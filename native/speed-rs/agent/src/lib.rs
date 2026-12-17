//! RetroShark speed agent (Rust port of native/speed/agent.c, agent v5 / ABI 4).
//!
//! Freestanding: no libc, no allocation, no threads, no constructors and no imported symbols.
//! The controller maps it into the target with mmap, applies its internal relocations and
//! writes the real libc pointers into `retroshark_speed_control.original`.
#![no_std]
#![allow(non_upper_case_globals, clippy::missing_safety_doc)]

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_long, c_void};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};

// ---- protocol.h -------------------------------------------------------------------------------
const DS_MAGIC: u64 = 0x4453_5350_4545_4431;
const DS_ABI: u32 = 4;
const DS_MAX_SPEED: u64 = 1000;
const DS_ONE: u64 = 1 << 32;
const DS_MONO: u32 = 1;
const DS_BOOT: u32 = 2;
const DS_REAL: u32 = 4;
const DS_RAW: u32 = 8;
const DS_COARSE: u32 = 16;
const DS_TIMERS: u32 = 31;
const DS_RNG_QWORD: u32 = 1;
const DS_RNG_DOUBLE: u32 = 2;
const DS_HOOKS: usize = 10;

#[repr(C)]
pub struct DsConfig {
    sequence: AtomicU32,
    mask: AtomicU32,
    rate: AtomicU64,
    changed: AtomicU64,
    expires: AtomicU64,
    offset: AtomicU64, // int64_t in C; stored as raw bits
    rng: AtomicU32,
    rng_epoch: AtomicU32,
    q_value: AtomicU64,
    q_step: AtomicU64,
    d_value: AtomicU64,
    d_step: AtomicU64,
}

#[repr(C)]
pub struct DsControl {
    magic: u64,
    abi: u32,
    size: u32,
    original: [AtomicU64; DS_HOOKS],
    config: DsConfig,
    calls: [AtomicU64; DS_HOOKS],
    q_counter: AtomicU64,
    d_counter: AtomicU64,
    rng_seen: AtomicU32,
    reserved: u32,
}
const _: () = assert!(core::mem::size_of::<DsControl>() == 280);

const Z: AtomicU64 = AtomicU64::new(0);

#[no_mangle]
pub static retroshark_speed_control: DsControl = DsControl {
    magic: DS_MAGIC,
    abi: DS_ABI,
    size: core::mem::size_of::<DsControl>() as u32,
    original: [Z; DS_HOOKS],
    config: DsConfig {
        sequence: AtomicU32::new(0),
        mask: AtomicU32::new(DS_MONO | DS_BOOT),
        rate: AtomicU64::new(DS_ONE),
        changed: AtomicU64::new(0),
        expires: AtomicU64::new(0),
        offset: AtomicU64::new(0),
        rng: AtomicU32::new(0),
        rng_epoch: AtomicU32::new(0),
        q_value: AtomicU64::new(0),
        q_step: AtomicU64::new(0),
        d_value: AtomicU64::new(0),
        d_step: AtomicU64::new(0),
    },
    calls: [Z; DS_HOOKS],
    q_counter: AtomicU64::new(0),
    d_counter: AtomicU64::new(0),
    rng_seen: AtomicU32::new(0),
    reserved: 0,
};

/// Version marker; the controller names the anonymous mapping after it.
#[no_mangle]
pub static retroshark_agent_name: [u8; 20] = *b"retroshark-speed-v5\0";

// ---- libc ABI types (bionic: time_t and tv_* are `long`, 32-bit on ARM32) -------------------
#[repr(C)]
pub struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}
#[repr(C)]
pub struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}
type Clock = unsafe extern "C" fn(c_int, *mut Timespec) -> c_int;
type Gtod = unsafe extern "C" fn(*mut Timeval, *mut c_void) -> c_int;
type Time = unsafe extern "C" fn(*mut c_long) -> c_long;
type IntFn = unsafe extern "C" fn() -> c_int;
type LongFn = unsafe extern "C" fn() -> c_long;
type DoubleFn = unsafe extern "C" fn() -> f64;
type U32Fn = unsafe extern "C" fn() -> u32;
type UniformFn = unsafe extern "C" fn(u32) -> u32;

const CLOCK_REALTIME: c_int = 0;
const CLOCK_MONOTONIC: c_int = 1;
const CLOCK_MONOTONIC_RAW: c_int = 4;
const CLOCK_REALTIME_COARSE: c_int = 5;
const CLOCK_MONOTONIC_COARSE: c_int = 6;
const CLOCK_BOOTTIME: c_int = 7;
const NS: u64 = 1_000_000_000;

#[inline(always)]
fn ctl() -> &'static DsControl {
    &retroshark_speed_control
}
#[inline(always)]
fn original(i: usize) -> usize {
    ctl().original[i].load(Relaxed) as usize
}
/// Reinterprets a stored libc address as a function pointer of type `F` (None if unset).
#[inline(always)]
unsafe fn func<F: Copy>(i: usize) -> Option<F> {
    let p = original(i);
    if p == 0 {
        None
    } else {
        Some(core::mem::transmute_copy::<usize, F>(&p))
    }
}

// ---- timelines ----------------------------------------------------------------------------------
struct TimelineState {
    initialized: bool,
    anchor_real: u64,
    anchor_virtual: u64,
    rate: u64,
    offset: i64,
}
struct Timeline {
    state: UnsafeCell<TimelineState>,
    last: AtomicU64,
}
const EMPTY: Timeline = Timeline {
    state: UnsafeCell::new(TimelineState {
    initialized: false,
    anchor_real: 0,
    anchor_virtual: 0,
    rate: 0,
    offset: 0,
    }),
    last: AtomicU64::new(0),
};
struct Lines(UnsafeCell<[Timeline; 7]>);
unsafe impl Sync for Lines {}
static LINES: Lines = Lines(UnsafeCell::new([EMPTY; 7]));
static LOCK: AtomicU32 = AtomicU32::new(0);

fn acquire() -> bool {
    for _ in 0..64 {
        if LOCK.swap(1, Acquire) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}
fn release() {
    LOCK.store(0, Release);
}
#[inline(always)]
fn ns(t: &Timespec) -> u64 {
    if t.tv_sec < 0 {
        0
    } else {
        (t.tv_sec as u64).wrapping_mul(NS).wrapping_add(t.tv_nsec as u64)
    }
}
fn slot(id: c_int) -> Option<(usize, u32)> {
    Some(match id {
        CLOCK_MONOTONIC => (0, DS_MONO),
        CLOCK_BOOTTIME => (1, DS_BOOT),
        CLOCK_REALTIME => (2, DS_REAL),
        CLOCK_MONOTONIC_RAW => (3, DS_RAW),
        CLOCK_MONOTONIC_COARSE => (4, DS_COARSE),
        CLOCK_REALTIME_COARSE => (5, DS_REAL),
        _ => return None,
    })
}

/// scale.h: exact floor(delta * Q32_rate / 2^32) added to origin, saturating at i64::MAX.
fn ds_scale(origin: u64, delta: u64, rate: u64) -> u64 {
    let cap = i64::MAX as u64;
    if origin >= cap {
        return cap;
    }
    let mut remaining = cap - origin;
    let high = (delta >> 32).wrapping_mul(rate >> 32);
    if high > (remaining >> 32) {
        return cap;
    }
    let parts = [
        high << 32,
        (delta >> 32).wrapping_mul(rate as u32 as u64),
        (delta as u32 as u64).wrapping_mul(rate >> 32),
        ((delta as u32 as u64).wrapping_mul(rate as u32 as u64)) >> 32,
    ];
    let mut value = origin;
    for p in parts {
        if p > remaining {
            return cap;
        }
        remaining -= p;
        value += p;
    }
    value
}

/// Plain copy of the configuration (offset as i64).
#[derive(Clone, Copy)]
struct Cfg {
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
const CFG0: Cfg = Cfg {
    mask: 0,
    rate: 0,
    changed: 0,
    expires: 0,
    offset: 0,
    rng: 0,
    rng_epoch: 0,
    q_value: 0,
    q_step: 0,
    d_value: 0,
    d_step: 0,
};

/// Seqlock snapshot of the controller-written configuration; false while a write is in progress.
fn load_config(c: &mut Cfg) -> bool {
    let s = &ctl().config;
    for _ in 0..4 {
        let before = s.sequence.load(Acquire);
        if before & 1 != 0 {
            continue;
        }
        c.mask = s.mask.load(Relaxed);
        c.rate = s.rate.load(Relaxed);
        c.changed = s.changed.load(Relaxed);
        c.expires = s.expires.load(Relaxed);
        c.offset = s.offset.load(Relaxed) as i64;
        c.rng = s.rng.load(Relaxed);
        c.rng_epoch = s.rng_epoch.load(Relaxed);
        c.q_value = s.q_value.load(Relaxed);
        c.q_step = s.q_step.load(Relaxed);
        c.d_value = s.d_value.load(Relaxed);
        c.d_step = s.d_step.load(Relaxed);
        if before == s.sequence.load(Acquire) {
            return true;
        }
    }
    false
}

unsafe fn monotonic_now() -> Option<u64> {
    let real: Clock = func(0)?;
    let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
    if real(CLOCK_MONOTONIC, &mut now) != 0 {
        return None;
    }
    Some(ns(&now))
}

unsafe fn warp(id: c_int, raw_in: u64) -> u64 {
    let mut raw = raw_in;
    let Some((index, bit)) = slot(id) else { return raw };
    let mut c = CFG0;
    let valid = load_config(&mut c);
    let Some(mono) = monotonic_now() else { return raw };
    if !valid {
        c.mask = DS_TIMERS;
        c.rate = DS_ONE;
        c.changed = mono;
        c.expires = mono;
        c.offset = 0;
    }
    let expired = mono >= c.expires;
    let desired = if (c.mask & bit) != 0
        && !expired
        && c.rate >= DS_ONE / 10
        && c.rate <= DS_ONE * DS_MAX_SPEED
    {
        c.rate
    } else {
        DS_ONE
    };

    let lines = LINES.0.get() as *mut Timeline;
    let tp = lines.add(index);
    if !acquire() {
        let last = (*core::ptr::addr_of!((*tp).last)).load(Relaxed);
        return if last != 0 { last } else { raw };
    }
    // Only ordinary state is exclusive under LOCK. The fallback may concurrently
    // read last, so never create an exclusive reference to the whole Timeline.
    let last_value = &*core::ptr::addr_of!((*tp).last);
    let t = &mut *(*core::ptr::addr_of!((*tp).state)).get();
    if !t.initialized {
        t.initialized = true;
        t.anchor_real = raw;
        t.anchor_virtual = raw;
        last_value.store(raw, Relaxed);
        t.rate = desired;
    }
    if raw < t.anchor_real {
        raw = t.anchor_real;
    }
    if t.rate != desired {
        let change = if expired && c.rate == t.rate { c.expires } else { c.changed };
        let elapsed = if mono > change { mono - change } else { 0 };
        let mut transition = if raw > elapsed { raw - elapsed } else { 0 };
        if transition < t.anchor_real {
            transition = t.anchor_real;
        }
        if transition > raw {
            transition = raw;
        }
        let mut at = ds_scale(t.anchor_virtual, transition - t.anchor_real, t.rate);
        let last = last_value.load(Relaxed);
        if at < last {
            at = last;
        }
        t.anchor_virtual = at;
        t.anchor_real = transition;
        t.rate = desired;
    }
    // SR-07 time jump: a cumulative offset that survives lease expiry; negative jumps allowed.
    if valid && (c.mask & bit) != 0 && c.offset != t.offset {
        let d = c.offset.wrapping_sub(t.offset);
        if d > 0 {
            let max = i64::MAX as u64;
            t.anchor_virtual = if t.anchor_virtual > max - d as u64 { max } else { t.anchor_virtual + d as u64 };
        } else {
            let back = ((-(d + 1)) as u64) + 1;
            t.anchor_virtual = if t.anchor_virtual > back { t.anchor_virtual - back } else { 0 };
            last_value.store(0, Relaxed);
        }
        t.offset = c.offset;
    }
    let mut value = ds_scale(t.anchor_virtual, raw - t.anchor_real, t.rate);
    let last = last_value.load(Relaxed);
    if value < last {
        value = last;
    }
    last_value.store(value, Relaxed);
    release();
    value
}

#[inline(always)]
fn count(i: usize) {
    ctl().calls[i].fetch_add(1, Relaxed);
}

// ---- time hooks -------------------------------------------------------------------------------
#[no_mangle]
pub unsafe extern "C" fn retroshark_clock_gettime(id: c_int, out: *mut Timespec) -> c_int {
    let Some(real) = func::<Clock>(0) else { return -1 };
    let rc = real(id, out);
    if rc == 0 && !out.is_null() {
        count(0);
        let v = warp(id, ns(&*out));
        (*out).tv_sec = (v / NS) as c_long;
        (*out).tv_nsec = (v % NS) as c_long;
    }
    rc
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_gettimeofday(out: *mut Timeval, zone: *mut c_void) -> c_int {
    let Some(real) = func::<Gtod>(1) else { return -1 };
    let rc = real(out, zone);
    if rc == 0 && !out.is_null() {
        count(1);
        let raw = ((*out).tv_sec as u64)
            .wrapping_mul(NS)
            .wrapping_add(((*out).tv_usec as u64).wrapping_mul(1000));
        let v = warp(CLOCK_REALTIME, raw);
        (*out).tv_sec = (v / NS) as c_long;
        (*out).tv_usec = ((v % NS) / 1000) as c_long;
    }
    rc
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_time(out: *mut c_long) -> c_long {
    let Some(real) = func::<Time>(2) else { return -1 };
    let mut v = real(core::ptr::null_mut());
    if v != -1 {
        count(2);
        v = (warp(CLOCK_REALTIME, (v as u64).wrapping_mul(NS)) / NS) as c_long;
    }
    if !out.is_null() {
        *out = v;
    }
    v
}

// ---- Wine / Proton Win32-API & vDSO time hooks (freestanding via patched Clock pointer) --------
#[no_mangle]
pub unsafe extern "C" fn retroshark_vdso_clock_gettime(id: c_int, out: *mut Timespec) -> c_int {
    retroshark_clock_gettime(id, out)
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_GetTickCount64() -> u64 {
    let Some(real) = func::<Clock>(0) else { return 0 };
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    if real(CLOCK_MONOTONIC, &mut ts) != 0 {
        return 0;
    }
    warp(CLOCK_MONOTONIC, ns(&ts)) / 1_000_000
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_GetTickCount() -> u32 {
    retroshark_GetTickCount64() as u32
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_timeGetTime() -> u32 {
    retroshark_GetTickCount()
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_QueryPerformanceCounter(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Some(real) = func::<Clock>(0) else { return 0 };
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    if real(CLOCK_MONOTONIC, &mut ts) != 0 {
        return 0;
    }
    // 10 MHz Windows QPC tick (100ns units)
    *out = (warp(CLOCK_MONOTONIC, ns(&ts)) / 100) as i64;
    1
}

// ---- SR-08 unrandomizer -----------------------------------------------------------------------
// While enabled (and the controller lease is live) each call returns value + step * n, with n
// counting calls since the last configuration, separately for integer functions and drand48.
unsafe fn rng_active(c: &mut Cfg, want: u32) -> bool {
    if !load_config(c) || (c.rng & want) == 0 {
        return false;
    }
    match monotonic_now() {
        Some(now) if now < c.expires => {}
        _ => return false,
    }
    let k = ctl();
    if k.rng_seen.load(Acquire) != c.rng_epoch {
        k.q_counter.store(0, Relaxed);
        k.d_counter.store(0, Relaxed);
        k.rng_seen.store(c.rng_epoch, Release);
    }
    true
}
fn qnext(c: &Cfg) -> u64 {
    let n = ctl().q_counter.fetch_add(1, Relaxed);
    c.q_value.wrapping_add(c.q_step.wrapping_mul(n))
}

#[no_mangle]
pub unsafe extern "C" fn retroshark_rand() -> c_int {
    let mut c = CFG0;
    count(3);
    if rng_active(&mut c, DS_RNG_QWORD) {
        return qnext(&c) as c_int;
    }
    func::<IntFn>(3).map_or(0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_random() -> c_long {
    let mut c = CFG0;
    count(4);
    if rng_active(&mut c, DS_RNG_QWORD) {
        return qnext(&c) as c_long;
    }
    func::<LongFn>(4).map_or(0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_lrand48() -> c_long {
    let mut c = CFG0;
    count(5);
    if rng_active(&mut c, DS_RNG_QWORD) {
        return qnext(&c) as c_long;
    }
    func::<LongFn>(5).map_or(0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_mrand48() -> c_long {
    let mut c = CFG0;
    count(6);
    if rng_active(&mut c, DS_RNG_QWORD) {
        return qnext(&c) as c_long;
    }
    func::<LongFn>(6).map_or(0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_drand48() -> f64 {
    let mut c = CFG0;
    count(7);
    if rng_active(&mut c, DS_RNG_DOUBLE) {
        let n = ctl().d_counter.fetch_add(1, Relaxed);
        return f64::from_bits(c.d_value) + f64::from_bits(c.d_step) * (n as f64);
    }
    func::<DoubleFn>(7).map_or(0.0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_arc4random() -> u32 {
    let mut c = CFG0;
    count(8);
    if rng_active(&mut c, DS_RNG_QWORD) {
        return qnext(&c) as u32;
    }
    func::<U32Fn>(8).map_or(0, |f| f())
}
#[no_mangle]
pub unsafe extern "C" fn retroshark_arc4random_uniform(bound: u32) -> u32 {
    let mut c = CFG0;
    count(9);
    if rng_active(&mut c, DS_RNG_QWORD) {
        // C computes the remainder on the 64-bit value before narrowing.
        return match qnext(&c).checked_rem(bound as u64) {
            Some(v) => v as u32,
            None => 0,
        };
    }
    func::<UniformFn>(9).map_or(0, |f| f(bound))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// ARM32: compiler_builtins' 64-bit division carries unwind tables that name this symbol.
/// The agent is built with panic=abort and never unwinds, so it is never called.
#[cfg(target_arch = "arm")]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}
