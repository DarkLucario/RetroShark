//! Userspace ptrace debugger: registers, single-step, threads, stack, and hardware watchpoints.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugRegs {
    pub pc: u64,
    pub sp: u64,
    pub regs: Vec<(String, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchHit {
    pub pc: u64,
    pub hits: u32,
}

pub fn format_regs(pid: u32, r: &DebugRegs, threads: &[u32], stack: &[u64]) -> String {
    let mut out = format!("Debugger @ PID {pid}  PC=0x{:X}  SP=0x{:X}\n", r.pc, r.sp);
    if !threads.is_empty() {
        let _ = write!(out, "Threads ({}): ", threads.len());
        for (i, t) in threads.iter().take(16).enumerate() {
            if i > 0 { out.push_str(", "); }
            let _ = write!(out, "{t}");
        }
        out.push('\n');
    }
    out.push_str("\nRegisters:\n");
    for (name, val) in &r.regs {
        let _ = writeln!(out, "  {name:<4} = 0x{val:016X}");
    }
    if !stack.is_empty() {
        out.push_str("\nStack:\n");
        for (i, &w) in stack.iter().enumerate() {
            let _ = writeln!(out, "  [SP+0x{:02X}] = 0x{w:016X}", i * 8);
        }
    }
    out
}

pub fn format_watch_hits(target: u64, hits: &[WatchHit]) -> String {
    if hits.is_empty() {
        return format!("Watchpoint @ 0x{target:X}: 0 accesses captured during window.");
    }
    let mut out = format!("Watchpoint Hits @ 0x{target:X} ({} instruction(s)):\n\n", hits.len());
    for h in hits {
        let _ = writeln!(out, "  PC 0x{:016X}  —  {} hit(s)", h.pc, h.hits);
    }
    out
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod linux {
    use super::{DebugRegs, WatchHit};
    use std::{collections::BTreeMap, fs, io, mem, ptr, time::{Duration, Instant}};

    #[repr(C)]
    #[derive(Default)]
    struct Arm64Regs {
        regs: [u64; 31],
        sp: u64,
        pc: u64,
        pstate: u64,
    }

    #[repr(C)]
    struct IoVec {
        iov_base: *mut libc::c_void,
        iov_len: usize,
    }

    pub fn list_threads(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(format!("/proc/{pid}/task")) {
            for ent in rd.flatten() {
                if let Ok(tid) = ent.file_name().to_string_lossy().parse::<u32>() {
                    out.push(tid);
                }
            }
        }
        out.sort_unstable();
        out
    }

    unsafe fn breakpoint_stop_info(tid:u32,status:i32,address:u64)->(Option<u64>,Option<libc::c_int>){
        if !libc::WIFSTOPPED(status)||(status as u32)>>16!=0{return(None,None);}
        let signal=libc::WSTOPSIG(status);
        if signal==libc::SIGTRAP {
            let mut regs=Arm64Regs::default();let mut iov=IoVec{iov_base:(&mut regs as *mut Arm64Regs).cast(),iov_len:mem::size_of::<Arm64Regs>()};
            if libc::ptrace(libc::PTRACE_GETREGSET,tid as libc::pid_t,1usize as *mut libc::c_void,(&mut iov as *mut IoVec).cast::<libc::c_void>())==0&&iov.iov_len==mem::size_of::<Arm64Regs>()&&regs.pc==address{return(Some(regs.pc),None);}
        }
        (None,Some(signal))
    }

    pub fn attach_and_read_regs(pid: u32, step_once: bool) -> io::Result<DebugRegs> {
        unsafe {
            if libc::ptrace(libc::PTRACE_ATTACH, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut status = 0i32;
            libc::waitpid(pid as libc::pid_t, &mut status, 0);
            if step_once {
                let _ = libc::ptrace(libc::PTRACE_SINGLESTEP, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>());
                libc::waitpid(pid as libc::pid_t, &mut status, 0);
            }
            let mut r = Arm64Regs::default();
            let mut iov = IoVec {
                iov_base: (&mut r as *mut Arm64Regs).cast(),
                iov_len: mem::size_of::<Arm64Regs>(),
            };
            let rc = libc::ptrace(
                libc::PTRACE_GETREGSET,
                pid as libc::pid_t,
                1usize as *mut libc::c_void, // NT_PRSTATUS
                (&mut iov as *mut IoVec).cast::<libc::c_void>(),
            );
            let _ = libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>());
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut regs = Vec::with_capacity(32);
            for i in 0..31 {
                regs.push((format!("X{i}"), r.regs[i]));
            }
            regs.push(("CPSR".into(), r.pstate));
            Ok(DebugRegs { pc: r.pc, sp: r.sp, regs })
        }
    }

    /// Capture instruction PCs that hit `address` using an ARM64 hardware watchpoint.
    pub fn watch_control(address:u64,width:u8,access:u8)->io::Result<(u64,u32)>{
        if !matches!(width,1|2|4|8)||!matches!(access,1|2|3)||address%width as u64!=0{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Watchpoint size/access is invalid or address is not naturally aligned."));}
        let lane=(address&7)as u32;if lane+width as u32>8{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Watchpoint range crosses an aligned 8-byte hardware block."));}
        let byte_mask=((1u32<<width)-1)<<lane;Ok((address&!7,(byte_mask<<5)|((access as u32)<<3)|1))
    }

    pub fn watch_address(pid: u32, address: u64, duration_ms: u64,width:u8,access:u8) -> io::Result<Vec<WatchHit>> {
        let (watch_address,watch_control)=watch_control(address,width,access)?;
        let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
        // Linux ptrace requests, including Android kernels; libc 0.2 does not
        // currently publish these two values for its Android target.
        const PTRACE_SEIZE: libc::c_int = 0x4206;
        const PTRACE_INTERRUPT: libc::c_int = 0x4207;
        unsafe {
            if libc::ptrace(PTRACE_SEIZE, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut status = 0i32;
            if libc::ptrace(PTRACE_INTERRUPT, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>()) != 0 {
                let e=io::Error::last_os_error();
                let _=libc::ptrace(libc::PTRACE_DETACH,pid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());
                return Err(e);
            }
            let waited=libc::waitpid(pid as libc::pid_t,&mut status,0);
            if waited!=pid as libc::pid_t || !libc::WIFSTOPPED(status) {
                let e=if waited<0{io::Error::last_os_error()}else{io::Error::other("Tracee did not enter ptrace stop.")};
                let _=libc::ptrace(libc::PTRACE_DETACH,pid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());
                return Err(e);
            }

            // Arm ARM64 hardware watchpoint (NT_ARM_HW_WATCH = 0x403)
            #[repr(C)]
            struct HwDebugState {
                dbg_info: u32,
                pad: u32,
                ctrl_addr: [(u64, u32, u32); 16],
            }
            let mut wp: HwDebugState = mem::zeroed();
            wp.ctrl_addr[0] = (watch_address, watch_control, 0);
            let mut iov = IoVec {
                iov_base: (&mut wp as *mut HwDebugState).cast(),
                iov_len: 8 + 16,
            };
            let armed = libc::ptrace(
                libc::PTRACE_SETREGSET,
                pid as libc::pid_t,
                0x403usize as *mut libc::c_void,
                (&mut iov as *mut IoVec).cast::<libc::c_void>(),
            ) == 0;
            let arm_error=if armed {None}else{Some(io::Error::last_os_error())};

            let mut failure=None;
            if armed {
                let deadline = Instant::now() + Duration::from_millis(duration_ms.clamp(100, 3000));
                while Instant::now() < deadline && counts.len() < 64 {
                    if libc::ptrace(libc::PTRACE_CONT, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>()) != 0 {
                        failure=Some(io::Error::last_os_error());break;
                    }
                    let stopped=loop {
                        let w=libc::waitpid(pid as libc::pid_t,&mut status,libc::WNOHANG);
                        if w==pid as libc::pid_t {break true;}
                        if w<0 {failure=Some(io::Error::last_os_error());break false;}
                        if Instant::now()>=deadline {break false;}
                        std::thread::sleep(Duration::from_millis(5));
                    };
                    if !stopped {
                        if failure.is_none() && libc::ptrace(PTRACE_INTERRUPT,pid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())==0 {
                            let _=libc::waitpid(pid as libc::pid_t,&mut status,0);
                        }
                        break;
                    }
                    if libc::WIFSTOPPED(status) {
                        if libc::WSTOPSIG(status)!=libc::SIGTRAP { break; }
                        let mut r = Arm64Regs::default();
                        let mut riov = IoVec {
                            iov_base: (&mut r as *mut Arm64Regs).cast(),
                            iov_len: mem::size_of::<Arm64Regs>(),
                        };
                        if libc::ptrace(libc::PTRACE_GETREGSET, pid as libc::pid_t, 1usize as *mut libc::c_void, (&mut riov as *mut IoVec).cast::<libc::c_void>()) == 0 {
                            *counts.entry(r.pc).or_insert(0) += 1;
                        }
                    } else {
                        break;
                    }
                }
                // All loop exits leave the seized tracee stopped (watch hit, timeout
                // interrupt, or failed continue), so clear the register before detach.
                std::ptr::write_volatile(&mut wp.ctrl_addr[0],(0,0,0));
                let _ = libc::ptrace(libc::PTRACE_SETREGSET, pid as libc::pid_t, 0x403usize as *mut libc::c_void, (&mut iov as *mut IoVec).cast::<libc::c_void>());
            }

            let _ = libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>());
            if let Some(e)=failure {return Err(e);}
            if let Some(e)=arm_error {return Err(e);}
        }
        Ok(counts.into_iter().map(|(pc, hits)| WatchHit { pc, hits }).collect())
    }

    /// Capture a temporary ARM64 BRK across the target's current threads. Threads are run in
    /// short round-robin slices so the instruction is restored while every other traced thread
    /// is stopped. A clone/fork cancels the operation before its child can execute the patch.
    pub fn software_breakpoint(pid: u32, expected_start: &str, address: u64, duration_ms: u64) -> io::Result<Option<u64>> {
        use std::{fs, thread};
        const PTRACE_SEIZE: libc::c_int = 0x4206;
        const PTRACE_INTERRUPT: libc::c_int = 0x4207;
        const PTRACE_GETREGSET: libc::c_int = 0x4204;
        const PTRACE_SETREGSET: libc::c_int = 0x4205;
        const PTRACE_SETOPTIONS: libc::c_int = 0x4200;
        const PTRACE_GETEVENTMSG: libc::c_int = 0x4201;
        const PTRACE_O_TRACEFORK: usize = 2;
        const PTRACE_O_TRACEVFORK: usize = 4;
        const PTRACE_O_TRACECLONE: usize = 8;
        const NT_PRSTATUS: usize = 1;
        if list_threads(pid).is_empty() { return Err(io::Error::new(io::ErrorKind::NotFound,"Target has no live threads.")); }
        if address & 3 != 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "ARM64 breakpoint address must be 4-byte aligned.")); }
        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let executable=maps.lines().any(|line| {
            let mut fields=line.split_whitespace();let bounds=fields.next().unwrap_or("");let perms=fields.next().unwrap_or("");
            if !perms.contains('x') { return false; }
            let Some((start,end))=bounds.split_once('-') else { return false; };
            match (u64::from_str_radix(start,16),u64::from_str_radix(end,16)) { (Ok(a),Ok(b))=>address>=a&&address.checked_add(4).is_some_and(|last|last<=b),_=>false }
        });
        if !executable { return Err(io::Error::new(io::ErrorKind::InvalidInput, "Breakpoint address is not in an executable mapping.")); }
        unsafe {
            let options=PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE;
            let mut tracees=Vec::<u32>::new();let mut stable=false;
            for _ in 0..8 {
                let snapshot=list_threads(pid);
                for tid in snapshot {
                    if tracees.contains(&tid){continue;}
                    if libc::ptrace(PTRACE_SEIZE,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())!=0 { continue; }
                    if libc::ptrace(PTRACE_INTERRUPT,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())!=0 { let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());continue; }
                    let mut st=0i32;if libc::waitpid(tid as libc::pid_t,&mut st,0)!=tid as libc::pid_t||!libc::WIFSTOPPED(st){let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());continue;}
                    let event=(st as u32)>>16;
                    if (1..=3).contains(&event) {
                        let mut child:libc::c_ulong=0;let got=libc::ptrace(PTRACE_GETEVENTMSG,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),(&mut child as *mut libc::c_ulong).cast::<libc::c_void>())==0;
                        let mut child_status=0i32;if got&&child!=0{let _=libc::waitpid(child as libc::pid_t,&mut child_status,0);let _=libc::ptrace(libc::PTRACE_DETACH,child as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}
                        let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());
                        for seen in tracees{let _=libc::ptrace(libc::PTRACE_DETACH,seen as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}
                        return Err(io::Error::new(io::ErrorKind::Interrupted,"Target thread set changed during debugger setup; no breakpoint was installed."));
                    }
                    if libc::ptrace(PTRACE_SETOPTIONS,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),options as *mut libc::c_void)!=0 { let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());continue; }
                    tracees.push(tid);
                }
                let now=list_threads(pid);
                if !now.is_empty()&&now.iter().all(|tid|tracees.contains(tid)){stable=true;break;}
            }
            if !stable { for tid in tracees {let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}return Err(io::Error::new(io::ErrorKind::Interrupted,"Could not stop a stable set of target threads; no breakpoint was installed.")); }
            let anchor=if tracees.contains(&pid){pid}else{tracees[0]};
            let identity=fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|s|s.rsplit_once(") ").map(|(_,tail)|tail.split_whitespace().nth(19).unwrap_or("").to_owned()));
            if identity.as_deref()!=Some(expected_start) { for tid in tracees {let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}return Err(io::Error::other("Target process identity changed before breakpoint installation.")); }
            let mut regs=Arm64Regs::default();
            let mut iov=IoVec{iov_base:(&mut regs as *mut Arm64Regs).cast(),iov_len:mem::size_of::<Arm64Regs>()};
            if libc::ptrace(PTRACE_GETREGSET,anchor as libc::pid_t,NT_PRSTATUS as *mut libc::c_void,(&mut iov as *mut IoVec).cast::<libc::c_void>())!=0||iov.iov_len!=mem::size_of::<Arm64Regs>() { for tid in tracees {let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}return Err(io::Error::new(io::ErrorKind::Unsupported,"Software breakpoints currently require an ARM64 target.")); }
            let aligned=address&!7;let shift=((address&4)*8)as u32;let mask=0xffff_ffffu64<<shift;
            let original=libc::ptrace(libc::PTRACE_PEEKDATA,anchor as libc::pid_t,aligned as *mut libc::c_void,ptr::null_mut::<libc::c_void>()) as u64;
            if original==u64::MAX { let e=io::Error::last_os_error();for tid in tracees {let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}return Err(e); }
            let patched=(original&!mask)|(0xD420_0000u64<<shift); // BRK #0
            if libc::ptrace(libc::PTRACE_POKETEXT,anchor as libc::pid_t,aligned as *mut libc::c_void,patched as usize as *mut libc::c_void)!=0 { let e=io::Error::last_os_error();for tid in tracees {let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>());}return Err(e); }
            let restore=|tid:u32|libc::ptrace(libc::PTRACE_POKETEXT,tid as libc::pid_t,aligned as *mut libc::c_void,original as usize as *mut libc::c_void)==0;
            let deadline=Instant::now()+Duration::from_millis(duration_ms.clamp(100,3000));
            let mut hit:Option<(u32,u64)>=None;let mut tracees=tracees;let mut stop_signals=std::collections::HashMap::<u32,libc::c_int>::new();let mut internal_group_stop=false;
            // Any exceptional exit after the BRK is written must first stop every seized
            // thread, restore through a stopped thread, and only then detach. PTRACE_INTERRUPT
            // reports EIO for an already-stopped seized thread; those are safe restore candidates.
            let emergency_cleanup=|tracees:&[u32],signals:&std::collections::HashMap<u32,libc::c_int>,group_stop:bool|->io::Result<()> {
                let mut stopped=Vec::<u32>::new();let mut stop_error=None;
                for &tid in tracees {
                    if libc::ptrace(PTRACE_INTERRUPT,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())==0 {
                        let mut status=0i32;let mut waited=libc::waitpid(tid as libc::pid_t,&mut status,0);
                        while waited<0&&io::Error::last_os_error().raw_os_error()==Some(libc::EINTR){waited=libc::waitpid(tid as libc::pid_t,&mut status,0);}
                        if waited==tid as libc::pid_t&&libc::WIFSTOPPED(status){stopped.push(tid);}else if !matches!(io::Error::last_os_error().raw_os_error(),Some(libc::ESRCH)|Some(libc::ECHILD)){stop_error=Some(io::Error::other("Could not collect a breakpoint tracee stop."));}
                    }else{let e=io::Error::last_os_error();if e.raw_os_error()==Some(libc::EIO){stopped.push(tid);}else if !matches!(e.raw_os_error(),Some(libc::ESRCH)|Some(libc::ECHILD)){stop_error=Some(e);}}
                }
                if stopped.is_empty()||stop_error.is_some(){
                    if libc::kill(pid as libc::pid_t,libc::SIGSTOP)==0 {
                        for &tid in tracees {if stopped.contains(&tid){continue;}let mut status=0i32;let mut waited=libc::waitpid(tid as libc::pid_t,&mut status,libc::WNOHANG);if waited==0{waited=libc::waitpid(tid as libc::pid_t,&mut status,0);}if waited==tid as libc::pid_t&&libc::WIFSTOPPED(status){stopped.push(tid);}}
                    }
                }
                let mut restored=false;let mut restore_error=None;
                for &tid in &stopped {if restore(tid){restored=true;break;}restore_error=Some(io::Error::last_os_error());}
                if !restored {
                    // Keep a group-stopped target stopped rather than knowingly resuming it
                    // with the temporary BRK still installed.
                    if !stopped.is_empty(){let _=libc::kill(pid as libc::pid_t,libc::SIGSTOP);}
                    return Err(restore_error.or(stop_error).unwrap_or_else(||io::Error::other("Could not restore the original instruction; target remains stopped.")));
                }
                if group_stop{let _=libc::kill(pid as libc::pid_t,libc::SIGCONT);}
                for &tid in &stopped {let sig=signals.get(&tid).copied().unwrap_or(0);let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),sig as usize as *mut libc::c_void);}
                Ok(())
            };
            'window: while Instant::now()<deadline&&hit.is_none()&&!tracees.is_empty() {
                for &tid in tracees.clone().iter() {
                    if Instant::now()>=deadline||hit.is_some(){break;}
                    let resume_signal=stop_signals.remove(&tid).unwrap_or(0);
                    if libc::ptrace(libc::PTRACE_CONT,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),resume_signal as usize as *mut libc::c_void)!=0 { if matches!(io::Error::last_os_error().raw_os_error(),Some(libc::ESRCH)|Some(libc::ECHILD)){tracees.retain(|&x|x!=tid);}continue; }
                    let slice_end=(Instant::now()+Duration::from_millis(25)).min(deadline);let mut running=true;
                    while running&&Instant::now()<slice_end {
                        let mut status=0i32;let waited=libc::waitpid(tid as libc::pid_t,&mut status,libc::WNOHANG);
                        if waited==tid as libc::pid_t {
                            if !libc::WIFSTOPPED(status){tracees.retain(|&x|x!=tid);running=false;continue;}
                            let signal=libc::WSTOPSIG(status);let event=(status as u32)>>16;
                            if (1..=3).contains(&event) {
                                let mut child:libc::c_ulong=0;let got=libc::ptrace(PTRACE_GETEVENTMSG,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),(&mut child as *mut libc::c_ulong).cast::<libc::c_void>())==0;
                                let mut child_status=0i32;if got&&child!=0 {let _=libc::waitpid(child as libc::pid_t,&mut child_status,0);let child_tid=child as u32;if !tracees.contains(&child_tid){tracees.push(child_tid);}}
                                let _=restore(tid);if event==1&&got&&child!=0{let _=restore(child as u32);}
                                let _=emergency_cleanup(&tracees,&stop_signals,internal_group_stop);
                                return Err(io::Error::new(io::ErrorKind::Interrupted,"Target created a thread/process; breakpoint was canceled and restored."));
                            }
                            if event!=0 { if matches!(signal,libc::SIGSTOP|libc::SIGTSTP|libc::SIGTTIN|libc::SIGTTOU){stop_signals.insert(tid,signal);break 'window;}running=false;break; }
                            let (pc,pending)=breakpoint_stop_info(tid,status,address);
                            if let Some(pc)=pc {hit=Some((tid,pc));break 'window;}
                            let signal=pending.unwrap_or(signal);
                            if matches!(signal,libc::SIGSTOP|libc::SIGTSTP|libc::SIGTTIN|libc::SIGTTOU) {stop_signals.insert(tid,signal);break 'window;}
                            if libc::ptrace(libc::PTRACE_CONT,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),signal as usize as *mut libc::c_void)!=0 {running=false;}else{thread::sleep(Duration::from_millis(1));continue;}
                        } else if waited<0 {let error=io::Error::last_os_error();if error.raw_os_error()==Some(libc::EINTR){continue;}if matches!(error.raw_os_error(),Some(libc::ESRCH)|Some(libc::ECHILD)){tracees.retain(|&x|x!=tid);running=false;}else if libc::kill(pid as libc::pid_t,libc::SIGSTOP)==0 {let mut status=0i32;if libc::waitpid(tid as libc::pid_t,&mut status,0)==tid as libc::pid_t&&libc::WIFSTOPPED(status){internal_group_stop=true;let(pc,pending)=breakpoint_stop_info(tid,status,address);if let Some(pc)=pc{hit=Some((tid,pc));break 'window;}if let Some(signal)=pending.filter(|&s|s!=libc::SIGSTOP){stop_signals.insert(tid,signal);}}else{let _=emergency_cleanup(&tracees,&stop_signals,true);return Err(io::Error::other("Could not stop the target thread safely; cleanup attempted."));}}else{let _=emergency_cleanup(&tracees,&stop_signals,false);return Err(io::Error::other("Could not stop the target thread safely; cleanup attempted."));}running=false;}
                        else {thread::sleep(Duration::from_millis(2));}
                    }
                    if running {
                        if libc::ptrace(PTRACE_INTERRUPT,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())==0 {
                            let mut status=0i32;let mut waited=libc::waitpid(tid as libc::pid_t,&mut status,0);while waited<0&&io::Error::last_os_error().raw_os_error()==Some(libc::EINTR){waited=libc::waitpid(tid as libc::pid_t,&mut status,0);}if waited==tid as libc::pid_t&&libc::WIFSTOPPED(status){let(pc,pending)=breakpoint_stop_info(tid,status,address);if let Some(pc)=pc{hit=Some((tid,pc));break 'window;}if let Some(signal)=pending{stop_signals.insert(tid,signal);}}else if matches!(io::Error::last_os_error().raw_os_error(),Some(libc::ESRCH)|Some(libc::ECHILD)){tracees.retain(|&x|x!=tid);}else{let cleanup=emergency_cleanup(&tracees,&stop_signals,false);return Err(cleanup.err().unwrap_or_else(||io::Error::other("Could not wait for the tracee stop.")));}
                        } else if libc::kill(pid as libc::pid_t,libc::SIGSTOP)==0 {
                            let mut status=0i32;if libc::waitpid(tid as libc::pid_t,&mut status,0)==tid as libc::pid_t&&libc::WIFSTOPPED(status){internal_group_stop=true;let(pc,pending)=breakpoint_stop_info(tid,status,address);if let Some(pc)=pc{hit=Some((tid,pc));break 'window;}if let Some(signal)=pending.filter(|&s|s!=libc::SIGSTOP){stop_signals.insert(tid,signal);}}else{let cleanup=emergency_cleanup(&tracees,&stop_signals,true);return Err(cleanup.err().unwrap_or_else(||io::Error::other("Could not stop the target thread safely.")));}
                        } else if io::Error::last_os_error().raw_os_error()==Some(libc::ESRCH) {tracees.retain(|&x|x!=tid);} else {let cleanup=emergency_cleanup(&tracees,&stop_signals,false);return Err(cleanup.err().unwrap_or_else(||io::Error::other("Could not stop the target thread safely.")));}
                    }
                }
            }
            if tracees.is_empty(){return Ok(None);}
            let cleanup_tid=tracees[0];
            if !restore(cleanup_tid){let e=io::Error::last_os_error();let cleanup=emergency_cleanup(&tracees,&stop_signals,internal_group_stop);return Err(cleanup.err().unwrap_or(e));}
            if let Some((tid,pc))=hit.as_ref().copied() {
                let mut r=Arm64Regs::default();let mut riov=IoVec{iov_base:(&mut r as *mut Arm64Regs).cast(),iov_len:mem::size_of::<Arm64Regs>()};
                if libc::ptrace(PTRACE_GETREGSET,tid as libc::pid_t,NT_PRSTATUS as *mut libc::c_void,(&mut riov as *mut IoVec).cast::<libc::c_void>())==0&&riov.iov_len==mem::size_of::<Arm64Regs>() {
                    r.pc=pc;if libc::ptrace(PTRACE_SETREGSET,tid as libc::pid_t,NT_PRSTATUS as *mut libc::c_void,(&mut riov as *mut IoVec).cast::<libc::c_void>())==0&&libc::ptrace(libc::PTRACE_SINGLESTEP,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),ptr::null_mut::<libc::c_void>())==0 {let mut status=0;if libc::waitpid(tid as libc::pid_t,&mut status,0)==tid as libc::pid_t&&libc::WIFSTOPPED(status)&&libc::WSTOPSIG(status)!=libc::SIGTRAP{stop_signals.insert(tid,libc::WSTOPSIG(status));}}
                }
            }
            if internal_group_stop{let _=libc::kill(pid as libc::pid_t,libc::SIGCONT);}
            for tid in tracees {let sig=stop_signals.get(&tid).copied().unwrap_or(0);let _=libc::ptrace(libc::PTRACE_DETACH,tid as libc::pid_t,ptr::null_mut::<libc::c_void>(),sig as usize as *mut libc::c_void);}
            Ok(hit.map(|(_,pc)|pc))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os="android",target_os="linux"))]
    #[test]
    fn watchpoint_control_encodes_size_and_access(){
        assert_eq!(linux::watch_control(0x1003,1,2).unwrap(),(0x1000,0x111));
        assert_eq!(linux::watch_control(0x1004,4,1).unwrap(),(0x1000,0x1e09));
        assert_eq!(linux::watch_control(0x1000,8,3).unwrap(),(0x1000,0x1ff9));
        assert!(linux::watch_control(0x1001,2,3).is_err());
        assert!(linux::watch_control(0x1000,3,3).is_err());
        assert!(linux::watch_control(0x1000,4,0).is_err());
    }

    #[test]
    fn formats_registers_threads_stack_and_watch_hits() {
        let regs = DebugRegs {
            pc: 0x401000,
            sp: 0x7FFF0000,
            regs: vec![("X0".into(), 42), ("X1".into(), 0xFF)],
        };
        let txt = format_regs(1234, &regs, &[1234, 1235], &[0x11223344]);
        assert!(txt.contains("PC=0x401000"));
        assert!(txt.contains("Threads (2): 1234, 1235"));
        assert!(txt.contains("[SP+0x00] = 0x0000000011223344"));

        let w = format_watch_hits(0x2000, &[WatchHit { pc: 0x401004, hits: 7 }]);
        assert!(w.contains("PC 0x0000000000401004  —  7 hit(s)"));
    }
}
