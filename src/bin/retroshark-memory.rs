#[path="../process_regions.rs"]

mod process_regions;

#[path="../game_id.rs"]
mod game_id;

#[path="../process_aob.rs"]

mod process_aob;

#[path="../process_target.rs"] mod process_target;
#[path="../process_pagemap.rs"]

mod process_pagemap;

#[path="../ceserver.rs"]
mod ceserver;

#[path="../debugger.rs"]
mod debugger;

#[path="../veh_dbg.rs"]
mod veh_dbg;

/// GG "Skip memory areas" for a first search; refinements keep reading their existing results.
fn skip_pages(pid:u32,regions:&[(u64,u64)],mode:u8)->Vec<(u64,u64)>{skip_pages_counted(pid,regions,mode).0}
fn skip_pages_counted(pid:u32,regions:&[(u64,u64)],mode:u8)->(Vec<(u64,u64)>,process_pagemap::Pages){
    match process_pagemap::Filter::open(pid,mode){
        Some(mut filter)=>{let kept=filter.apply(regions);(kept,filter.pages)}
        None=>(regions.to_vec(),process_pagemap::Pages{kept:regions.iter().map(|&(a,b)|(b.div_ceil(4096)).saturating_sub(a/4096)).sum(),..Default::default()}),
    }
}
/// Optional trailer after stream_end: 'P' and the absent, zero, zygote and searched page counts (GG MR[16..19] counterpart).
fn stream_pages(out:&mut impl Write,pages:&process_pagemap::Pages)->io::Result<()>{out.write_all(b"P")?;for v in [pages.absent,pages.zero,pages.zygote,pages.kept]{out.write_all(&v.to_le_bytes())?;}Ok(())}

#[path="../process_options.rs"]

mod process_options;

#[path="../process_live.rs"]

mod process_live;

#[path="../process_scan.rs"]

mod process_scan;

#[path="../process_patch.rs"]

mod process_patch;

#[path="../process_query.rs"] mod process_query;

#[path="../process_advanced.rs"] mod process_advanced;
#[path="../process_advanced_selftest.rs"] mod process_advanced_selftest;

#[path="../assembler.rs"] mod assembler;
#[path="../auto_assembler.rs"] mod auto_assembler;

#[path="../process_numeric_selftest.rs"] mod process_numeric_selftest;

use std::{fs,io::{self,Read,Write,Seek,SeekFrom}};

struct PersistentBreakpoint {
    stop:std::sync::Arc<std::sync::atomic::AtomicBool>,
    hits:std::sync::Arc<std::sync::atomic::AtomicU64>,
    error:std::sync::Arc<std::sync::Mutex<Option<String>>>,
    worker:Option<std::thread::JoinHandle<()>>,
}
impl Drop for PersistentBreakpoint {
    fn drop(&mut self){
        self.stop.store(true,std::sync::atomic::Ordering::Release);
        if let Some(worker)=self.worker.take(){let _=worker.join();}
    }
}

fn start(pid:u32)->io::Result<String> {

    let text=fs::read_to_string(format!("/proc/{pid}/stat"))?;

    Ok(text.rsplit_once(") ").ok_or(io::ErrorKind::InvalidData)?.1.split_whitespace().nth(19)

        .ok_or(io::ErrorKind::InvalidData)?.to_string())

}

#[cfg(unix)]
fn send_inline(client:&mut std::os::unix::net::UnixStream,res:io::Result<Vec<u8>>){
    let status:i32=match res{
        Ok(data)=>{
            for chunk in data.chunks(512*1024){
                let len=chunk.len() as u32;
                if client.write_all(&len.to_le_bytes()).and_then(|_|client.write_all(chunk)).is_err(){return;}
            }
            0
        }
        Err(e)=>{
            let msg=e.to_string().into_bytes();
            for chunk in msg.chunks(512*1024){
                let len=(chunk.len() as u32)|0x8000_0000;
                if client.write_all(&len.to_le_bytes()).and_then(|_|client.write_all(chunk)).is_err(){return;}
            }
            1
        }
    };
    let _=client.write_all(&u32::MAX.to_le_bytes());let _=client.write_all(&status.to_le_bytes());let _=client.flush();
}

/// Owner UID of the 127.0.0.1 client socket `client`->`server` in /proc/net/tcp text. None if it is not listed.
fn loopback_uid(table:&str,client:u16,server:u16)->Option<u32>{
    let (local,remote)=(format!("0100007F:{client:04X}"),format!("0100007F:{server:04X}"));
    table.lines().find_map(|line|{
        let f:Vec<&str>=line.split_whitespace().collect();
        (f.len()>7&&f[1]==local&&f[2]==remote).then(||f[7].parse().ok()).flatten()
    })
}

/// SELinux MLS level Android assigns to an app UID (levelFrom=all), e.g. 10157 -> s0:c157,c256,c512,c768.
fn app_level(uid:u32)->String{
    let (app,user)=((uid%100_000).saturating_sub(10_000),uid/100_000);
    format!("s0:c{},c{},c{},c{}",app&0xff,256+(app>>8&0xff),512+(user&0xff),768+(user>>8&0xff))
}

/// Under enforcing SELinux an app may only connect to a socket carrying its own domain and data labels.
/// Label this one socket for the RetroShark app; mode 0600 and the peer-UID check still apply.
/// Label failures are reported but not fatal, so permissive or non-SELinux systems keep working.
#[cfg(unix)]
fn bind_for_app(path:&str,uid:u32)->io::Result<std::os::unix::net::UnixListener>{
    const SOCKCREATE:&str="/proc/thread-self/attr/sockcreate";
    let level=app_level(uid);
    if let Err(e)=fs::write(SOCKCREATE,format!("u:r:untrusted_app:{level}")){eprintln!("socket label: {e}");}
    let bound=std::os::unix::net::UnixListener::bind(path);
    let _=fs::write(SOCKCREATE,"\n"); // restore the default label for later sockets
    let listener=bound?;
    let file=std::ffi::CString::new(path).map_err(|_|io::ErrorKind::InvalidInput)?;
    let label=std::ffi::CString::new(format!("u:object_r:app_data_file:{level}")).map_err(|_|io::ErrorKind::InvalidInput)?;
    let bytes=label.as_bytes_with_nul();
    if unsafe{libc::lsetxattr(file.as_ptr(),c"security.selinux".as_ptr(),bytes.as_ptr().cast(),bytes.len(),0)}!=0{
        eprintln!("socket file label: {}",io::Error::last_os_error());
    }
    Ok(listener)
}

#[cfg(test)]
mod bridge_label_tests{
    #[test] fn loopback_peer_is_identified(){
        let table="  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:CE00 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 11 1\n\
            1: 0100007F:9C40 0100007F:CE00 01 00000000:00000000 00:00000000 00000000 10157        0 12 1\n\
            2: 0100007F:9C41 0100007F:CE00 01 00000000:00000000 00:00000000 00000000  2000        0 13 1\n";
        assert_eq!(super::loopback_uid(table,0x9C40,0xCE00),Some(10157));
        assert_eq!(super::loopback_uid(table,0x9C41,0xCE00),Some(2000));
        assert_eq!(super::loopback_uid(table,0x9C42,0xCE00),None);
    }
    #[test] fn app_levels_match_android(){
        assert_eq!(super::app_level(10157),"s0:c157,c256,c512,c768");
        assert_eq!(super::app_level(10300),"s0:c44,c257,c512,c768");
        assert_eq!(super::app_level(1_010_157),"s0:c157,c256,c522,c768");
    }
}

#[cfg(unix)]
fn root_bridge(socket_path:&str, app_uid:u32)->io::Result<()> {
    use std::os::unix::net::UnixStream;
    use std::os::fd::AsRawFd;
    use std::process::{Command,Stdio};
    use std::sync::{Arc,Mutex};
    #[repr(C)] struct UCred { pid:libc::pid_t, uid:libc::uid_t, gid:libc::gid_t }
    fn peer_uid(stream:&UnixStream)->io::Result<u32>{
        let mut cred=UCred{pid:0,uid:0,gid:0};let mut len=std::mem::size_of::<UCred>() as libc::socklen_t;
        let rc=unsafe{libc::getsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,(&mut cred as *mut UCred).cast(),&mut len)};
        if rc!=0{return Err(io::Error::last_os_error());} Ok(cred.uid)
    }
    fn read_args(stream:&mut UnixStream)->io::Result<Vec<String>>{
        let mut n=[0u8;4];stream.read_exact(&mut n)?;let count=u32::from_le_bytes(n) as usize;
        if count==0||count>16{return Err(io::ErrorKind::InvalidInput.into());}
        let mut args=Vec::with_capacity(count);
        for _ in 0..count {stream.read_exact(&mut n)?;let len=u32::from_le_bytes(n) as usize;if len==0||len>4096{return Err(io::ErrorKind::InvalidInput.into());}let mut b=vec![0;len];stream.read_exact(&mut b)?;args.push(String::from_utf8(b).map_err(|_|io::ErrorKind::InvalidInput)?);}
        Ok(args)
    }
    fn allowed(a:&[String])->bool{
        if a.is_empty(){return false;}
        let digits=|s:&str|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit());
        // Helper arguments are passed directly as argv (never through a shell); operation
        // parsers below validate the operation-specific syntax and stdin payloads.
        let target=|a:&[String]|a.len()>=3&&digits(&a[1])&&digits(&a[2]);
        match a[0].as_str(){
            "getevent"|"regionlog"=>a.len()==1,
            "killgetevent"=>a.len()==2&&a[1].bytes().all(|b|b.is_ascii_digit()),
            "exec"=>a.len()>=3&&{
                let p=std::path::Path::new(&a[1]);let base=p.file_name().and_then(|x|x.to_str()).unwrap_or("");
                (p.starts_with("/data/app/")||p.starts_with("/data/user/0/com.retroshark.app/files/"))&&
                matches!(base,"libretroshark_speed_control.so")&&matches!(a[2].as_str(),"allocate"|"allocate-bytes"|"deallocate"|"session")&&
                a.iter().skip(2).all(|x|x.bytes().all(|b|b.is_ascii_alphanumeric()||b"_./:+-~=".contains(&b)))
            },
            "list"=>a.len()==1,
            // This runs only the helper's disposable in-process fixture verification; it does
            // not target the supplied app process, but the normal caller includes its identity.
            "selftest"=>a.len()==5&&target(a)&&digits(&a[3])&&digits(&a[4]),
            "maps"|"regions"=>target(a)&&(a.len()==3||a.len()==5),
            "read"|"hold"|"patch"=>a.len()==5&&target(a)&&digits(&a[3])&&digits(&a[4]),
            "batchpatch"|"sequencepatch"=>target(a)&&(a.len()==3||(a.len()==5&&digits(&a[3])&&digits(&a[4]))),
            "scanstream"|"refinestream"|"advancedstream"|"advancedrefine"=>a.len()==5&&target(a),
            "scanall"|"refineall"|"refreshall"|"aoball"|"aobrefine"|"groupall"|"grouprefine"=>a.len()==5&&target(a),
            "watch"|"daemon"=>a.len()==5&&target(a)&&a[3..].iter().all(|x|digits(x)),
            "signal"=>a.len()==5&&target(a)&&matches!(a[3].as_str(),"stop"|"cont")&&digits(&a[4]),
            "luarun"=>a.len()==6&&target(a)&&a[3..].iter().all(|x|digits(x)),
            "gameid"|"gameidfull"=>target(a)&&(a.len()==3||a.len()==5)&&a[3..].iter().all(|x|digits(x)),
            "gameicon"=>a.len()==5&&target(a)&&(a[3].bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b)))&&digits(&a[4]),
            "ceserver"|"dbg_regs"|"dbg_step"|"dbg_watch"|"dbg_break"|"veh_watch"=>a.len()==5&&target(a)&&digits(&a[3])&&digits(&a[4]),
            "aacompile"=>a.len()==5&&target(a)&&digits(&a[3])&&digits(&a[4]),
            _=>false
        }
    }
    if std::path::Path::new(socket_path).exists(){std::fs::remove_file(socket_path)?;}
    let listener=bind_for_app(socket_path,app_uid)?;
    eprintln!("RetroShark root bridge ready for uid {app_uid}");
    let exe=std::env::current_exe()?;
    for incoming in listener.incoming(){
        let Ok(mut client)=incoming else{continue};
        if peer_uid(&client).ok()!=Some(app_uid){continue;}
        let args=match read_args(&mut client){Ok(a) if allowed(&a)=>a,_=>continue};
        let child_exe=exe.clone();
        std::thread::spawn(move||{
            if args[0]=="killgetevent"{
                let pid=args[1].parse::<libc::pid_t>().unwrap_or(-1);let comm=std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                let status:i32=if comm.trim()=="getevent"&&unsafe{libc::kill(pid,libc::SIGTERM)}==0{0}else{1};
                let _=client.write_all(&3u32.to_le_bytes());let _=client.write_all(if status==0{b"OK\n"}else{b"ERR"});let _=client.write_all(&u32::MAX.to_le_bytes());let _=client.write_all(&status.to_le_bytes());let _=client.flush();return;
            }
            if args[0]=="list"{send_inline(&mut client,collect_list());return;}
            if args[0]=="maps"||args[0]=="regions"{
                let res=(||{
                    let pid=number(&args[1])? as u32;
                    if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}
                    let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
                    if args[0]=="maps"{return Ok(maps.into_bytes());}
                    use std::fmt::Write as _;
                    let regions=process_regions::parse(&maps)?;
                    if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
                    let mut out=String::new();
                    for r in regions{let _=writeln!(out,"{}\t{:x}\t{:x}\t{}\t{}",r.label,r.start,r.end,r.access,r.name);}
                    Ok(out.into_bytes())
                })();
                send_inline(&mut client,res);return;
            }
            let mut command=if args[0]=="exec"{let mut c=Command::new(&args[1]);c.args(&args[2..]);c}
                else if args[0]=="getevent"{let mut c=Command::new("/system/bin/sh");c.args(["-c","/system/bin/getevent -q & p=$!; echo $p; cat >/dev/null; kill -TERM $p 2>/dev/null; wait $p"]);c}
                else if args[0]=="regionlog"{let mut c=Command::new("/system/bin/sh");c.args(["-c", "date; echo \\\"Release: $(getprop ro.build.version.release)\\\"; echo \\\"SDK: $(getprop ro.build.version.sdk)\\\"; echo 'list:'; ls -l /proc; for f in /proc/*; do echo \\\"cat $f/maps:\\\"; cat \\\"$f/maps\\\" 2>/dev/null; done"]);c}
                else{let mut c=Command::new(child_exe);c.args(&args);c};
            let Ok(mut child)=command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() else{return};
            let Some(mut child_in)=child.stdin.take() else{return};let Some(mut child_out)=child.stdout.take() else{return};let Some(mut child_err)=child.stderr.take() else{return};
            let mut to_child=match client.try_clone(){Ok(s)=>s,Err(_)=>return};
            let input_thread=std::thread::spawn(move||{forward_stdin(&mut to_child,&mut child_in);});
            let from_child=match client.try_clone(){Ok(s)=>s,Err(_)=>return};let writer=Arc::new(Mutex::new(from_child));
            let stdout_writer=writer.clone();let output_thread=std::thread::spawn(move||forward_frames(&mut child_out,&stdout_writer,false));
            let stderr_writer=writer.clone();let error_thread=std::thread::spawn(move||forward_frames(&mut child_err,&stderr_writer,true));
            let status=match child.wait(){Ok(s)=>s.code().unwrap_or(1),Err(_)=>1};
            let _=client.shutdown(std::net::Shutdown::Read);
            let _=input_thread.join();let _=output_thread.join();let _=error_thread.join();
            let _=client.write_all(&u32::MAX.to_le_bytes());let _=client.write_all(&status.to_le_bytes());let _=client.flush();
        });
    }
    Ok(())
}

/// Forwards client bytes to a helper's stdin with plain read/write calls. Do not use io::copy here: for
/// socket-to-pipe it uses splice(), which holds the pipe lock while waiting for more socket data, so the
/// helper blocks uninterruptibly (state D) reading a request that has already arrived.
#[cfg(unix)]
fn forward_stdin(from:&mut impl Read,to:&mut impl Write){
    let mut buf=vec![0u8;65536];
    loop{
        match from.read(&mut buf){
            Ok(0)=>return,
            Ok(n)=>if to.write_all(&buf[..n]).is_err(){return;},
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},
            Err(_)=>return,
        }
    }
}

#[cfg(unix)]
fn forward_frames(input:&mut impl Read,writer:&std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,stderr:bool){
    let mut buf=vec![0u8;4+65536];
    loop{
        let n=match input.read(&mut buf[4..]){Ok(0)|Err(_)=>break,Ok(n)=>n};
        let len=(n as u32)|if stderr{0x8000_0000}else{0};
        buf[0..4].copy_from_slice(&len.to_le_bytes());
        let Ok(mut out)=writer.lock()else{break};
        if out.write_all(&buf[..4+n]).is_err(){break;}
    }
}

fn collect_list()->io::Result<Vec<u8>> {
    use std::fmt::Write as _;
    let mut out=String::with_capacity(8192);
    for path in fs::read_dir("/proc")?.flatten() {
        if let Ok(pid)=path.file_name().to_string_lossy().parse::<u32>() {
            if let (Ok(cmd),Ok(token))=(fs::read(path.path().join("cmdline")),start(pid)) {
                let name=String::from_utf8_lossy(cmd.split(|&b|b==0).next().unwrap_or_default()).replace(['\n','\r','\t']," ");
                if !name.is_empty() {
                    let mut ident=[0u8;5];
                    let arch=fs::File::open(format!("/proc/{pid}/exe")).and_then(|mut f|f.read_exact(&mut ident))
                        .ok().filter(|_|ident[..4]==[0x7f,b'E',b'L',b'F']).map(|_|match ident[4]{2=>"x64",1=>"x32",_=>"unknown"}).unwrap_or("unknown");
                    let status=fs::read_to_string(format!("/proc/{pid}/status")).ok();
                    let rss=status.as_deref().and_then(|s|s.lines().find(|l|l.starts_with("VmRSS:")))
                        .and_then(|s|s.split_whitespace().nth(1).and_then(|v|v.parse::<u64>().ok())).unwrap_or(0);
                    let uid=status.as_deref().and_then(|s|s.lines().find(|l|l.starts_with("Uid:")))
                        .and_then(|s|s.split_whitespace().nth(1).and_then(|v|v.parse::<u32>().ok())).unwrap_or(0);
                    let _=writeln!(out,"{pid}\t{token}\t{name}\t{arch}\t{rss}\t{uid}");
                }
            }
        }
    }
    Ok(out.into_bytes())
}

fn number(s:&str)->io::Result<u64> {s.parse().map_err(|_|io::ErrorKind::InvalidInput.into())}

#[path="../process_group.rs"] mod process_group;
#[path="../process_script.rs"] mod process_script;

fn find_pc_game_icon(pid: u32, app_id: &str) -> Option<Vec<u8>> {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let mut roots: Vec<String> = Vec::new();
    for line in maps.lines() {
        if let Some(at) = line.find("/files/linuxfs/") {
            if let Some(start) = line[..at].rfind(' ') {
                let root = format!("{}/files/linuxfs", &line[start + 1..at]);
                if !roots.contains(&root) { roots.push(root); }
            }
        }
    }
    let env = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
    let mut home_rel = String::from("root");
    let mut steam_compat = String::new();
    for entry in env.split(|&b| b == 0) {
        if let Ok(s) = std::str::from_utf8(entry) {
            if let Some(v) = s.strip_prefix("HOME=") { home_rel = v.trim_start_matches('/').to_string(); }
            else if let Some(v) = s.strip_prefix("STEAM_COMPAT_CLIENT_INSTALL_PATH=") { steam_compat = v.trim_start_matches('/').to_string(); }
        }
    }
    let valid_img = |b: &[u8]| b.starts_with(b"\x89PNG\r\n\x1a\n") || b.starts_with(b"\xff\xd8\xff");
    if !app_id.is_empty() && app_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        for r in &roots {
            let mut bases = vec![format!("{r}/{home_rel}/.local/share/Steam/appcache/librarycache")];
            if !steam_compat.is_empty() { bases.push(format!("{r}/{steam_compat}/appcache/librarycache")); }
            for base in bases {
                for name in [format!("{app_id}_icon.jpg"), format!("{app_id}_icon.png"), format!("{app_id}_header.jpg"), format!("{app_id}_library_600x900.jpg")] {
                    if let Ok(b) = fs::read(format!("{base}/{name}")) { if b.len() <= 2 * 1024 * 1024 && valid_img(&b) { return Some(b); } }
                }
                if let Ok(dir) = fs::read_dir(format!("{base}/{app_id}")) {
                    let mut best: Option<Vec<u8>> = None;
                    for ent in dir.flatten() {
                        let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                        if !(fname.ends_with(".png") || fname.ends_with(".jpg") || fname.ends_with(".jpeg")) { continue; }
                        if let Ok(b) = fs::read(ent.path()) {
                            if b.len() <= 2 * 1024 * 1024 && valid_img(&b) {
                                if fname.contains("icon") { return Some(b); }
                                if best.is_none() { best = Some(b); }
                            }
                        }
                    }
                    if best.is_some() { return best; }
                }
            }
        }
    }
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for ent in fds.flatten() {
            if let Ok(target) = fs::read_link(ent.path()) {
                let s = target.to_string_lossy();
                if s.to_ascii_lowercase().ends_with(".exe") {
                    if let Some(png) = extract_exe_png_icon(&target) { return Some(png); }
                }
            }
        }
    }
    None
}
fn extract_exe_png_icon(path: &std::path::Path) -> Option<Vec<u8>> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len().min(32 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    let magic = b"\x89PNG\r\n\x1a\n";
    let end_tag = b"IEND\xaeB`\x82";
    let mut pos = 0;
    let mut best: Option<Vec<u8>> = None;
    while let Some(off) = buf[pos..].windows(magic.len()).position(|w| w == magic) {
        let start = pos + off;
        if let Some(e) = buf[start..].windows(end_tag.len()).position(|w| w == end_tag) {
            let end = start + e + end_tag.len();
            if end - start <= 512 * 1024 && best.as_ref().is_none_or(|b| end - start > b.len()) {
                best = Some(buf[start..end].to_vec());
            }
            pos = end;
        } else { break; }
    }
    best
}
fn main() {

    if let Err(e)=run() {eprintln!("{e}");std::process::exit(1);}

}

fn run()->io::Result<()> {

    let args:Vec<_>=std::env::args().skip(1).collect();

    if args.first().map(String::as_str)==Some("advancedfixture"){return process_numeric_selftest::fixture_for(process_advanced_selftest::GOLDEN);}
    if args.first().map(String::as_str)==Some("numericfixture") {return process_numeric_selftest::fixture();}

    if args.first().map(String::as_str)==Some("fixture") {

        let bytes=vec![7u8;64];

        let pid=std::process::id();

        let address=bytes.as_ptr() as u64;

        // Android heap pointers can carry a top-byte tag; /proc maps use untagged addresses.

        #[cfg(target_os="android")]

        let address=address & 0x00ff_ffff_ffff_ffff;

        println!("{pid} {} {}",start(pid)?,address);

        io::stdout().flush()?;

        let mut end=String::new();io::stdin().read_line(&mut end)?;

        std::hint::black_box(bytes);return Ok(());

    }

    if args.first().map(String::as_str)==Some("selftest") {return selftest();}

    if args.first().map(String::as_str)==Some("rootbridge") {
        if args.len()!=3{return Err(io::ErrorKind::InvalidInput.into());}
        #[cfg(unix)] {return root_bridge(&args[1],number(&args[2])? as u32);}
        #[cfg(not(unix))] {return Err(io::ErrorKind::Unsupported.into());}
    }

    if args.first().map(String::as_str)==Some("list") {
        io::stdout().write_all(&collect_list()?)?;
        return Ok(());
    }

    if args.len()<3 {return Err(io::ErrorKind::InvalidInput.into());}

    let pid=number(&args[1])? as u32;

    if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted. Select it again."));}

    if args[0]=="watch" {
        let mut mem=process_target::TargetMem::open(pid,false)?;
        let mut input=io::BufReader::new(io::stdin().lock());
        let mut output=io::BufWriter::new(io::stdout().lock());
        while let Some(rows)=process_live::request(&mut input)? {
            if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted."));}
            let regions=process_scan::ranges(&fs::read_to_string(format!("/proc/{pid}/maps"))?)?;
            let reply=process_live::response(&mut mem,&rows,&regions);
            if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted."));}
            output.write_all(&reply)?;output.flush()?;
        }
        return Ok(());
    }
    if args[0]=="daemon" {
        use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
        let mut mem_ro=process_target::TargetMem::open(pid,false)?;
        let mut mem_rw:Option<process_target::TargetMem>=None;
        let mut breakpoints=std::collections::BTreeMap::<u64,PersistentBreakpoint>::new();
        let mut input=io::BufReader::new(io::stdin().lock());
        let mut output=io::BufWriter::new(io::stdout().lock());
        loop {
            let mut op_len=[0u8;1];
            match input.read_exact(&mut op_len) {
                Ok(())=>{}
                Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>break,
                Err(e)=>return Err(e),
            }
            if op_len[0]==0 {break;}
            let mut op_bytes=vec![0u8;op_len[0] as usize];input.read_exact(&mut op_bytes)?;
            let op=String::from_utf8(op_bytes).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"Invalid op"))?;
            let mut hdr=[0u8;20];input.read_exact(&mut hdr)?;
            let arg1=u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let arg2=u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            let plen=u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
            if plen>32*1024*1024 {return Err(io::Error::new(io::ErrorKind::InvalidInput,"Payload too large"));}
            let mut payload=vec![0u8;plen];
            if plen>0 {input.read_exact(&mut payload)?;}
            let res:io::Result<Vec<u8>>=(|| {
                if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted. Select it again."));}
                match op.as_str() {
                    "dbg_break_start"=>{
                        let address=arg1;
                        if address&3!=0{return Err(io::Error::new(io::ErrorKind::InvalidInput,"ARM64 breakpoint address must be 4-byte aligned."));}
                        if breakpoints.contains_key(&address){return Err(io::Error::new(io::ErrorKind::AlreadyExists,"A persistent breakpoint is already installed at this address."));}
                        if !breakpoints.is_empty(){return Err(io::Error::new(io::ErrorKind::WouldBlock,"Only one persistent software breakpoint can be active in this target."));}
                        let valid=fs::read_to_string(format!("/proc/{pid}/maps"))?.lines().any(|line|{
                            let mut f=line.split_whitespace();let bounds=f.next().unwrap_or("");let perms=f.next().unwrap_or("");
                            let Some((lo,hi))=bounds.split_once('-') else{return false};
                            match (u64::from_str_radix(lo,16),u64::from_str_radix(hi,16)){(Ok(lo),Ok(hi))=>perms.contains('x')&&address>=lo&&address.checked_add(4).is_some_and(|end|end<=hi),_=>false}
                        });
                        if !valid{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Breakpoint address is not in an executable mapping."));}
                        let stop=Arc::new(AtomicBool::new(false));let hits=Arc::new(AtomicU64::new(0));let error=Arc::new(std::sync::Mutex::new(None));
                        let (worker_stop,worker_hits,worker_error)=(stop.clone(),hits.clone(),error.clone());let expected=args[2].clone();
                        let worker=std::thread::Builder::new().name(format!("ce-break-{address:x}")).spawn(move||{
                            while !worker_stop.load(Ordering::Acquire){
                                match debugger::linux::software_breakpoint(pid,&expected,address,300){
                                    Ok(Some(_))=>{worker_hits.fetch_add(1,Ordering::Relaxed);}
                                    Ok(None)=>{}
                                    Err(e)=>{if let Ok(mut slot)=worker_error.lock(){*slot=Some(e.to_string());}break;}
                                }
                            }
                        })?;
                        breakpoints.insert(address,PersistentBreakpoint{stop,hits,error,worker:Some(worker)});
                        Ok(format!("Persistent ARM64 software breakpoint active at 0x{address:X}.\n").into_bytes())
                    }
                    "dbg_break_stop"=>{
                        let address=arg1;
                        let mut bp=breakpoints.remove(&address).ok_or_else(||io::Error::new(io::ErrorKind::NotFound,"No persistent breakpoint is active at that address."))?;
                        bp.stop.store(true,Ordering::Release);if let Some(worker)=bp.worker.take(){worker.join().map_err(|_|io::Error::other("Breakpoint worker stopped unexpectedly."))?;}
                        Ok(format!("Persistent breakpoint at 0x{address:X} removed; {} hit(s).\n",bp.hits.load(Ordering::Relaxed)).into_bytes())
                    }
                    "dbg_break_status"=>{
                        if breakpoints.is_empty(){Ok(b"No persistent software breakpoint is active.\n".to_vec())}else{
                            let mut out=String::new();for (address,bp) in &breakpoints{let err=bp.error.lock().ok().and_then(|e|e.clone());use std::fmt::Write as _;let _=writeln!(out,"0x{address:X}: {} hit(s){}",bp.hits.load(Ordering::Relaxed),err.map(|e|format!("; stopped: {e}")).unwrap_or_default());}Ok(out.into_bytes())
                        }
                    }
                    "dbg_break_stop_all"=>{
                        let mut count=0;for (_,mut bp) in std::mem::take(&mut breakpoints){bp.stop.store(true,Ordering::Release);if let Some(worker)=bp.worker.take(){let _=worker.join();}count+=1;}Ok(format!("Stopped {count} persistent breakpoint(s).\n").into_bytes())
                    }
                    "maps"=>Ok(fs::read_to_string(format!("/proc/{pid}/maps"))?.into_bytes()),
                    "regions"=>{
                        use std::fmt::Write as _;
                        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
                        let regions=process_regions::parse(&maps)?;
                        if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted."));}
                        let mut out=String::new();
                        for r in regions {let _=writeln!(out,"{}\t{:x}\t{:x}\t{}\t{}",r.label,r.start,r.end,r.access,r.name);}
                        Ok(out.into_bytes())
                    }
                    "read"=>{
                        let len=arg2 as usize;
                        if len==0 || len>16*1024*1024 {return Err(io::ErrorKind::InvalidInput.into());}
                        let mut buf=vec![0u8;len];
                        let mut read_res=(|| { mem_ro.seek(SeekFrom::Start(arg1))?; mem_ro.read_exact(&mut buf) })();
                        if matches!(&read_res, Err(e) if e.raw_os_error()==Some(5)) {
                            mem_ro.refresh_windows();
                            read_res=(|| { mem_ro.seek(SeekFrom::Start(arg1))?; mem_ro.read_exact(&mut buf) })();
                        }
                        read_res?;
                        Ok(buf)
                    }
                    "hold"=>{
                        let len=arg2 as usize;
                        if ![1,2,4,8].contains(&len) || payload.len()!=len {return Err(io::ErrorKind::InvalidInput.into());}
                        if mem_rw.is_none() {mem_rw=Some(process_target::TargetMem::open(pid,true)?);}
                        let mem=mem_rw.as_mut().unwrap();
                        let mut hold_res=(|| {
                            mem.seek(SeekFrom::Start(arg1))?;mem.write_all(&payload)?;
                            mem.seek(SeekFrom::Start(arg1))?;let mut actual=vec![0u8;len];mem.read_exact(&mut actual)?;
                            if actual!=payload {return Err(io::Error::other("Freeze readback differs."));}
                            Ok(())
                        })();
                        if matches!(&hold_res, Err(e) if e.raw_os_error()==Some(5)) {
                            mem.refresh_windows();
                            hold_res=(|| {
                                mem.seek(SeekFrom::Start(arg1))?;mem.write_all(&payload)?;
                                mem.seek(SeekFrom::Start(arg1))?;let mut actual=vec![0u8;len];mem.read_exact(&mut actual)?;
                                if actual!=payload {return Err(io::Error::other("Freeze readback differs."));}
                                Ok(())
                            })();
                        }
                        hold_res?;
                        Ok(b"OK\n".to_vec())
                    }
                    "patch"=>{
                        let len=arg2 as usize;
                        if len==0 || len>16*1024*1024 || payload.len()!=len*2 {return Err(io::ErrorKind::InvalidInput.into());}
                        if mem_rw.is_none() {mem_rw=Some(process_target::TargetMem::open(pid,true)?);}
                        let mem=mem_rw.as_mut().unwrap();
                        let expected=&payload[..len];let after=&payload[len..];
                        let mut patch_res=patch_mem(mem,arg1,expected,after,"Memory write was rejected or reverted by the target.");
                        if matches!(&patch_res, Err(e) if e.raw_os_error()==Some(5)) {
                            mem.refresh_windows();
                            patch_res=patch_mem(mem,arg1,expected,after,"Memory write was rejected or reverted by the target.");
                        }
                        patch_res?;
                        Ok(b"OK\n".to_vec())
                    }
                    _=>Err(io::ErrorKind::InvalidInput.into()),
                }
            })();
            match res {
                Ok(data)=>{output.write_all(&[0])?;output.write_all(&(data.len() as u32).to_le_bytes())?;output.write_all(&data)?;},
                Err(e)=>{let msg=e.to_string().into_bytes();output.write_all(&[1])?;output.write_all(&(msg.len() as u32).to_le_bytes())?;output.write_all(&msg)?;},
            }
            output.flush()?;
        }
        return Ok(());
    }

    if args[0]=="regions" {let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;let regions=process_regions::parse(&maps)?;if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}for r in regions{println!("{}\t{:x}\t{:x}\t{}\t{}",r.label,r.start,r.end,r.access,r.name);}return Ok(());}

    if args[0]=="dbg_regs" || args[0]=="dbg_step" {
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
        #[cfg(any(target_os="android",target_os="linux"))]
        {
            let regs=debugger::linux::attach_and_read_regs(pid, args[0]=="dbg_step")?;
            let threads=debugger::linux::list_threads(pid);
            let mut stack=Vec::new();
            if let Ok(mut mem)=process_target::TargetMem::open(pid,false) {
                let mut buf=[0u8;64];
                if mem.seek(SeekFrom::Start(regs.sp)).is_ok() && mem.read_exact(&mut buf).is_ok() {
                    for chunk in buf.chunks_exact(8) {
                        stack.push(u64::from_le_bytes(chunk.try_into().unwrap()));
                    }
                }
            }
            print!("{}", debugger::format_regs(pid, &regs, &threads, &stack));
        }
        return Ok(());
    }

    if args[0]=="dbg_watch" {
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
        let addr=number(&args[3])?;
        let config=number(&args[4])?;let (ms,width,access)=if config&(1<<30)!=0{((config>>8)&0xffff,(config&0xf)as u8,((config>>4)&3)as u8)}else{(config,4,3)};
        #[cfg(any(target_os="android",target_os="linux"))]
        {
            let hits=debugger::linux::watch_address(pid, addr, ms,width,access)?;
            print!("{}", debugger::format_watch_hits(addr, &hits));
        }
        return Ok(());
    }

    if args[0]=="dbg_break" {
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
        let addr=number(&args[3])?;let ms=number(&args[4])?;
        #[cfg(any(target_os="android",target_os="linux"))]
        {
            match debugger::linux::software_breakpoint(pid,&args[2],addr,ms)? {
                Some(pc)=>println!("Software breakpoint hit at PC 0x{pc:016X}; original instruction restored and single-stepped."),
                None=>println!("Software breakpoint at 0x{addr:X}: no hit during the bounded window; original instruction restored."),
            }
        }
        return Ok(());
    }

    if args[0]=="aacompile" {
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
        let arch=number(&args[3])? as usize;
        if arch>4{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Unsupported assembler architecture."));}
        let mut input=io::BufReader::new(io::stdin());let mut n=[0;4];input.read_exact(&mut n)?;let len=u32::from_le_bytes(n) as usize;
        if len==0||len>1024*1024{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Auto Assembler script must be 1..1024 KiB."));}
        let mut source=vec![0;len];input.read_exact(&mut source)?;let source=String::from_utf8(source).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"Auto Assembler script must be UTF-8."))?;
        let mut count=[0;4];input.read_exact(&mut count)?;let count=u32::from_le_bytes(count) as usize;if count>256{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Too many Auto Assembler allocations."));}
        let mut aa_allocations=std::collections::HashMap::<String,(u64,usize)>::new();
        for _ in 0..count{let mut n=[0;2];input.read_exact(&mut n)?;let n=u16::from_le_bytes(n) as usize;if n==0||n>128{return Err(io::Error::new(io::ErrorKind::InvalidInput,"Invalid allocation name."));}
            let mut name=vec![0;n];input.read_exact(&mut name)?;let name=String::from_utf8(name).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"Invalid allocation name."))?;
            let mut address=[0;8];input.read_exact(&mut address)?;let address=u64::from_le_bytes(address);let mut size=[0;8];input.read_exact(&mut size)?;let size=usize::try_from(u64::from_le_bytes(size)).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"Invalid allocation size."))?;
            if address==0||size==0||aa_allocations.insert(name.to_ascii_lowercase(),(address,size)).is_some(){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Invalid or duplicate allocation record."));}}
        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let regions=process_regions::parse(&maps)?.into_iter().filter(|r|r.access.contains('r')).collect::<Vec<_>>();
        let mut mem=process_target::TargetMem::open(pid,true)?;
        let plan=crate::auto_assembler::compile_auto_assembler(&source,arch,&mut |module,pattern|{
            let pattern=crate::auto_assembler::parse_aob(pattern).ok()?;
            let selected=if let Some(module)=module {
                let module=module.to_ascii_lowercase();
                regions.iter().filter(|r|{
                    let base=r.name.rsplit('/').next().unwrap_or(&r.name).trim_end_matches(" (deleted)").to_ascii_lowercase();
                    base==module||base.starts_with(&(module.clone()+"!"))
                }).map(|r|(r.start,r.end)).collect::<Vec<_>>()
            }else{regions.iter().map(|r|(r.start,r.end)).collect::<Vec<_>>()};
            process_aob::first(&mut mem,&selected,&pattern,Some(1)).ok()?.rows.first().map(|row|row.address)
        },&mut |name,size,near|aa_allocations.get(&name.to_ascii_lowercase()).filter(|(address,allocated)|*allocated>=size&&near.is_none_or(|hint|hint.abs_diff(*address)<=i32::MAX as u64)).map(|(address,_)|*address)).map_err(io::Error::other)?;
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted during assembly."));}
        use std::fmt::Write as _;let mut out=String::new();
        for p in plan.enable{let hex:String=p.bytes.iter().map(|b|format!("{b:02X}")).collect();let _=writeln!(out,"E\t{:x}\t{hex}",p.address);}
        for p in plan.disable{let hex:String=p.bytes.iter().map(|b|format!("{b:02X}")).collect();let _=writeln!(out,"D\t{:x}\t{hex}",p.address);}
        print!("{out}");return Ok(());
    }
    if args[0]=="veh_watch" {
        return Err(io::Error::new(io::ErrorKind::Unsupported,
            "In-process VEH/page-guard debugging is not implemented on Android/Linux; use the hardware watchpoint command."));
    }

    if args[0]=="ceserver" {
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted."));}
        let port:u16=number(&args[3])?.try_into().map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"Invalid ceserver port."))?;
        if port<1024{return Err(io::Error::new(io::ErrorKind::InvalidInput,"ceserver port must be 1024..65535."));}
        struct LiveCeProcess { pid:u32, token:String, mem:process_target::TargetMem }
        struct LiveCeTarget { handles:std::collections::HashMap<i32,LiveCeProcess>, next_handle:i32, target:u32 }
        impl ceserver::CeTarget for LiveCeTarget {
            fn open_process(&mut self, pid: i32) -> Option<i32> {
                let pid:u32=pid.try_into().ok()?;
                // Root access stays limited to the process the user attached in RetroShark.
                if pid!=self.target{return None;}
                let token=start(pid).ok()?;
                let mem=process_target::TargetMem::open(pid,true).ok()?;
                if start(pid).ok().as_deref()!=Some(token.as_str()){return None;}
                let first=self.next_handle.max(1);
                let mut handle=first;
                while self.handles.contains_key(&handle){handle=handle.wrapping_add(1).max(1);if handle==first{return None;}}
                self.next_handle=handle.wrapping_add(1).max(1);
                self.handles.insert(handle,LiveCeProcess{pid,token,mem});
                Some(handle)
            }
            fn close_handle(&mut self, h: i32) { self.handles.remove(&h); }
            fn read_memory(&mut self, h: i32, addr: u64, size: u32) -> io::Result<Vec<u8>> {
                let p=self.handles.get_mut(&h).ok_or_else(||io::Error::other("Invalid process handle"))?;
                if start(p.pid)?.as_str()!=p.token.as_str(){return Err(io::Error::other("Process restarted; reopen it."));}
                let m=&mut p.mem;
                m.seek(SeekFrom::Start(addr))?;
                let mut buf = vec![0u8; size as usize];
                m.read_exact(&mut buf)?;
                Ok(buf)
            }
            fn write_memory(&mut self, h: i32, addr: u64, data: &[u8]) -> io::Result<u32> {
                let p=self.handles.get_mut(&h).ok_or_else(||io::Error::other("Invalid process handle"))?;
                if start(p.pid)?.as_str()!=p.token.as_str(){return Err(io::Error::other("Process restarted; reopen it."));}
                let m=&mut p.mem;
                m.seek(SeekFrom::Start(addr))?;
                let mut before=vec![0u8;data.len()];m.read_exact(&mut before)?;
                m.seek(SeekFrom::Start(addr))?;
                let failure=match m.write_all(data) {
                    Err(e)=>Some(format!("Remote write failed: {e}")),
                    Ok(())=>{
                        let verify=m.seek(SeekFrom::Start(addr)).and_then(|_|{let mut actual=vec![0u8;data.len()];m.read_exact(&mut actual)?;Ok(actual)});
                        match verify {Ok(actual) if actual==data=>None,Ok(_)=>Some("Write readback mismatch".to_string()),Err(e)=>Some(format!("Write readback failed: {e}"))}
                    }
                };
                if let Some(reason)=failure{
                    let restored=m.seek(SeekFrom::Start(addr)).and_then(|_|m.write_all(&before)).and_then(|_|m.seek(SeekFrom::Start(addr)).map(|_|())).and_then(|_|{let mut actual=vec![0u8;before.len()];m.read_exact(&mut actual)?;if actual==before{Ok(())}else{Err(io::Error::other("rollback readback mismatch"))}});
                    if restored.is_err(){return Err(io::Error::other(format!("{reason}; rollback failed: {}",restored.unwrap_err())));}
                    return Err(io::Error::other(format!("{reason}; original bytes restored.")));
                }
                if start(p.pid)?.as_str()!=p.token.as_str(){return Err(io::Error::other("Target process exited during write verification."));}
                Ok(data.len() as u32)
            }
            fn virtual_query(&mut self, h: i32, addr: u64) -> Option<ceserver::CeRegionInfo> {
                let p=self.handles.get(&h)?;
                if start(p.pid).ok().as_deref()!=Some(p.token.as_str()){return None;}
                let maps = fs::read_to_string(format!("/proc/{}/maps",p.pid)).ok()?;
                let regs = process_regions::parse(&maps).ok()?;
                let r = regs.into_iter().find(|r| addr >= r.start && addr < r.end)?;
                let read=r.access.contains('r');let write=r.access.contains('w');let exec=r.access.contains('x');
                let protection=match(read,write,exec){(true,true,true)=>0x40,(true,false,true)=>0x20,(false,_,true)=>0x10,(true,true,false)=>0x04,(true,false,false)=>0x02,_=>0x01};
                let mem_type=if r.name.ends_with(".so")||r.name.ends_with(".so (deleted)"){0x01000000}else if r.name.starts_with('/')||r.name.starts_with("/memfd:"){0x00040000}else{0x00020000};
                Some(ceserver::CeRegionInfo { base: r.start, size: r.end - r.start, protection, mem_type })
            }
            fn list_processes(&mut self) -> Vec<ceserver::CeProcessInfo> {
                let mut out = Vec::new();
                if let Ok(rd) = fs::read_dir("/proc") {
                    for ent in rd.flatten() {
                        if let Ok(p) = ent.file_name().to_string_lossy().parse::<i32>() {
                            let name = fs::read_to_string(format!("/proc/{p}/comm")).unwrap_or_default().trim().to_string();
                            if p as u32==self.target && !name.is_empty() { out.push(ceserver::CeProcessInfo { pid: p, name }); }
                        }
                    }
                }
                out
            }
            fn list_modules(&mut self, pid: i32) -> Vec<ceserver::CeModuleInfo> {
                let mut out = Vec::new();
                if pid as u32!=self.target {return out;}
                if let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) {
                    if let Ok(regs) = process_regions::parse(&maps) {
                        for r in regs {
                            if r.name.ends_with(".so") {
                                out.push(ceserver::CeModuleInfo { base: r.start, size: (r.end - r.start).min(u32::MAX as u64) as u32, name: r.name });
                            }
                        }
                    }
                }
                out
            }
        }
        let listener=std::net::TcpListener::bind(("127.0.0.1",port))?;
        println!("ceserver listening on 127.0.0.1:{port}");
        // The server must not outlive the attached game.
        let expected=args[2].clone();
        std::thread::spawn(move||loop{
            std::thread::sleep(std::time::Duration::from_secs(2));
            if start(pid).ok().as_deref()!=Some(expected.as_str()){std::process::exit(0);}
        });
        for incoming in listener.incoming(){
            let Ok(stream)=incoming else {continue};
            // Any app can reach a loopback port, so accept only adb-forwarded (shell) or root connections.
            let Ok(peer)=stream.peer_addr().map(|a|a.port()) else {continue};
            let uid=fs::read_to_string("/proc/net/tcp").ok().and_then(|t|loopback_uid(&t,peer,port));
            if !matches!(uid,Some(0|2000)){continue;}
            let mut reader=io::BufReader::new(stream.try_clone()?);
            let mut writer=io::BufWriter::new(stream);
            let mut ce=LiveCeTarget { handles:std::collections::HashMap::new(), next_handle:1000, target:pid };
            let (mut procs,mut mods,mut pc,mut mc)=(Vec::new(),Vec::new(),0,0);
            loop{match ceserver::handle_command(&mut reader,&mut writer,&mut ce,&mut procs,&mut mods,&mut pc,&mut mc){Ok(true)=>{},Ok(false)=>break,Err(_)=>break}}
        }
        return Ok(());
    }

    if args[0]=="luarun" {
        // SR-01..04: stdin = u32 name length, name, u32 source length, source, then app replies one JSON line per request.
        let mut input=io::BufReader::new(io::stdin());
        let mut read_block=|limit:usize|->io::Result<String>{let mut n=[0;4];input.read_exact(&mut n)?;let n=u32::from_le_bytes(n) as usize;if n>limit{return Err(io::Error::other("Script is too large."));}let mut b=vec![0;n];input.read_exact(&mut b)?;String::from_utf8(b).map_err(|_|io::Error::other("Script must be UTF-8 text."))};
        let name=read_block(256)?;let source=read_block(8*1024*1024)?;drop(read_block);
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}
        let token=args[2].clone();let mem=process_target::TargetMem::open(pid,true)?;
        let target=process_script::Target{pid,maps_path:format!("/proc/{pid}/maps"),mem,check:Box::new(move||if start(pid)?!=token{Err(io::Error::other("Process restarted. Select it again."))}else{Ok(())})};
        // SR-04: the app's current Search results follow the source (u32 count, u8 types, 17-byte rows); absent for older callers.
        let (seed,types)=process_script::read_seed(&mut input,2_000_000)?;
        let skip=args.get(5).and_then(|s|s.parse::<u8>().ok()).unwrap_or(0).min(2);
        return process_script::run_with_skip(target,Box::new(process_script::Stdio{input,output:io::stdout()}),&name,&source,seed,types,skip);
    }
    if args[0]=="maps" {print!("{}",fs::read_to_string(format!("/proc/{pid}/maps"))?);return Ok(());}
    if args[0]=="gameicon" {
        let app_id=args.get(3).map(String::as_str).unwrap_or("");
        if let Some(bytes)=find_pc_game_icon(pid,app_id){io::stdout().write_all(&bytes)?;}
        return Ok(());
    }
    if args[0]=="gameid"||args[0]=="gameidfull" {
        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let det=game_id::detect(pid,&maps);
        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}
        println!("{}",det.to_json());
        // gameidfull also returns the region catalog and raw maps read for this detection, so the
        // workspace can pick its first memory page without spawning `regions` and `maps` again.
        if args[0]=="gameidfull"{
            println!("--REGIONS--");
            for r in process_regions::parse(&maps)?{println!("{}\t{:x}\t{:x}\t{}\t{}",r.label,r.start,r.end,r.access,r.name);}
            println!("--MAPS--");
            print!("{maps}");
        }
        return Ok(());
    }

    if matches!(args[0].as_str(),"batchpatch"|"sequencepatch") {

        let patches=if args[0]=="sequencepatch"{process_patch::read_sequence(&mut io::stdin())?}else{process_patch::read(&mut io::stdin())?};

        let mut mem=process_target::TargetMem::open(pid,true)?;

        if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted."));}

        process_patch::apply(&mut mem,&patches)?;

        println!("OK");return Ok(());

    }

    if args[0]=="signal" {

        if args.len()!=5 || !matches!(args[3].as_str(),"stop"|"cont"){return Err(io::ErrorKind::InvalidInput.into());}

        let flag=if args[3]=="stop" {"-STOP"}else{"-CONT"};

        if !std::process::Command::new("/system/bin/kill").args([flag,&pid.to_string()]).status()?.success(){

            return Err(io::Error::other("Could not change target pause state."));

        }

        std::thread::sleep(std::time::Duration::from_millis(100));

        let stat=fs::read_to_string(format!("/proc/{pid}/stat"))?;

        let state=stat.rsplit_once(") ").and_then(|(_,rest)|rest.chars().next()).unwrap_or('?');

        let stopped=matches!(state,'T'|'t');

        if (args[3]=="stop")!=stopped {

            if args[3]=="stop" {

                let _=std::process::Command::new("/system/bin/kill").args(["-CONT",&pid.to_string()]).status();

            }

            return Err(io::Error::other("Target did not retain the requested pause state."));

        }

        println!("OK");return Ok(());

    }

    if matches!(args[0].as_str(),"advancedstream"|"advancedrefine") {

        if args.len()!=5{return Err(io::ErrorKind::InvalidInput.into());}

        let options=process_options::parse(&args[3])?;let mut input=io::stdin().lock();let mut length=[0;4];input.read_exact(&mut length)?;let length=u32::from_le_bytes(length)as usize;if length==0||length>65536{return Err(io::Error::other("Query must contain 1-65536 UTF-8 bytes."));}let mut bytes=vec![0;length];input.read_exact(&mut bytes)?;let text=std::str::from_utf8(&bytes).map_err(|_|io::ErrorKind::InvalidInput)?;

        let query=process_advanced::Query::parse(text,&options)?;

        if args[0]=="advancedstream"&&matches!(options.op,4..=7|11..=15){return Err(io::Error::other("Changed-value search requires an existing baseline."));}

        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;let mut regions=if let Some(module)=options.module.as_deref(){process_regions::module_ranges_filtered(&maps,module,options.writable,options.prot.writable,options.prot.executable,options.prot.private)?}else if let Some(mask)=options.regions{process_regions::ranges_filtered(&maps,mask,options.writable,options.prot.writable,options.prot.executable,options.prot.private)?}else{process_scan::ranges_filtered_with_protection(&maps,options.writable,options.game,options.prot.writable,options.prot.executable,options.prot.private)?};let readable=regions.clone();process_options::clip(&mut regions,options.range);let mut pages=None;if args[0]=="advancedstream"{let (kept,counted)=skip_pages_counted(pid,&regions,options.skip);regions=kept;pages=Some(counted);}let mut mem=process_target::TargetMem::open(pid,false)?;let mut out=io::BufWriter::new(io::stdout().lock());out.write_all(b"DSW3")?;out.write_all(&[query.types()])?;

        let stats=if args[0]=="advancedstream"{process_advanced::first(&query,&mut mem,&regions,&readable,&options,|rows|process_scan::stream_rows(&mut out,rows))?}else{process_advanced::refine(&query,&mut mem,&mut input,&regions,&readable,&options,|rows|process_scan::stream_rows(&mut out,rows))?};

        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}if stats.read==0&&args[0]=="advancedstream"&&pages.is_none_or(|p|p.kept>0){return Err(io::Error::other("No readable process memory."));}process_scan::stream_end(&mut out,&stats)?;if let Some(p)=pages{stream_pages(&mut out,&p)?;}out.flush()?;return Ok(());

    }

    if matches!(args[0].as_str(),"scanstream"|"refinestream") {

        if args.len()!=5{return Err(io::ErrorKind::InvalidInput.into());}

        let options=process_options::parse(&args[3])?;

        if args[0]=="scanstream"&&(4..=7).contains(&options.op){return Err(io::Error::other("Changed-value comparison requires an existing search."));}

        let numeric=process_query::Numeric::parse(&args[4],options.kind,options.op,options.big_endian,options.signed,options.types,options.encrypted)?.half_swapped(options.half_swapped);

        let plan=numeric.plan;let compare=numeric.compare;

        let patterns=plan.patterns;

        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;

        let mut regions=if let Some(mask)=options.regions{process_regions::ranges_filtered(&maps,mask,options.writable,options.prot.writable,options.prot.executable,options.prot.private)?}else{process_scan::ranges_filtered_with_protection(&maps,options.writable,options.game,options.prot.writable,options.prot.executable,options.prot.private)?};

        let readable=regions.clone();process_options::clip(&mut regions,options.range);let mut pages=None;if args[0]=="scanstream"{let (kept,counted)=skip_pages_counted(pid,&regions,options.skip);regions=kept;pages=Some(counted);}

        let mem=process_target::TargetMem::open(pid,false)?;

        let mut out=io::BufWriter::new(io::stdout().lock());out.write_all(b"DSW3")?;out.write_all(&[plan.types])?;

        let fast_align=options.fast_align as u64;
        let stats=if args[0]=="scanstream"{process_scan::first_stream_parallel(&mem,&regions,&readable,&patterns,options.aligned,options.limit,compare,|rows|if fast_align>1{let filtered:Vec<_>=rows.iter().filter(|r|r.address%fast_align==0).cloned().collect();process_scan::stream_rows(&mut out,&filtered)}else{process_scan::stream_rows(&mut out,rows)})?}

        else{process_scan::refine_stream_pid(pid as i32,&mem,&mut io::stdin().lock(),&regions,&readable,&patterns,compare,options.aligned,|rows|process_scan::stream_rows(&mut out,rows))?};

        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}

        if stats.read==0&&args[0]=="scanstream"&&pages.is_none_or(|p|p.kept>0){return Err(io::Error::other("No readable process memory."));}

        process_scan::stream_end(&mut out,&stats)?;if let Some(p)=pages{stream_pages(&mut out,&p)?;}out.flush()?;return Ok(());

    }

    if matches!(args[0].as_str(),"scanall"|"refineall"|"refreshall"|"aoball"|"aobrefine"|"groupall"|"grouprefine") {

        if args.len()!=5{return Err(io::ErrorKind::InvalidInput.into());}

        let options=process_options::parse(&args[3])?;

        let is_aob=args[0].starts_with("aob");let is_group=args[0].starts_with("group");if is_group&&options.op!=0{return Err(io::Error::other("Groups support equality only."));}

        if is_aob&&options.op!=0{return Err(io::Error::other("AoB supports equality only."));}

        if args[0]=="scanall" && (4..=7).contains(&options.op){return Err(io::Error::other("Changed-value comparison requires an existing search."));}

        let compare=process_scan::Compare{distance:0,op:options.op,big_endian:options.big_endian,half:options.half_swapped,signed:options.signed,auto_float:process_scan::auto_float_query(options.kind,&args[4]),key:args[4].split_once(':').map(|(_,key)|key.parse::<u64>()).transpose().map_err(|_|io::ErrorKind::InvalidInput)?.unwrap_or(0),..process_scan::Compare::EXACT};

        let signature=if is_aob{Some(process_aob::pattern(&mut io::stdin())?)}else{None};

        let patterns=if args[0]=="refreshall" || is_aob || is_group {Vec::new()}else{if options.op==9 {let (lo,hi)=args[4].split_once('~').ok_or_else(||io::Error::other("Use lower~upper for Between."))?;let mut p=process_scan::patterns_ordered(lo,options.kind,options.big_endian)?;p.extend(process_scan::patterns_ordered(hi,options.kind,options.big_endian)?);p}else{process_scan::patterns_ordered(&args[4],options.kind,options.big_endian)?}};
        let mut patterns=patterns;if options.half_swapped{for(_,p)in &mut patterns{process_scan::half_swap(p);}}

        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;

        let mut regions=if let Some(mask)=options.regions{process_regions::ranges_filtered(&maps,mask,options.writable,options.prot.writable,options.prot.executable,options.prot.private)?}else{process_scan::ranges_filtered_with_protection(&maps,options.writable,options.game,options.prot.writable,options.prot.executable,options.prot.private)?};

        process_options::clip(&mut regions,options.range);if matches!(args[0].as_str(),"scanall"|"aoball"|"groupall"){regions=skip_pages(pid,&regions,options.skip);}

        let mut mem=process_target::TargetMem::open(pid,false)?;

        let report=if is_group{let group=process_group::half_swapped(process_group::parse(&args[4],options.kind,options.big_endian)?,options.half_swapped);if args[0]=="groupall"{process_group::first(&mut mem,&regions,&group,options.aligned,options.limit)?}else{let rows=process_scan::read_rows(&mut io::stdin())?;process_group::refine(&mut mem,&regions,&group,&rows)?}}else if let Some(signature)=signature{

                if args[0]=="aoball"{process_aob::first(&mut mem,&regions,&signature,options.limit)?}

                else{let rows=process_scan::read_rows(&mut io::stdin())?;process_aob::refine(&mut mem,&regions,&signature,&rows)?}

            }else if args[0]=="scanall"{process_scan::first_query(&mut mem,&regions,&patterns,options.aligned,options.limit,compare)?}

            else{

                let mut rows=process_scan::read_rows(&mut io::stdin())?;

                if args[0]=="refreshall" {process_scan::refresh(&mut mem,&rows,&regions)?}

                else {

                    if options.aligned {rows.retain(|r|r.address % process_scan::alignment(r.kind)==0);}

                    process_scan::refine_query(&mut mem,&rows,&patterns,&regions,compare)?

                }

            };

        if start(pid)?!=args[2]{return Err(io::Error::other("Process restarted. Select it again."));}

        if report.read==0{return Err(io::Error::other("No readable process memory."));}

        process_scan::write_report(&mut io::BufWriter::new(io::stdout().lock()),&report)?;

        return Ok(());

    }

    if args.len()!=5 {return Err(io::ErrorKind::InvalidInput.into());}

    let address=number(&args[3])?;

    let length=number(&args[4])? as usize;

    if length==0 || length>16*1024*1024 {return Err(io::ErrorKind::InvalidInput.into());}

    let mut mem=process_target::TargetMem::open(pid,args[0]=="patch" || args[0]=="hold")?;

    mem.seek(SeekFrom::Start(address))?;

    let mut before=vec![0;length];mem.read_exact(&mut before)?;

    if args[0]=="read" {io::stdout().write_all(&before)?;return Ok(());}

    if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted. Select it again."));}

    if args[0]=="hold" {

        if ![1,2,4,8].contains(&length) {return Err(io::ErrorKind::InvalidInput.into());}

        let mut desired=vec![0;length];io::stdin().read_exact(&mut desired)?;

        mem.seek(SeekFrom::Start(address))?;mem.write_all(&desired)?;

        mem.seek(SeekFrom::Start(address))?;let mut actual=vec![0;length];mem.read_exact(&mut actual)?;

        if actual!=desired {return Err(io::Error::other("Freeze readback differs."));}

        println!("OK");return Ok(());

    }

    if args[0]!="patch" {return Err(io::ErrorKind::InvalidInput.into());}

    let mut expected=vec![0;length];let mut after=vec![0;length];

    io::stdin().read_exact(&mut expected)?;io::stdin().read_exact(&mut after)?;

    // Validate every edited byte before performing the first write.

    for i in 0..length {

        if expected[i]!=after[i] && before[i]!=expected[i] {

            return Err(io::Error::other("Value changed in the game. Refresh and retry."));

        }

    }

    write_coalesced_patch(&mut mem,address,&expected,&after)?;

    mem.seek(SeekFrom::Start(address))?;let mut actual=vec![0;length];mem.read_exact(&mut actual)?;

    if (0..length).any(|i|expected[i]!=after[i] && after[i]!=actual[i]) {

        return Err(io::Error::other("Readback differs. Refresh before retrying."));

    }

    println!("OK");Ok(())

}

fn write_coalesced_patch(mem:&mut process_target::TargetMem,address:u64,expected:&[u8],after:&[u8])->io::Result<()> {
    let mut i=0;
    while i<expected.len() {
        if expected[i]==after[i] { i+=1; continue; }
        let start=i;
        while i<expected.len() && expected[i]!=after[i] { i+=1; }
        mem.seek(SeekFrom::Start(address+start as u64))?;
        if let Err(e)=mem.write_all(&after[start..i]) {
            return Err(io::Error::other(format!("Write may be partial. Refresh before retrying: {e}")));
        }
    }
    Ok(())
}

fn patch_mem(mem:&mut process_target::TargetMem,address:u64,expected:&[u8],after:&[u8],readback_msg:&str)->io::Result<()> {
    let len=expected.len();
    mem.seek(SeekFrom::Start(address))?;let mut before=vec![0u8;len];mem.read_exact(&mut before)?;
    for i in 0..len {if expected[i]!=after[i] && before[i]!=expected[i] {return Err(io::Error::other("Value changed in the game. Refresh and retry."));}}
    write_coalesced_patch(mem,address,expected,after)?;
    mem.seek(SeekFrom::Start(address))?;let mut actual=vec![0u8;len];mem.read_exact(&mut actual)?;
    if (0..len).any(|i|expected[i]!=after[i] && after[i]!=actual[i]) {return Err(io::Error::other(readback_msg));}
    Ok(())
}





fn selftest()->io::Result<()> {

    use std::{process::{Command,Stdio},io::{BufRead,BufReader}};

    let exe=std::env::current_exe()?;

    let mut fixture=Command::new(&exe).arg("fixture").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

    let result=(|| {

        let mut line=String::new();

        BufReader::new(fixture.stdout.take().unwrap()).read_line(&mut line)?;

        let fields:Vec<_>=line.split_whitespace().collect();

        if fields.len()!=3 {return Err(io::Error::other("Fixture did not start."));}

        let catalog=Command::new(&exe).args(["regions",fields[0],fields[1],"0","0"]).output()?;

        if !catalog.status.success()||catalog.stdout.is_empty(){return Err(io::Error::other("Region catalog failed."));}

        let base=number(fields[2])?;let own_maps=fs::read_to_string(format!("/proc/{}/maps",fields[0]))?;let region=process_regions::parse(&own_maps)?.into_iter().find(|r|base>=r.start&&base+64<=r.end).ok_or_else(||io::Error::other("Fixture mapping missing."))?;

        let mode=format!("0ar{:x}x{:x}m{:x}",base,base+64,region.flag);

        let scan=Command::new(&exe).args(["scanall",fields[0],fields[1],&mode,"7"]).output()?;

        if !scan.status.success()||scan.stdout.len()<24||u32::from_le_bytes(scan.stdout[20..24].try_into().unwrap())!=64{return Err(io::Error::other("Region-filtered fixture scan failed."));}

        let exclude=if region.flag==1{2}else{1};let mode=format!("0ar{:x}x{:x}m{:x}",base,base+64,exclude);

        let scan=Command::new(&exe).args(["scanall",fields[0],fields[1],&mode,"7"]).output()?;

        if scan.status.success()||!scan.stdout.is_empty()||!String::from_utf8_lossy(&scan.stderr).contains("No readable process memory."){return Err(io::Error::other("Excluded region was not rejected."));}

        let read=Command::new(&exe).args(["read",fields[0],fields[1],fields[2],"64"]).output()?;

        if !read.status.success() || read.stdout!=vec![7;64] {return Err(io::Error::other("Live read failed."));}

        let mut patch=Command::new(&exe).args(["patch",fields[0],fields[1],fields[2],"64"])

            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

        let mut bytes=vec![7;128];bytes[64+24]=99;

        patch.stdin.take().unwrap().write_all(&bytes)?;

        let out=patch.wait_with_output()?;

        if !out.status.success() || out.stdout!=b"OK\n" {return Err(io::Error::other("Live write failed."));}

        let read=Command::new(&exe).args(["read",fields[0],fields[1],fields[2],"64"]).output()?;

        if !read.status.success() || read.stdout[24]!=99 {return Err(io::Error::other("Live readback failed."));}

        let pid_text=fields[0];let token=fields[1];

        for signal in ["stop","cont"] {

            let state=Command::new(&exe).args(["signal",pid_text,token,signal,"0"]).output()?;

            if !state.status.success() {

                return Err(io::Error::other(format!("Fixture {signal} failed: {}",String::from_utf8_lossy(&state.stderr))));

            }

        }

        let mut batch=Command::new(&exe).args(["batchpatch",pid_text,token,"0","0"])

            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

        {

            let mut input=batch.stdin.take().unwrap();

            input.write_all(&2u32.to_le_bytes())?;

            let base=number(fields[2])?;

            for (offset,value) in [(1u64,8u8),(2,9)] {

                input.write_all(&(base+offset).to_le_bytes())?;

                input.write_all(&[1,7,value])?;

            }

        }

        let batch=batch.wait_with_output()?;

        if !batch.status.success() || batch.stdout!=b"OK\n" {return Err(io::Error::other("Batch verification failed."));}

        let read=Command::new(&exe).args(["read",pid_text,token,fields[2],"64"]).output()?;

        if read.stdout.get(1..3)!=Some(&[8,9][..]) {return Err(io::Error::other("Batch readback failed."));}

        let mut hold=Command::new(&exe).args(["hold",pid_text,token,&(number(fields[2])?+3).to_string(),"1"])

            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

        hold.stdin.take().unwrap().write_all(&[42])?;

        if !hold.wait_with_output()?.status.success() {return Err(io::Error::other("Freeze check failed."));}

        let read=Command::new(&exe).args(["read",pid_text,token,fields[2],"64"]).output()?;

        if read.stdout.get(3)!=Some(&42) {return Err(io::Error::other("Freeze readback failed."));}

        {

            let mut watch=Command::new(&exe).args(["watch",pid_text,token,"0","0"])

                .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

            let check=(|| -> io::Result<()> {

                let mut input=watch.stdin.take().unwrap();let mut output=watch.stdout.take().unwrap();

                for _ in 0..2 {

                    input.write_all(&1u32.to_le_bytes())?;input.write_all(&(number(fields[2])?+3).to_le_bytes())?;

                    input.write_all(&[1])?;input.flush()?;

                    let mut reply=[0;13];output.read_exact(&mut reply)?;

                    if reply[..4]!=1u32.to_le_bytes() || reply[4]!=1 || reply[5]!=42 {return Err(io::Error::other("Persistent live read failed."));}

                }

                Ok(())

            })();

            let _=watch.kill();let _=watch.wait();check?;

        }

        // Unknown snapshots and fuzzy refinement use a disposable child, never a game.

        let base=number(fields[2])?;

        let range=format!("r{:x}x{:x}",base,base+64);

        let unknown=Command::new(&exe).args(["scanall",pid_text,token,&format!("0c8s{range}"),"0"]).output()?;

        if !unknown.status.success()||unknown.stdout.len()!=24+64*17{return Err(io::Error::other("Unknown fixture capture failed."));}

        let mutate=|before:u8,after:u8|->io::Result<()> {

            let mut child=Command::new(&exe).args(["patch",pid_text,token,&(base+4).to_string(),"1"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

            child.stdin.take().unwrap().write_all(&[before,after])?;

            if !child.wait_with_output()?.status.success(){return Err(io::Error::other("Controlled fixture edit failed."));}Ok(())

        };

        mutate(7,8)?;

        let mut changed=Command::new(&exe).args(["refineall",pid_text,token,&format!("0c6s{range}"),"0"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;

        {let mut input=changed.stdin.take().unwrap();input.write_all(&64u32.to_le_bytes())?;input.write_all(&unknown.stdout[24..])?;}

        let changed=changed.wait_with_output()?;

        if !changed.status.success()||changed.stdout.len()!=41||changed.stdout[20..24]!=1u32.to_le_bytes(){return Err(io::Error::other("Changed-value fixture refinement failed."));}

        mutate(8,7)?;

        // A stale original must reject before overwriting the current value.

        let mut stale=Command::new(&exe).args(["patch",fields[0],fields[1],fields[2],"64"])

            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;

        stale.stdin.take().unwrap().write_all(&bytes)?;

        if stale.wait()?.success() {return Err(io::Error::other("Stale write was accepted."));}

        #[cfg(target_os="android")]

        println!("PASS: {} captured GameGuardian numeric cases through Android scan/refine streams.",process_numeric_selftest::replay()?);

        #[cfg(target_os="android")]
        println!("PASS: {} captured GameGuardian advanced search/replacement cases through Android streams.",process_advanced_selftest::replay()?);
        println!("PASS: live read/write, batch and freeze readback, persistent live reads, pause/resume, stale-write rejection.");

        Ok(())

    })();

    let _=fixture.kill();let _=fixture.wait();

    result

}

