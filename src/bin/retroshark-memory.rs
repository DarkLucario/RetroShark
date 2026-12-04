#[path="../process_regions.rs"]

mod process_regions;

#[path="../game_id.rs"]
mod game_id;

#[path="../process_aob.rs"]

mod process_aob;

#[path="../process_target.rs"] mod process_target;
#[path="../process_pagemap.rs"]

mod process_pagemap;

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

#[path="../process_numeric_selftest.rs"] mod process_numeric_selftest;

use std::{fs,io::{self,Read,Write,Seek,SeekFrom}};

fn start(pid:u32)->io::Result<String> {

    let text=fs::read_to_string(format!("/proc/{pid}/stat"))?;

    Ok(text.rsplit_once(") ").ok_or(io::ErrorKind::InvalidData)?.1.split_whitespace().nth(19)

        .ok_or(io::ErrorKind::InvalidData)?.to_string())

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

    if args.first().map(String::as_str)==Some("list") {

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
                        println!("{pid}\t{token}\t{name}\t{arch}\t{rss}\t{uid}");

                    }

                }

            }

        }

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
        
        let mut mem_ro=process_target::TargetMem::open(pid,false)?;
        let mut mem_rw:Option<process_target::TargetMem>=None;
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
                    "maps"=>Ok(fs::read_to_string(format!("/proc/{pid}/maps"))?.into_bytes()),
                    "regions"=>{
                        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;
                        let regions=process_regions::parse(&maps)?;
                        if start(pid)?!=args[2] {return Err(io::Error::other("Process restarted."));}
                        let mut out=String::new();
                        for r in regions {out.push_str(&format!("{}\t{:x}\t{:x}\t{}\t{}\n",r.label,r.start,r.end,r.access,r.name));}
                        Ok(out.into_bytes())
                    }
                    "read"=>{
                        let len=arg2 as usize;
                        if len==0 || len>16*1024*1024 {return Err(io::ErrorKind::InvalidInput.into());}
                        mem_ro.seek(SeekFrom::Start(arg1))?;
                        let mut buf=vec![0u8;len];mem_ro.read_exact(&mut buf)?;
                        Ok(buf)
                    }
                    "hold"=>{
                        let len=arg2 as usize;
                        if ![1,2,4,8].contains(&len) || payload.len()!=len {return Err(io::ErrorKind::InvalidInput.into());}
                        if mem_rw.is_none() {mem_rw=Some(process_target::TargetMem::open(pid,true)?);}
                        let mem=mem_rw.as_mut().unwrap();
                        mem.seek(SeekFrom::Start(arg1))?;mem.write_all(&payload)?;
                        mem.seek(SeekFrom::Start(arg1))?;let mut actual=vec![0u8;len];mem.read_exact(&mut actual)?;
                        if actual!=payload {return Err(io::Error::other("Freeze readback differs."));}
                        Ok(b"OK\n".to_vec())
                    }
                    "patch"=>{
                        let len=arg2 as usize;
                        if len==0 || len>16*1024*1024 || payload.len()!=len*2 {return Err(io::ErrorKind::InvalidInput.into());}
                        if mem_rw.is_none() {mem_rw=Some(process_target::TargetMem::open(pid,true)?);}
                        let mem=mem_rw.as_mut().unwrap();
                        mem.seek(SeekFrom::Start(arg1))?;let mut before=vec![0u8;len];mem.read_exact(&mut before)?;
                        let expected=&payload[..len];let after=&payload[len..];
                        for i in 0..len {if expected[i]!=after[i] && before[i]!=expected[i] {return Err(io::Error::other("Value changed in the game. Refresh and retry."));}}
                        for i in 0..len {
                            if expected[i]==after[i] {continue;}
                            mem.seek(SeekFrom::Start(arg1+i as u64))?;
                            if let Err(e)=mem.write_all(&after[i..i+1]) {return Err(io::Error::other(format!("Write may be partial. Refresh before retrying: {e}")));}
                        }
                        mem.seek(SeekFrom::Start(arg1))?;let mut actual=vec![0u8;len];mem.read_exact(&mut actual)?;
                        if actual!=after {return Err(io::Error::other("Memory write was rejected or reverted by the target."));}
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

        let maps=fs::read_to_string(format!("/proc/{pid}/maps"))?;let mut regions=if let Some(mask)=options.regions{process_regions::ranges(&maps,mask,options.writable)?}else{process_scan::ranges_filtered(&maps,options.writable,options.game)?};let readable=regions.clone();process_options::clip(&mut regions,options.range);let mut pages=None;if args[0]=="advancedstream"{let (kept,counted)=skip_pages_counted(pid,&regions,options.skip);regions=kept;pages=Some(counted);}let mut mem=process_target::TargetMem::open(pid,false)?;let mut out=io::BufWriter::new(io::stdout().lock());out.write_all(b"DSW3")?;out.write_all(&[query.types()])?;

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

        let mut regions=if let Some(mask)=options.regions{process_regions::ranges(&maps,mask,options.writable)?}else{process_scan::ranges_filtered(&maps,options.writable,options.game)?};

        let readable=regions.clone();process_options::clip(&mut regions,options.range);let mut pages=None;if args[0]=="scanstream"{let (kept,counted)=skip_pages_counted(pid,&regions,options.skip);regions=kept;pages=Some(counted);}

        let mem=process_target::TargetMem::open(pid,false)?;

        let mut out=io::BufWriter::new(io::stdout().lock());out.write_all(b"DSW3")?;out.write_all(&[plan.types])?;

        let stats=if args[0]=="scanstream"{process_scan::first_stream_parallel(&mem,&regions,&readable,&patterns,options.aligned,options.limit,compare,|rows|process_scan::stream_rows(&mut out,rows))?}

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

        let mut regions=if let Some(mask)=options.regions{process_regions::ranges(&maps,mask,options.writable)?}else{process_scan::ranges_filtered(&maps,options.writable,options.game)?};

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

    for i in 0..length {

        if expected[i]==after[i] {continue;}

        mem.seek(SeekFrom::Start(address+i as u64))?;

        if let Err(e)=mem.write_all(&after[i..i+1]) {

            return Err(io::Error::other(format!("Write may be partial. Refresh before retrying: {e}")));

        }

    }

    mem.seek(SeekFrom::Start(address))?;let mut actual=vec![0;length];mem.read_exact(&mut actual)?;

    if (0..length).any(|i|expected[i]!=after[i] && after[i]!=actual[i]) {

        return Err(io::Error::other("Readback differs. Refresh before retrying."));

    }

    println!("OK");Ok(())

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

