//! Replays captured reference results against a disposable child-owned page.
//! Never maps or writes memory in a user-selected process.
use std::{io::{self, Read, Write, BufRead, BufReader}, process::{Child, Command, Stdio}};
const GOLDEN: &str = include_str!("../references/numeric/gg102-page-oracle.tsv");
fn error(message: impl Into<String>) -> io::Error { io::Error::other(message.into()) }
fn snapshot() -> io::Result<(u64, Vec<u8>, u64)> {snapshot_for(GOLDEN)}
fn snapshot_for(golden:&str) -> io::Result<(u64,Vec<u8>,u64)> {
    let mut base=0; let mut data=Vec::new(); let mut end=0;
    for line in golden.lines() { let f:Vec<_>=line.split('\t').collect(); match f[0] {
        "base"=>base=u64::from_str_radix(f[1],16).map_err(|_|error("Fixture base"))?,
        "snapshot"=>data=f[1].as_bytes().chunks_exact(2).map(|p|u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect(),
        "end"=>end=f[1].parse().map_err(|_|error("Fixture end"))?, _=>{}
    }}
    if base==0 || data.len()!=4096 || end>4096 {return Err(error("Invalid numeric fixture"));}
    Ok((base,data,end))
}
#[cfg(target_os="android")]
pub fn fixture() -> io::Result<()> {fixture_for(GOLDEN)}
#[cfg(target_os="android")]
pub fn fixture_for(golden:&str) -> io::Result<()> {
    use std::ffi::c_void;
    unsafe extern "C" { fn mmap(at:*mut c_void,size:usize,protection:i32,flags:i32,fd:i32,offset:i64)->*mut c_void; fn munmap(at:*mut c_void,size:usize)->i32; }
    let(base,data,_)=snapshot_for(golden)?;
    // MAP_FIXED_NOREPLACE fails if occupied. MAP_FIXED must never be used here.
    let page=unsafe { mmap(base as *mut c_void,data.len(),3,0x100022,-1,0) };
    if page as usize==usize::MAX {return Err(io::Error::last_os_error());}
    if page as u64!=base {unsafe {munmap(page,data.len());}return Err(error("Kernel did not honor MAP_FIXED_NOREPLACE"));}
    unsafe {std::ptr::copy_nonoverlapping(data.as_ptr(),page.cast::<u8>(),data.len());}
    let result=(|| {let pid=std::process::id(); println!("{pid} {}",super::start(pid)?);io::stdout().flush()?;
        let mut end=String::new();io::stdin().read_line(&mut end)?;Ok(())})();
    unsafe {munmap(page,data.len());}result
}
#[cfg(not(target_os="android"))]
pub fn fixture() -> io::Result<()> {Err(error("Numeric runtime fixture requires Android"))}
pub(crate) struct OwnedChild(pub Child);
impl Drop for OwnedChild {fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
pub(crate) struct ResultRows {pub types:u8,pub rows:Vec<(u64,u8,[u8;8])>}
pub(crate) fn decode(bytes:&[u8]) -> io::Result<ResultRows> {
    let mut input=io::Cursor::new(bytes);let mut magic=[0;4];input.read_exact(&mut magic)?;
    if &magic!=b"DSW3" {return Err(error("Numeric stream version"));}
    let mut kind=[0]; input.read_exact(&mut kind)?;let types=kind[0];let mut rows=Vec::new();
    loop {input.read_exact(&mut kind)?;if kind[0]==255 {let mut tail=[0;24];input.read_exact(&mut tail)?;
        let rem=bytes.len()as u64 - input.position();let pages=rem==33 && bytes[input.position() as usize]==b'P';
        if u64::from_le_bytes(tail[16..24].try_into().unwrap())!=rows.len()as u64 || (rem!=0 && !pages) {return Err(error("Numeric stream trailer"));}break;}
        if kind[0]>6{return Err(error("Numeric stream kind"));}let mut address=[0;8];let mut value=[0;8];input.read_exact(&mut address)?;input.read_exact(&mut value)?;
        rows.push((u64::from_le_bytes(address),kind[0],value));
    }Ok(ResultRows{types,rows})
}
fn invoke(exe:&std::path::Path,pid:&str,token:&str,mode:&str,query:&str,previous:Option<&ResultRows>)->io::Result<std::process::Output>{
    let mut child=OwnedChild(Command::new(exe).args([if previous.is_some(){"refinestream"}else{"scanstream"},pid,token,mode,query]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?);
    let mut input=child.0.stdin.take().unwrap();
    let payload=previous.map(|p|{let mut v=b"DSQ2".to_vec();v.extend_from_slice(&(p.rows.len()as u64).to_le_bytes());for(a,k,value)in &p.rows{v.extend_from_slice(&a.to_le_bytes());v.push(*k);v.extend_from_slice(value);}v});
    let writer=std::thread::spawn(move||->io::Result<()>{if let Some(data)=payload{input.write_all(&data)?;}Ok(())});
    // Drain stdout concurrently with input; refinement can exceed a pipe buffer.
    let mut stdout=child.0.stdout.take().unwrap();let mut stderr=child.0.stderr.take().unwrap();
    let errors=std::thread::spawn(move||{let mut bytes=Vec::new();stderr.read_to_end(&mut bytes).map(|_|bytes)});
    let mut bytes=Vec::new();stdout.read_to_end(&mut bytes)?;let status=child.0.wait()?;
    let stderr=errors.join().map_err(|_|error("Numeric stderr reader"))??;
    let sent=writer.join().map_err(|_|error("Numeric input writer"))?;
    if status.success(){sent?;}Ok(std::process::Output{status,stdout:bytes,stderr})
}
pub fn replay()->io::Result<usize>{
    let(base,_,end)=snapshot()?;let exe=std::env::current_exe()?;
    let mut child=OwnedChild(Command::new(&exe).arg("numericfixture").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?);
    let mut line=String::new();BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut line)?;
    let identity:Vec<_>=line.split_whitespace().collect();if identity.len()!=2{return Err(error("Numeric fixture did not start"));}
    let mode=|kind:&str,op:&str,types:Option<u8>|format!("{kind}ac{op}sr{base:x}x{:x}{}",base+end,types.map(|t|format!("t{t:x}")).unwrap_or_default());
    let success=|out:std::process::Output|->io::Result<ResultRows>{if !out.status.success(){return Err(error(format!("Numeric replay: {}",String::from_utf8_lossy(&out.stderr))));}decode(&out.stdout)};
    let mut count=0;
    for line in GOLDEN.lines(){let f:Vec<_>=line.split('\t').collect();let (actual,expected)=match f[0]{
        "case"=>(success(invoke(&exe,identity[0],identity[1],&mode(f[2],f[3],None),f[1],None)?)?,f.get(4).copied().unwrap_or("")),
        "reject"=>{let out=invoke(&exe,identity[0],identity[1],&mode(f[2],"0",None),f[1],None)?;if out.status.success(){return Err(error(format!("Expected rejected numeric input {}/{}",f[1],f[2])));}count+=1;continue;},
        "refine"=>{let before=success(invoke(&exe,identity[0],identity[1],&mode(f[2],"0",None),f[1],None)?)?;
            (success(invoke(&exe,identity[0],identity[1],&mode(f[4],"0",Some(before.types)),f[3],Some(&before))?)?,f.get(5).copied().unwrap_or(""))},_=>continue};
        let actual=actual.rows.iter().map(|(a,k,_)|format!("{:x}:{k}",a-base)).collect::<Vec<_>>().join(",");
        if actual!=expected{return Err(error(format!("Numeric {} case {count} {}/{} differs from GG",f[0],f[1],f[2])));}count+=1;
    }
    if count!=119{return Err(error("Incomplete numeric oracle"));}Ok(count)
}

#[cfg(not(target_os="android"))]
pub fn fixture_for(_: &str)->io::Result<()> {Err(error("Runtime fixture requires Android"))}
