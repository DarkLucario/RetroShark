use std::{path::Path,process::{Command,Stdio},io::{Read,Write},time::{Duration,Instant}};
#[derive(Clone)]
pub struct Target {pub pid:u32,pub base:u64,pub size:usize,token:String,helper:String}
impl Target {
    pub fn load(folder:&Path)->Result<Self,String> {
        let input=std::fs::read_to_string(folder.join("retroshark-live.target")).map_err(|e|e.to_string())?;
        let f:Vec<_>=input.lines().collect();
        if f.len()!=5 {return Err("Invalid live target.".into());}
        let target=Self {pid:f[0].parse().map_err(|_|"Invalid PID")?,token:f[1].into(),
            base:f[2].parse().map_err(|_|"Invalid address")?,size:f[3].parse().map_err(|_|"Invalid length")?,helper:f[4].into()};
        if !target.token.bytes().all(|b|b.is_ascii_digit()) || target.size==0 || target.size>16*1024*1024 ||
            Path::new(&target.helper)!=folder.join("retroshark-memory") {return Err("Invalid live target.".into());}
        Ok(target)
    }
    fn call(&self,op:&str,input:Vec<u8>)->Result<Vec<u8>,String> {
        if !self.helper.bytes().all(|b|b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
            return Err("Invalid helper path.".into());
        }
        let quoted=&self.helper;
        let cmd=format!("'{quoted}' {op} {} {} {} {}",self.pid,self.token,self.base,self.size);
        let mut child=Command::new("su").args(["-c",&cmd]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e|e.to_string())?;
        let mut stdin=child.stdin.take().unwrap();
        let writer=std::thread::spawn(move||{let result=stdin.write_all(&input);drop(stdin);result});
        let stdout=child.stdout.take().unwrap();let stderr=child.stderr.take().unwrap();
        let output=std::thread::spawn(move||{let mut v=Vec::new();stdout.take(17*1024*1024).read_to_end(&mut v).map(|_|v)});
        let errors=std::thread::spawn(move||{let mut v=String::new();stderr.take(4096).read_to_string(&mut v).map(|_|v)});
        let started=Instant::now();
        let status=loop {
            match child.try_wait() {
                Ok(Some(status))=>break status,
                Ok(None) if started.elapsed()<Duration::from_secs(30)=>std::thread::sleep(Duration::from_millis(10)),
                _=>{let _=child.kill();let _=child.wait();return Err("Root request timed out. Check RetroShark in the root manager.".into());}
            }
        };
        let out=output.join().map_err(|_|"Read failed")?.map_err(|e|e.to_string())?;
        let err=errors.join().map_err(|_|"Read failed")?.map_err(|e|e.to_string())?;
        if !status.success(){return Err(format!("Live operation failed. {err}"));}
        writer.join().map_err(|_|"Write failed")?.map_err(|e|e.to_string())?;
        Ok(out)
    }
    pub fn read(&self)->Result<Vec<u8>,String> {
        let bytes=self.call("read",Vec::new())?;
        if bytes.len()!=self.size{return Err("Incomplete live memory read.".into());}Ok(bytes)
    }
    pub fn patch(&self,before:&[u8],after:&[u8])->Result<(),String> {
        if before.len()!=self.size || after.len()!=self.size{return Err("Live buffer size changed.".into());}
        let mut bytes=before.to_vec();bytes.extend_from_slice(after);
        if self.call("patch",bytes)?!=b"OK\n" {return Err("Write was not confirmed. Refresh the live target.".into());}Ok(())
    }
}
