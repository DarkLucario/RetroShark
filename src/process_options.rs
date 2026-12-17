use std::io;
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct ProtectionFilter{pub writable:Option<bool>,pub executable:Option<bool>,pub private:Option<bool>}
impl ProtectionFilter{
    pub fn matches(&self,access:&str)->bool{
        let b=access.as_bytes();
        if let Some(w)=self.writable{if b.get(1).copied()!=Some(if w{b'w'}else{b'-'}){return false;}}
        if let Some(x)=self.executable{if b.get(2).copied()!=Some(if x{b'x'}else{b'-'}){return false;}}
        if let Some(p)=self.private{if b.get(3).copied()!=Some(if p{b'p'}else{b's'}){return false;}}
        true
    }
}

#[cfg(test)]mod protection_filter_tests{
    use super::*;
    #[test]fn tri_state_permissions_match_all_readable_mappings(){
        let filter=ProtectionFilter{writable:Some(true),executable:Some(false),private:Some(true)};
        assert!(filter.matches("rw-p"));
        assert!(!filter.matches("rw-s"));
        assert!(!filter.matches("r-xp"));
        assert!(!filter.matches("r--p"));
        let shared_only=ProtectionFilter{writable:None,executable:None,private:Some(false)};
        assert!(shared_only.matches("r--s"));
        assert!(!shared_only.matches("r--p"));
    }
}
#[derive(Debug)]
pub struct Options<'a>{pub encrypted:bool,pub types:Option<u8>,pub op:u8,pub signed:bool,pub kind:&'a str,pub aligned:bool,pub writable:bool,pub game:bool,pub big_endian:bool,pub half_swapped:bool,pub limit:Option<usize>,pub range:Option<(u64,u64)>,pub regions:Option<u32>,pub module:Option<String>,pub skip:u8,pub fast_align:usize,pub fast_last_digits:Option<String>,pub prot:ProtectionFilter}
pub fn parse(mode:&str)->io::Result<Options<'_>> {
    let bad=||io::Error::new(io::ErrorKind::InvalidInput,"Invalid scan options.");
    let (mode,prot)=if let Some((m,p))=mode.rsplit_once('p').filter(|(_,flags)|!flags.is_empty()&&flags.bytes().all(|b|matches!(b,b'w'|b'W'|b'x'|b'X'|b'c'|b'C'|b's'|b'S'))){
        let mut f=ProtectionFilter::default();
        for b in p.bytes(){match b{b'w'=>f.writable=Some(true),b'W'=>f.writable=Some(false),b'x'=>f.executable=Some(true),b'X'=>f.executable=Some(false),b'c'=>f.private=Some(true),b'C'|b's'=>f.private=Some(false),b'S'=>f.private=Some(true),_=>return Err(bad())}}
        (m,f)
    }else{(mode,ProtectionFilter::default())};
    let (mode,module)=if let Some((m,h))=mode.rsplit_once('n').filter(|(_,h)|!h.is_empty()&&h.len()<=8192&&h.len()%2==0&&h.bytes().all(|b|b.is_ascii_hexdigit())){
        let bytes=(0..h.len()).step_by(2).map(|i|u8::from_str_radix(&h[i..i+2],16).map_err(|_|bad())).collect::<io::Result<Vec<_>>>()?;
        let value=String::from_utf8(bytes).map_err(|_|bad())?;if value.is_empty()||value.contains('\0'){return Err(bad());}(m,Some(value))
    }else{(mode,None)};
    let (mode,fast_align)=if let Some((m,s))=mode.rsplit_once('s').filter(|(prefix,val)|!prefix.ends_with("byte")&&!val.is_empty()&&val.bytes().all(|b|b.is_ascii_digit())){
        let step=s.parse::<usize>().map_err(|_|bad())?;if step==0||step>4096{return Err(bad());}(m,step)
    }else{(mode,0)};
    let (mode,fast_last_digits)=if let Some((m,d))=mode.rsplit_once('q').filter(|(_,d)|!d.is_empty()&&d.len()<=16&&d.bytes().all(|b|b.is_ascii_hexdigit())){(m,Some(d.to_ascii_lowercase()))}else{(mode,None)};
    // GG "Skip memory areas": k0 none, k1 empty pages, k2 empty and zygote pages. Absent means k0.
    let (mode,skip)=if let Some((m,k))=mode.rsplit_once('k'){let k=k.parse::<u8>().map_err(|_|bad())?;if k>2{return Err(bad());}(m,k)}else{(mode,0)};
    let(mode,types)=if let Some((mode,types))=mode.rsplit_once('t').filter(|(prefix,_)|!matches!(*prefix,"au"|"by")){let t=u8::from_str_radix(types,16).map_err(|_|bad())?;if t==0||t>127{return Err(bad());}(mode,Some(t))}else{(mode,None)};
    let (mode,regions)=if let Some((mode,mask))=mode.rsplit_once('m'){if mask.is_empty()||mask.len()>8{return Err(bad());}let mask=u32::from_str_radix(mask,16).map_err(|_|bad())?;if mask==0{return Err(bad());}(mode,Some(mask))}else{(mode,None)};
    let (mode,range)=if let Some((m,r))=mode.split_once('r'){
        let (a,b)=r.split_once('x').ok_or_else(bad)?;
        let a=u64::from_str_radix(a,16).map_err(|_|bad())?;let b=u64::from_str_radix(b,16).map_err(|_|bad())?;
        if a>=b{return Err(bad());}(m,Some((a,b)))
    }else{(mode,None)};
    let (mode,limit)=if let Some((m,l))=mode.split_once('l'){
        let n=l.parse::<usize>().map_err(|_|bad())?;if n==0{return Err(bad());}(m,Some(n))
    }else{(mode,None)};
    let (mode,op,signed)=if let Some((m,c))=mode.split_once('c'){let bytes=c.as_bytes();if bytes.len()!=2||!matches!(bytes[0],b'0'..=b'9'|b'a'..=b'f')||!matches!(bytes[1],b's'|b'u'){return Err(bad());}(m,u8::from_str_radix(&c[..1],16).map_err(|_|bad())?,bytes[1]==b's')}else{(mode,0,true)};
    let encrypted=mode.ends_with('e');let mode=mode.strip_suffix('e').unwrap_or(mode);
    let big_endian=mode.ends_with('b');let mode=mode.strip_suffix('b').unwrap_or(mode);
    // 'h': 16-bit swapped big-endian guest RAM (Genesis / Saturn cores). Exclusive with 'b'.
    let half_swapped=!big_endian&&mode.ends_with('h');let mode=if half_swapped{&mode[..mode.len()-1]}else{mode};
    let game=mode.ends_with('g');let mode=mode.strip_suffix('g').unwrap_or(mode);
    let writable=mode.ends_with('d');let mode=mode.strip_suffix('d').unwrap_or(mode);
    let aligned=mode.ends_with('a');let kind=mode.strip_suffix('a').unwrap_or(mode);
    if kind!="auto"&&kind!="bytes"&&!matches!(kind,"0"|"1"|"2"|"3"|"4"|"5"|"6"){return Err(bad());}
    if kind=="6"&&(big_endian||half_swapped){return Err(io::Error::other("Address XOR uses little-endian host values."));}
    Ok(Options{encrypted,types,op,signed,kind,aligned,writable,game,big_endian,half_swapped,limit,range,regions,module,skip,fast_align,fast_last_digits,prot})
}
pub fn fast_scan_matches(address:u64,alignment:usize,last_digits:Option<&str>)->bool{
 if alignment>0&&address%(alignment as u64)!=0{return false;}
 if let Some(digits)=last_digits{let n=digits.len();if n==0||n>16{return false;}let Ok(expected)=u64::from_str_radix(digits,16)else{return false;};let bits=n*4;let mask=if bits==64{u64::MAX}else{(1u64<<bits)-1};if address&mask!=expected{return false;}}
 true
}
pub fn clip(regions:&mut Vec<(u64,u64)>,range:Option<(u64,u64)>){
    if let Some((a,b))=range{*regions=regions.iter().filter_map(|&(x,y)|{let start=x.max(a);let end=y.min(b);(start<end).then_some((start,end))}).collect();}
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn options_and_range_never_expand_regions(){
        let o=parse("autoadgbl100r1000x3000").unwrap();assert_eq!(o.limit,Some(100));assert!(o.big_endian&&o.aligned&&o.writable&&o.game);
        let mut r=vec![(0,0x2000),(0x2800,0x4000)];clip(&mut r,o.range);assert_eq!(r,vec![(0x1000,0x2000),(0x2800,0x3000)]);
        assert_eq!(parse("autol3000000").unwrap().limit,Some(3_000_000));
        assert_eq!(parse("autoadc0sm4003ft50").unwrap().types,Some(80));assert_eq!(parse("bytesad").unwrap().kind,"bytes");
        let compare=parse("0adc1u").unwrap();assert_eq!(compare.op,1);assert!(!compare.signed);
        assert_eq!(parse("autoadc0sl10r1000x3000m4003f").unwrap().regions,Some(262207));
        assert_eq!(parse("2ac0sm4003fk2").unwrap().skip,2);assert_eq!(parse("2ac0sm4003ft50k1").unwrap().types,Some(80));assert_eq!(parse("autoad").unwrap().skip,0);
        let h=parse("autoadhc0sk2").unwrap();assert!(h.half_swapped&&!h.big_endian&&h.writable&&h.kind=="auto");assert!(!parse("autoadb").unwrap().half_swapped);assert!(parse("6h").is_err());
        for bad in ["autok3","autok","autom0","autom100000000","0cgs","0c1x","autol0","autor2000x1000","autoz","6b","autos0"]{assert!(parse(bad).is_err());}
        let fast=parse("2ac0sm4003fk2s8pwXc").unwrap();
        assert_eq!(fast.fast_align,8);assert_eq!(fast.prot.writable,Some(true));assert_eq!(fast.prot.executable,Some(false));assert_eq!(fast.prot.private,Some(true));
        let module=parse("bytesac0sn2f646174612f6170702f6c69622f6d2e736f").unwrap();assert_eq!(module.module.as_deref(),Some("/data/app/lib/m.so"));
        for bad_module in ["autonx","autonn","auton00","auton00ff"]{assert!(parse(bad_module).is_err());}
        let custom=parse("bytesac0sq12abpwXc").unwrap();assert_eq!(custom.fast_last_digits.as_deref(),Some("12ab"));assert_eq!(custom.prot.writable,Some(true));assert_eq!(custom.prot.executable,Some(false));
        assert_eq!(parse("2ac0ss3").unwrap().fast_align,3);for bad in ["2ac0ss0","2ac0ss4097","2ac0ssqxyz","2ac0ssq12345678901234567"]{assert!(parse(bad).is_err());}
        assert!(fast_scan_matches(0xAB12,1,Some("12")));assert!(!fast_scan_matches(0xAB13,1,Some("12")));assert!(fast_scan_matches(0x1200,3,None));assert!(!fast_scan_matches(0x1201,3,None));
    }
}



