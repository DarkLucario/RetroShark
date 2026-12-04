use std::io;
#[derive(Debug)]
pub struct Options<'a>{pub encrypted:bool,pub types:Option<u8>,pub op:u8,pub signed:bool,pub kind:&'a str,pub aligned:bool,pub writable:bool,pub game:bool,pub big_endian:bool,pub half_swapped:bool,pub limit:Option<usize>,pub range:Option<(u64,u64)>,pub regions:Option<u32>,pub skip:u8}
pub fn parse(mode:&str)->io::Result<Options<'_>> {
    let bad=||io::Error::new(io::ErrorKind::InvalidInput,"Invalid scan options.");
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
    Ok(Options{encrypted,types,op,signed,kind,aligned,writable,game,big_endian,half_swapped,limit,range,regions,skip})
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
        for bad in ["autok3","autok","autom0","autom100000000","0cgs","0c1x","autol0","autor2000x1000","autoz","6b"]{assert!(parse(bad).is_err());}
    }
}
