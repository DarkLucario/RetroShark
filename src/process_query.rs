use std::io;
use crate::process_scan::{self as scan,Compare,NumericPlan};
fn bad(s:&str)->io::Error{io::Error::other(s)}
pub fn literal(text:&str)->io::Result<String>{
 let text=text.trim();if text.is_empty(){return Err(bad("Enter a number."));}
 if text.ends_with(['h','r']){let reverse=text.ends_with('r');let digits=&text[..text.len()-1];if digits.is_empty()||digits.len()>16||!digits.bytes().all(|b|b.is_ascii_hexdigit()){return Err(bad("Invalid hex literal."));}let mut n=u64::from_str_radix(digits,16).map_err(|_|bad("Invalid hex literal."))?;if reverse{let width=digits.len().div_ceil(2);n=n.swap_bytes()>>(64-width*8);}return Ok(n.to_string());}
 Ok(text.to_string())
}
pub struct Numeric{pub plan:NumericPlan,pub compare:Compare}
impl Numeric{
 /// Switches a little-endian query to the 16-bit swapped host layout (Genesis / Saturn).
 pub fn half_swapped(mut self,half:bool)->Self{if half{for(_,p)in &mut self.plan.patterns{scan::half_swap(p);}self.compare.half=true;}self}
 pub fn parse(text:&str,kind:&str,op:u8,big:bool,signed:bool,previous:Option<u8>,encrypted:bool)->io::Result<Self>{
  let mut text=text.trim();let mut compare=Compare{op,big_endian:big,signed,..Compare::EXACT};
  if let Some((value,distance))=text.rsplit_once(['X','x']).filter(|(_,d)|!d.is_empty()){
   if let Some((_,key))=text.split_once(':'){compare.key=key.parse().map_err(|_|bad("Invalid known XOR key."))?;}
  if encrypted&&text.contains('~'){return Err(bad("Encrypted range searches are not supported."));}
  if encrypted{return Err(bad("XOR-distance and encrypted search cannot be combined."));}let distance=literal(distance)?.parse::<usize>().map_err(|_|bad("Invalid XOR distance."))?;if !(1..=4096).contains(&distance){return Err(bad("XOR distance must be 1 to 4096 bytes."));}compare.distance=distance;text=value;
  }
  if encrypted{
   let mut plan;if let Some((before,after))=text.split_once('@'){
    let old=scan::numeric_plan(&literal(before)?,kind,big,previous)?;plan=scan::numeric_plan(&literal(after)?,kind,big,Some(old.types))?;
    for(k,bytes)in &mut plan.patterns{let old=old.patterns.iter().find(|(a,_)|a==k).ok_or_else(||bad("Encrypted type changed."))?;for(i,b)in bytes.iter_mut().enumerate(){*b^=old.1[i];}}compare.op=13;
   }else{plan=scan::numeric_plan(&literal(text)?,kind,big,previous)?;compare.op=8;}
   plan.auto_float=false;return Ok(Self{plan,compare});
  }
  let outside=text.contains("~~");let range=if outside{text.split_once("~~")}else{text.split_once('~')};
  let mut plan=if let Some((lo,hi))=range{
   if !matches!(op,0|3|9|10|11|12){return Err(bad("Ranges support Equal or Not Equal; fuzzy ranges use Change or Not Change."));}
   if lo.contains('~')||hi.contains('~'){return Err(bad("Use lower~upper or lower~~upper."));}
   let normalize=|v:&str|->io::Result<String>{let v=literal(v)?;if let Ok(n)=v.parse::<f64>(){if n.fract()==0.0&&n.abs()<=9007199254740992.0{return Ok((n as i128).to_string());}}Ok(v)};let lo=normalize(lo)?;let hi=normalize(hi)?;compare.range_narrow=kind!="auto"&&!text.contains('-');let mut a=scan::numeric_plan(&lo,kind,big,previous)?;let b=scan::numeric_plan(&hi,kind,big,previous)?;let mask=a.types&b.types;
   a.patterns.retain(|(k,_)|mask&scan::TYPE_FLAGS[*k as usize]!=0);a.patterns.extend(b.patterns.into_iter().filter(|(k,_)|mask&scan::TYPE_FLAGS[*k as usize]!=0));
   compare.range_integer=lo.parse::<i128>().ok().zip(hi.parse::<i128>().ok());compare.range_float=lo.parse::<f64>().ok().zip(hi.parse::<f64>().ok());
   a.types=a.patterns.iter().fold(0,|m,(k,_)|m|scan::TYPE_FLAGS[*k as usize]);a.auto_float=false;
   compare.op=if matches!(op,11|12){if outside^(op==12){12}else{11}}else if outside^(op==3||op==10){10}else{9};compare.signed=true;a
  }else{
   let value=literal(text)?;let mut plan=scan::numeric_plan(&value,kind,big,previous)?;
   if matches!(op,11|12){plan.auto_float=false;}
   if op==13{return Err(bad("Encrypted refinement requires the previous plaintext."));}plan
  };
  compare.auto_float=plan.auto_float&&compare.distance==0&&compare.op<4;
  if compare.distance>0{plan.patterns.retain(|(k,_)|compare.distance as u64%scan::alignment(*k)==0);let mask=plan.patterns.iter().fold(0,|m,(k,_)|m|scan::TYPE_FLAGS[*k as usize]);if mask!=0{plan.types=mask;}}
  Ok(Self{plan,compare})
 }
}
#[cfg(test)]mod tests{use super::*;use std::io::Cursor;
 #[test]fn range_outside_signed_auto_and_xor_distance(){let mut data=vec![0u8;40];for(i,v)in[99i32,100,101,150,151,-1].iter().enumerate(){data[i*4..i*4+4].copy_from_slice(&v.to_le_bytes());}let mut addresses=|q:&str|{let n=Numeric::parse(q,"2",0,false,true,None,false).unwrap();let mut rows=Vec::new();scan::first_stream(&mut Cursor::new(&data),&[(0,24)],&n.plan.patterns,true,None,n.compare,|r|{rows.extend(r.iter().map(|v|v.address));Ok(())}).unwrap();rows};assert_eq!(addresses("100~150"),vec![4,8,12]);assert_eq!(addresses("100~~150"),vec![0,4,12,16,20]);assert!(addresses("150~100").is_empty());
 let key=0x12345678u32;data[0..4].copy_from_slice(&(100^key).to_le_bytes());data[8..12].copy_from_slice(&key.to_le_bytes());let n=Numeric::parse("100X8h","2",0,false,true,None,false).unwrap();let r=scan::first_query(&mut Cursor::new(&data),&[(0,12)],&n.plan.patterns,true,None,n.compare).unwrap();assert_eq!(r.rows[0].address,8);assert!(Numeric::parse("100X0","2",0,false,true,None,false).is_err());
 }
}
