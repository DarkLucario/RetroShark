//! GG-compatible region labels reconstructed from supplied read-only GG exports.
//! Unobserved allocator/device naming variants remain platform-dependent.
use std::io;
pub const GAME:u32=262207;
pub const OTHER:u32=(-2080896i32) as u32;
#[derive(Clone,Debug)]pub struct Region{pub start:u64,pub end:u64,pub access:String,pub name:String,pub label:&'static str,pub flag:u32}
fn classify(name:&str,access:&str,previous:Option<&Region>,start:u64)->(&'static str,u32){
 let low=name.to_ascii_lowercase();let write=access.contains('w');let exec=access.contains('x');
 if low.contains("ppsspp")&&(low.contains("ashmem")||low.contains("memfd")||low.starts_with("[anon:")){return ("PS",262144)}
 if !access.starts_with('r')&&!exec{return ("O",OTHER)}
 if low.contains("jit-cache")||low.contains("jit-zygote-cache"){return if exec{("Xs",32768)}else{("O",OTHER)}}
 if low.starts_with("[anon:dalvik-"){
  let heap=["dalvik-main space","dalvik-free list large object space","dalvik-allocation stack","dalvik-large object free list space allocation info map","dalvik-large marked objects","dalvik-large live objects"];
  return if heap.iter().any(|s|low.contains(s)){("Jh",2)}else{("J",65536)};
 }
 if name.starts_with("[stack"){return ("S",64)}
 if low.starts_with("/dev/kgsl")||low.starts_with("/dev/dri/")||low.starts_with("/dev/mali"){return ("V",1048576)}
 if low.contains("/dev/ashmem")||low.starts_with("/memfd:")||low.starts_with("/dev/memfd:"){return ("As",524288)}
 if exec {if name=="[vdso]"{return ("Xs",32768)}if ["/system/","/apex/","/vendor/","/product/","/odm/","/system_ext/"].iter().any(|p|name.starts_with(p)){return ("Xs",32768)}if name.starts_with("/data/"){return ("Xa",16384)}return ("O",OTHER)}
 if write&&name=="[heap]"{return ("Ch",1)}
 if write&&(low.contains("scudo:")||low.contains("libc_malloc")||low.contains("jemalloc")){return ("Ca",4)}
 if name.starts_with("/data/app/")&&name.trim_end_matches(" (deleted)").ends_with(".so"){return ("Cd",8)}
 if write&&(name=="[anon:.bss]"||name.is_empty())&&previous.is_some_and(|r|r.end==start&&(r.label=="Cd"||r.label=="Cb")){return ("Cb",16)}
 if access=="r--p"&&name.starts_with("/system/fonts/")&&low.ends_with(".ttf"){return ("B",131072)}
 if write&&name.is_empty(){return ("A",32)}
 ("O",OTHER)
}
pub fn parse(maps:&str)->io::Result<Vec<Region>>{let mut out=Vec::new();for line in maps.lines(){let f=line.split_whitespace().collect::<Vec<_>>();if f.len()<5{return Err(io::Error::other("Incomplete process mapping."))}let(a,b)=f[0].split_once('-').ok_or_else(||io::Error::other("Invalid map bounds."))?;let start=u64::from_str_radix(a,16).map_err(io::Error::other)?;let end=u64::from_str_radix(b,16).map_err(io::Error::other)?;if start>=end||f[1].len()!=4{return Err(io::Error::other("Invalid process mapping."))}let name=f.iter().skip(5).copied().collect::<Vec<_>>().join(" ");let(label,flag)=classify(&name,f[1],out.last(),start);out.push(Region{start,end,access:f[1].into(),name,label,flag});}Ok(out)}
pub fn ranges(maps:&str,mask:u32,writable:bool)->io::Result<Vec<(u64,u64)>>{Ok(parse(maps)?.into_iter().filter(|r|r.flag&mask!=0&&r.access.starts_with('r')&&(!writable||r.access.contains('w')&&!r.access.contains('x'))).map(|r|(r.start,r.end)).collect())}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn reference_exports(){for data in [include_str!("../references/regions/GG-final.tsv"),include_str!("../references/regions/GG-comparison.tsv"),include_str!("../references/regions/GG-frozen.tsv"),include_str!("../references/regions/GG-comparison-held.tsv")]{let mut maps=String::new();let mut expected=Vec::new();for l in data.lines(){let t=l.split('\t').collect::<Vec<_>>();maps.push_str(&format!("{}-{} {} 0 00:00 0 {}\n",t[0],t[1],t[3],t[4]));expected.push(t[2]);}let regions=parse(&maps).unwrap();let errors=regions.iter().zip(expected).filter(|(r,e)|r.label!=*e).map(|(r,e)|format!("{} {} expected {e}, got {}",r.access,r.name,r.label)).collect::<Vec<_>>();assert!(errors.is_empty(),"{} mismatches: {:?}",errors.len(),&errors[..errors.len().min(10)]);}}
 #[test]fn allocator_and_ppsspp_variants(){let maps="1000-2000 rw-p 0 00:00 0 [heap]\n2000-3000 rw-s 0 00:00 0 /dev/ashmem/PPSSPP\n3000-4000 rw-p 0 00:00 0 [anon:libc_malloc]\n4000-5000 rw-p 0 00:00 0 [anon:.bss]\n5000-6000 rw-p 0 00:00 0 /data/app/pkg/lib/arm64/libmain.so\n6000-7000 rw-p 0 00:00 0 [anon:.bss]\n";let r=parse(maps).unwrap();assert_eq!(r.iter().map(|r|r.label).collect::<Vec<_>>(),vec!["Ch","PS","Ca","O","Cd","Cb"]);assert_eq!(r.iter().fold(0,|mask,r|mask|r.flag)&GAME,1|262144|4|8|16);}
 #[test]fn never_scan_unreadable_or_expand(){let maps="1000-2000 ---p 0 00:00 0\n2000-3000 rw-p 0 00:00 0 [heap]\n3000-4000 r-xp 0 00:00 0 /system/lib64/libc.so\n4000-5000 rw-s 0 00:00 0 /dev/kgsl-3d0\n";assert_eq!(ranges(maps,u32::MAX,true).unwrap(),vec![(0x2000,0x3000),(0x4000,0x5000)]);assert_eq!(ranges(maps,GAME,false).unwrap(),vec![(0x2000,0x3000)]);assert!(ranges(maps,0,false).unwrap().is_empty());}
}
