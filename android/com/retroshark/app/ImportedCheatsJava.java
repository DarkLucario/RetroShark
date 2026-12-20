package com.retroshark.app;
import java.util.*;
/**
 * Cheat file parsing and write planning. Every supported code is a constant RAM write (held by the cheat loop);
 * conditionals, pointers, ROM patches (Game Genie) and encrypted codes are listed with a reason and never written.
 * Two-word codes ({@link Entry#codes}) and single-token codes ({@link Entry#tokens}) are decoded at activation time by
 * the verified bank's console profile, so one file format can serve several consoles.
 */
final class ImportedCheatsJava {
 static final class Entry{String id,name,game="",source,problem,format;boolean profile,bigEndian;int profileKind;long offset,value;final ArrayList<long[]> codes=new ArrayList<>();final ArrayList<String> tokens=new ArrayList<>();}
 static final class Write{final long address;final int kind;final byte[] value;Write(long a,int k,byte[] v){address=a;kind=k;value=v;}}
 static final int MAX_WRITES=4096;
 static final String ROM_PATCH="Game Genie / ROM patch: it changes cartridge ROM reads, which RetroShark cannot patch safely. Enable it in the emulator's cheat menu.";

 /** Chooses the parser from the file's content: RetroArch .cht, CWCheat, or any other text cheat file. */
 static ArrayList<Entry> parseAny(String text,String source){ArrayList<Entry> entries;if(text.matches("(?s).*\\bcheats\\s*=.*"))entries=parseProfile(text,source);else if(text.matches("(?s)(.*\\n)?\\s*_C[0-9].*"))entries=parse(text,source);else entries=parseNative(text,source);if(entries.isEmpty()){Entry e=new Entry();e.id=source+":file";e.name=source;e.source=source;e.problem="Blank template or unsupported database/code format. Edit/export with the target emulator; no live writes are available.";entries.add(e);}return entries;}

 // ---------------------------------------------------------------- CWCheat (PSP)
 static ArrayList<Entry> parse(String input,String source){ArrayList<Entry> entries=new ArrayList<>();Entry current=null;String game="";int number=0;boolean dataNext=false;
  for(String raw:input.replace("﻿","").split("\n")){String line=raw.trim();if(line.isEmpty()||line.startsWith("#")||line.startsWith("//"))continue;
   if(line.startsWith("_S ")){game=line.substring(3).trim();current=null;}else if(line.startsWith("_G ")){game+=(game.isEmpty()?"":" · ")+line.substring(3).trim();}
   else if(line.matches("_C[0-9].*")){if(entries.size()>=4096)throw new IllegalArgumentException("Cheat file exceeds 4096 entries.");current=new Entry();current.id=source+":"+(number++);current.source=source;current.game=game;current.name=line.length()>4?line.substring(4).trim():"Unnamed cheat";entries.add(current);dataNext=false;}
   else if(current!=null&&line.startsWith("_L ")){try{String[] words=line.substring(3).trim().split("[ ]+");if(words.length!=2||current.codes.size()>=128)throw new IllegalArgumentException();long a=Long.parseUnsignedLong(words[0].replaceFirst("(?i)^0x",""),16),b=Long.parseUnsignedLong(words[1].replaceFirst("(?i)^0x",""),16);if((a>>>32)!=0||(b>>>32)!=0)throw new IllegalArgumentException();current.codes.add(new long[]{a,b});
     if(dataNext)dataNext=false;else{int type=(int)(a>>>28);if(type==4||type==8)dataNext=true;else if(type>2)current.problem="Conditional or pointer CWCheat code: it needs the emulator's cheat engine";}}catch(Exception e){current.problem="Malformed or oversized cheat entry";}}
   else if(current!=null)current.problem="Unsupported cheat syntax";
  }return entries;
 }

 // ---------------------------------------------------------------- RetroArch .cht
 static ArrayList<Entry> parseProfile(String input,String source){HashMap<String,String> fields=new HashMap<>();for(String raw:input.replace("\uFEFF","").split("\n")){String line=raw.trim();if(line.isEmpty()||line.startsWith("#"))continue;int eq=line.indexOf('=');if(eq<0)throw new IllegalArgumentException("Invalid profile line.");String value=line.substring(eq+1).trim();if(value.startsWith("\"")&&value.endsWith("\""))value=value.substring(1,value.length()-1);fields.put(line.substring(0,eq).trim(),value);}int count=(int)number(fields.get("cheats"));if(count<0||count>4096)throw new IllegalArgumentException("Profile limit 4096 cheats.");ArrayList<Entry> entries=new ArrayList<>();
  for(int i=0;i<count;i++){String prefix="cheat"+i+"_";Entry e=new Entry();e.id=source+":"+i;e.source=source;e.game="RetroArch cheats";e.name=fields.getOrDefault(prefix+"desc","Cheat "+(i+1));
   String code=fields.getOrDefault(prefix+"code","").trim();
   long handler=fields.containsKey(prefix+"handler")?number(fields.get(prefix+"handler")):0;
   if(!code.isEmpty()&&handler!=1){
    // Code-based entry (libretro-database): "+"-separated console codes, decoded by the verified bank's console.
    e.format="native";
    for(String part:code.split("\\+")){String p=part.trim();if(p.isEmpty())continue;try{addCodeLine(e,p);}catch(Exception x){e.problem=x.getMessage()==null?"Malformed code":x.getMessage();}}
    flagRomOnly(e);if(e.codes.isEmpty()&&e.tokens.isEmpty()&&e.problem==null)e.problem="Empty cheat";
    entries.add(e);continue;
   }
   e.game="RetroArch profile";e.profile=true;int width=(int)number(fields.getOrDefault(prefix+"memory_search_size","3"));e.profileKind=width-3;e.offset=number(fields.getOrDefault(prefix+"address","0"));e.value=number(fields.getOrDefault(prefix+"value","0"));e.bigEndian=fields.getOrDefault(prefix+"big_endian","false").matches("true|1");if(handler!=1||number(fields.getOrDefault(prefix+"cheat_type","0"))!=1||width<3||width>5||number(fields.getOrDefault(prefix+"repeat_count","1"))!=1)e.problem="Complex/emulator-handled profile rule: it needs RetroArch's cheat engine";entries.add(e);}return entries;
 }
 private static long number(String input){if(input==null)throw new IllegalArgumentException("Missing profile number.");input=input.trim();return input.startsWith("0x")||input.startsWith("0X")?Long.parseUnsignedLong(input.substring(2),16):Long.parseUnsignedLong(input);}

 // ---------------------------------------------------------------- code shapes
 private static final String NES_GG="[APZLGITYEOXUKSVN]{6}(?:[APZLGITYEOXUKSVN]{2})?";
 private static final java.util.regex.Pattern TOKEN=java.util.regex.Pattern.compile(
   "(?i)(?:[0-9A-F]{4,10}(?:[:?][0-9A-F]{1,4}){0,2})"          // raw hex, AAAA:VV, AAAAAA:VVVV, AAAA?CC:VV
  +"|(?:[0-9A-Z]{4}-[0-9A-Z]{4})"                                // SNES / Genesis Game Genie, SMS PAR 00AA-AAVV
  +"|(?:[0-9A-F]{4}-[0-9A-F]{2})"                                // NES PAR AAAA-VV
  +"|(?:[0-9A-F]{3}-[0-9A-F]{3}(?:-[0-9A-F]{3})?)"               // Game Boy / SMS Game Genie
  +"|(?:[APZLGITYEOXUKSVN]{6}(?:[APZLGITYEOXUKSVN]{2})?)"        // NES Game Genie
  +"|(?:0x[0-9A-F]{8}:(?:byte|word|dword):0x[0-9A-F]{1,8})");     // Dolphin OnFrame patch
 private static final java.util.regex.Pattern PAIR=java.util.regex.Pattern.compile("(?i)(?:0x)?([0-9a-f]{8})\\s+(?:0x)?([0-9a-f]{4,8})");
 /** Adds one code line: an 8-digit address with a 4-8 digit value becomes a pair, a single code a token. */
 private static void addCodeLine(Entry e,String line){
  if(e.codes.size()+e.tokens.size()>=512)throw new IllegalArgumentException("Cheat exceeds 512 code lines.");
  java.util.regex.Matcher pair=PAIR.matcher(line);
  if(pair.matches()){e.codes.add(new long[]{Long.parseUnsignedLong(pair.group(1),16),Long.parseUnsignedLong(pair.group(2),16)});return;}
  String token=line.replaceAll("\\s+","");
  if(token.matches("(?i)[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{5}"))throw new IllegalArgumentException("Encrypted Action Replay code: decrypt it in Dolphin first (Dolphin shows the decrypted lines).");
  if(!TOKEN.matcher(token).matches())throw new IllegalArgumentException("Unsupported code syntax: "+(token.length()>24?token.substring(0,24)+"…":token));
  String upper=token.toUpperCase(Locale.ROOT);if(upper.startsWith("0X"))upper="0x"+upper.substring(2).replace(":0X",":0x").replace(":BYTE:",":byte:").replace(":WORD:",":word:").replace(":DWORD:",":dword:");
  e.tokens.add(upper);
 }
 /** Tokens that are ROM patches on every console (Game Genie spellings that are not valid hex). */
 static boolean romOnly(String t){
  if(t.matches(NES_GG)&&!t.matches("[0-9A-F]+"))return true;
  if(t.matches("[0-9A-F]{3}-[0-9A-F]{3}(-[0-9A-F]{3})?"))return true;
  return t.matches("[0-9A-Z]{4}-[0-9A-Z]{4}")&&!t.matches("[0-9A-F]{4}-[0-9A-F]{4}");
 }
 private static void flagRomOnly(Entry e){if(e.problem!=null||!e.codes.isEmpty()||e.tokens.isEmpty())return;for(String t:e.tokens)if(!romOnly(t))return;e.problem=ROM_PATCH;}

 // ---------------------------------------------------------------- native / generic text files
 private static final String DOLPHIN_SECTION="(?i)(ActionReplay|Gecko|OnFrame)(_(Enabled|Disabled|RetroAchievements_Verified))?|Core|EmuState|Video(_\\w+)?|Speedhacks|Wii|DSP|Controls|Patches";
 static ArrayList<Entry> parseNative(String input,String source){
  ArrayList<Entry> result=new ArrayList<>();Entry current=null;boolean skipSection=false;
  for(String raw:input.replace("﻿","").split("\n")){
   String line=raw.trim();if(line.isEmpty()||line.startsWith("//")||line.startsWith("#")||line.startsWith(";"))continue;
   if(line.startsWith("[")&&line.endsWith("]")&&line.substring(1,line.length()-1).trim().matches(DOLPHIN_SECTION)){
    String section=line.substring(1,line.length()-1).trim();
    skipSection=!section.matches("(?i)ActionReplay|Gecko|OnFrame");current=null;continue;
   }
   if(skipSection)continue;
   if(line.startsWith("*"))continue; // Dolphin cheat description
   if(line.startsWith("[")&&line.endsWith("]")||line.startsWith("{")&&line.endsWith("}")||line.startsWith("$")){
    current=newEntry(result,source,line.startsWith("$")?line.substring(1).trim():line.substring(1,line.length()-1).trim());
    if(line.startsWith("{"))current.problem="Switch master code: applied by the emulator, not a RAM cheat";
    continue;
   }
   if(current==null)current=newEntry(result,source,source);
   try{
    if(line.startsWith("patch=")){addPnach(current,line);continue;}
    if(line.matches("(?i)([0-9a-f]{8}\\s+){2,3}[0-9a-f]{8}")){current.problem="Switch (Atmosphère) cheat: it is relative to the game's main/heap base, which RetroShark cannot map yet";continue;}
    addCodeLine(current,line);
   }catch(Exception e){if(current.problem==null)current.problem=e.getMessage()==null?"Malformed native code":e.getMessage();}
   if(result.size()>4096)throw new IllegalArgumentException("Cheat file exceeds 4096 entries.");
  }
  for(Entry e:result){flagRomOnly(e);if(e.problem==null&&e.codes.isEmpty()&&e.tokens.isEmpty())e.problem="Empty cheat";}
  return result;
 }
 private static Entry newEntry(ArrayList<Entry> result,String source,String name){Entry e=new Entry();e.id=source+":"+result.size();e.source=source;e.name=name.isEmpty()?source:name;e.format="native";result.add(e);return e;}
 /** PNACH: byte/short/word/double patches and decrypted "extended" CodeBreaker writes (types 0, 1, 2). */
 private static void addPnach(Entry e,String line){
  String[] f=line.split("//",2)[0].substring(6).trim().split(",");
  if(f.length!=5||!(f[0].trim().equals("1")||f[0].trim().equals("0"))||!f[1].trim().equalsIgnoreCase("EE"))throw new IllegalArgumentException("Only EE patches are supported.");
  long address=Long.parseUnsignedLong(f[2].trim(),16),value=Long.parseUnsignedLong(f[4].trim(),16);String type=f[3].trim().toLowerCase(Locale.ROOT);int width;
  if(type.equals("extended")){int op=(int)(address>>>28);width=op==0?1:op==1?2:op==2?4:0;if(width==0)throw new IllegalArgumentException("Extended PNACH code type "+Integer.toHexString(op).toUpperCase(Locale.ROOT)+" is conditional or dynamic.");address&=0x01FFFFFFL;}
  else width=type.equals("byte")?1:type.equals("short")?2:type.equals("word")?4:type.equals("double")?8:0;
  if(width==0)throw new IllegalArgumentException("Unsupported PNACH patch type.");
  if(e.codes.size()>=512)throw new IllegalArgumentException("Entry exceeds 512 lines.");
  e.codes.add(new long[]{address,value,width});e.format="pnach";
 }

 // ---------------------------------------------------------------- editing
 static String editableCodes(Entry entry){
  if(entry.profile)return String.format(Locale.ROOT,"%X %X",entry.offset,entry.value);
  StringBuilder lines=new StringBuilder();
  for(long[] code:entry.codes){
   if(lines.length()>0)lines.append('\n');
   lines.append(String.format(Locale.ROOT,"%08X %08X",code[0],code[1]));
   if(code.length==3)lines.append(' ').append(code[2]);
  }
  for(String token:entry.tokens){if(lines.length()>0)lines.append('\n');lines.append(token);}
  return lines.toString();
 }
 /** Edited code text: hexadecimal with or without 0x; one code per line or separated by semicolons. */
 static String normalizeCodes(String text){StringBuilder out=new StringBuilder();for(String line:text.split("[;\\r\\n]+")){String t=line.trim().replaceAll("\\s+"," ");if(t.isEmpty())continue;if(out.length()>0)out.append('\n');out.append(t);}return out.toString();}
 private static long hexNumber(String input){String t=input.trim().replaceFirst("(?i)^0x","");if(!t.matches("(?i)[0-9a-f]{1,16}"))throw new IllegalArgumentException("Use hexadecimal digits 0-9 and A-F: "+input);return Long.parseUnsignedLong(t,16);}
 static Entry edited(Entry original,String name,String source){
  Entry edit=new Entry();
  edit.id=original.id;edit.name=name;edit.game=original.game;edit.source=original.source;
  edit.format=original.format;edit.profile=original.profile;edit.bigEndian=original.bigEndian;edit.profileKind=original.profileKind;
  edit.offset=original.offset;edit.value=original.value;edit.problem=original.problem;
  // Unchanged codes (also older saved edits written with 0x prefixes) keep the imported source exactly.
  if(source.replaceAll("(?i)\\b0x","").equals(editableCodes(original).replaceAll("(?i)\\b0x",""))){edit.codes.addAll(original.codes);edit.tokens.addAll(original.tokens);return edit;}
  if(original.problem!=null)throw new IllegalArgumentException("Only the name can be edited for this unsupported cheat.");
  if(edit.profile){
   String[] fields=source.trim().split("\\s+");
   if(fields.length!=2)throw new IllegalArgumentException("Enter the RAM offset and value.");
   edit.offset=hexNumber(fields[0]);edit.value=hexNumber(fields[1]);
   if(edit.offset<0||edit.value<0||(edit.value>>>(8*(1<<edit.profileKind)))!=0)throw new IllegalArgumentException("Offset or value exceeds the supported range.");
  }else{
   boolean pnach="pnach".equals(edit.format);
   for(String line:source.split("\\r?\\n")){
    if(line.trim().isEmpty())continue;
    String[] fields=line.trim().split("\\s+");
    if(edit.codes.size()+edit.tokens.size()>=512)throw new IllegalArgumentException("Use up to 512 code lines.");
    if(fields.length==1&&edit.format!=null){addCodeLine(edit,fields[0]);continue;}
    if(fields.length!=(pnach?3:2))throw new IllegalArgumentException("Use the original columns: address and value"+(pnach?" and width.":"."));
    long address=hexNumber(fields[0]),value=hexNumber(fields[1]);
    if((address>>>32)!=0||(!pnach&&(value>>>32)!=0))throw new IllegalArgumentException("Code words must fit in 32 bits.");
    if(pnach){
     long width=hexNumber(fields[2]);
     if(width!=1&&width!=2&&width!=4&&width!=8)throw new IllegalArgumentException("Use a width of 1, 2, 4 or 8 bytes.");
     edit.codes.add(new long[]{address,value,width});
    }else edit.codes.add(new long[]{address,value});
   }
   if(edit.codes.isEmpty()&&edit.tokens.isEmpty())throw new IllegalArgumentException("Enter at least one code.");
  }
  return edit;
 }

 // ---------------------------------------------------------------- planning
 static ArrayList<Write> plan(Entry e,EmulatorMemory.Bank bank){if(e.format!=null)return planNative(e,bank);if(e.problem!=null)throw new IllegalArgumentException(e.problem);if(e.profile){if(bank==null||!bank.verified)throw new IllegalArgumentException("Validate an emulator RAM bank first.");boolean bankBig=bank.order==EmulatorMemory.BIG||bank.order==EmulatorMemory.HALF_SWAPPED;if(bank.order!=EmulatorMemory.WORD_SWAPPED&&e.bigEndian!=bankBig)throw new IllegalArgumentException("Profile byte order does not match the validated bank.");int width=1<<e.profileKind;if(width<4&&e.value>=(1L<<(8*width))||e.value>0xffffffffL)throw new IllegalArgumentException("Profile value exceeds its type.");long guest=Math.addExact(bank.guest,e.offset);ArrayList<Write> plan=new ArrayList<>();add(plan,bank,guest,width,e.value);return plan;}
  if(e.codes.isEmpty())throw new IllegalArgumentException("Cheat has no writes.");if(bank==null||!bank.verified||!bank.profile.equals("psp")||bank.order!=EmulatorMemory.LITTLE)throw new IllegalArgumentException("Validate a PSP RAM bank for this process first.");
  ArrayList<Write> writes=new ArrayList<>();
  for(int i=0;i<e.codes.size();i++){long[] code=e.codes.get(i);int type=(int)(code[0]>>>28);long base=0x08800000L+(code[0]&0x0fffffffL);
   if(type<=2){int width=1<<type;add(writes,bank,base,width,code[1]);continue;}
   if(type==4||type==8){
    // Multi-write: count and step in the header, the value (and per-step increment) on the next line.
    if(i+1>=e.codes.size())throw new IllegalArgumentException("Multi-write code is missing its data line.");
    long[] data=e.codes.get(++i);int count=(int)(code[1]>>>16),step=(int)(code[1]&0xffff);
    int width;long value,increment;
    if(type==4){width=4;value=data[0];increment=data[1];step*=4;}
    else{boolean half=(data[0]>>>28)==1;width=half?2:1;value=data[0]&(half?0xffffL:0xffL);increment=data[1]&(half?0xffffL:0xffL);if(half)step*=2;}
    if(count<=0)throw new IllegalArgumentException("Multi-write count is zero.");
    long mask=width==4?0xffffffffL:width==2?0xffffL:0xffL;
    for(int n=0;n<count;n++)add(writes,bank,base+(long)n*step,width,(value+(long)n*increment)&mask);
    continue;
   }
   throw new IllegalArgumentException("Unsupported CWCheat code type "+Integer.toHexString(type).toUpperCase(Locale.ROOT)+".");
  }return writes;
 }
 /** Translates one guest write and checks width, alignment, bank bounds, overlap and the write limit. */
 private static void add(ArrayList<Write> writes,EmulatorMemory.Bank bank,long guest,int width,long value){
  if(writes.size()>=MAX_WRITES)throw new IllegalArgumentException("Cheat expands to more than "+MAX_WRITES+" writes.");
  if(width<8&&(value>>>(width*8))!=0)throw new IllegalArgumentException("Code value exceeds its write width.");
  long at=bank.translate(guest,width);byte[] logical=new byte[width];for(int i=0;i<width;i++)logical[i]=(byte)(value>>>(8*i));byte[] raw=bank.logicalLittle(logical);int kind=width==1?0:width==2?1:width==4?2:3;
  for(Write other:writes)if(at<other.address+other.value.length&&other.address<at+width)throw new IllegalArgumentException("Overlapping writes in cheat.");
  writes.add(new Write(at,kind,raw));
 }
 private static ArrayList<Write> planNative(Entry e,EmulatorMemory.Bank bank){
  if(e.problem!=null)throw new IllegalArgumentException(e.problem);if(bank==null||!bank.verified)throw new IllegalArgumentException("Validate a console RAM bank first.");if(e.codes.isEmpty()&&e.tokens.isEmpty())throw new IllegalArgumentException("Cheat has no writes.");ArrayList<Write> writes=new ArrayList<>();String p=bank.profile;
  for(int i=0;i<e.codes.size();i++){long[] code=e.codes.get(i);long a=code[0],value=code[1];
   if(code.length==3){if(!p.equals("ps2"))throw new IllegalArgumentException("PNACH requires a validated PS2 EE bank.");add(writes,bank,a,(int)code[2],value);continue;}
   if(p.equals("ds")){int op=(int)(a>>>28);int width=op==0?4:op==1?2:op==2?1:0;if(width==0)throw unsupported(a);add(writes,bank,a&0x0fffffffL,width,value);}
   else if(p.equals("gba")||p.equals("gba-iwram")){int op=(int)(a>>>28);int width=op==3?1:op==8?2:0;if(width==0)throw unsupported(a);add(writes,bank,a&0x0fffffffL,width,value);}
   else if(p.equals("ps1")||p.equals("n64")){
    int op=(int)(a>>>24);
    if(op==0x50){
     // Serial repeater: 5000NNSS 00II, then the write it repeats.
     if(i+1>=e.codes.size())throw new IllegalArgumentException("Repeater code is missing the code it repeats.");
     long[] next=e.codes.get(++i);int count=(int)((a>>>8)&0xff),step=(int)(a&0xff);long inc=value&0xffff;int nop=(int)(next[0]>>>24);
     int width=consoleWidth(p,nop);if(width==0)throw unsupported(next[0]);
     for(int n=0;n<count;n++)add(writes,bank,bank.guest+((next[0]&0xffffff)+(long)n*step),width,(next[1]+n*inc)&(width==1?0xffL:0xffffL));
     continue;
    }
    int width=consoleWidth(p,op);if(width==0)throw unsupported(a);add(writes,bank,bank.guest+(a&0xffffff),width,value);
   }
   else if(p.equals("gc")||p.equals("wii2")){
    // Unencrypted Action Replay / Gecko RAM writes 00-05: 8/16-bit fills and 32-bit writes at 0x80000000 + 25-bit address.
    int op=(int)(a>>>24);if(op>5)throw unsupported(a);long guest=0x80000000L|(a&0x01FFFFFFL);
    if(op<=1){long count=(value>>>8)+1;for(long n=0;n<count;n++)add(writes,bank,guest+n,1,value&0xff);}
    else if(op<=3){long count=(value>>>16)+1;for(long n=0;n<count;n++)add(writes,bank,guest+2*n,2,value&0xffff);}
    else add(writes,bank,guest,4,value);
   }
   else if(p.equals("saturn")){
    int op=(int)(a>>>28);if(op==0xF||op==0xB)continue; // Action Replay master code lines: hardware setup only
    long guest=a&0x0FFFFFFFL;
    if(op==1)add(writes,bank,guest,2,value);else if(op==3)add(writes,bank,guest,1,value&0xff);else throw unsupported(a);
   }
   else if(p.equals("dc")){int op=(int)(a>>>24);int width=op==0?1:op==1?2:op==2?4:0;if(width==0)throw unsupported(a);add(writes,bank,0x8C000000L|(a&0xFFFFFF),width,value);}
   else if(p.equals("psp")){
    int type=(int)(a>>>28);if(type>2)throw unsupported(a);add(writes,bank,0x08800000L+(a&0x0fffffffL),1<<type,value);
   }
   else throw new IllegalArgumentException("These codes are not supported for the validated "+p.toUpperCase(Locale.ROOT)+" bank.");
  }
  for(String token:e.tokens)decodeToken(token,p,bank,writes);
  return writes;
 }
 private static int consoleWidth(String profile,int op){if(profile.equals("ps1"))return op==0x30?1:op==0x80?2:0;return op==0x80||op==0xA0?1:op==0x81||op==0xA1?2:0;}
 private static IllegalArgumentException unsupported(long a){return new IllegalArgumentException(String.format(Locale.ROOT,"Code %08X is a conditional, pointer or other dynamic type: it needs the emulator's cheat engine.",a));}

 /** Single-token codes by console: Pro Action Replay / GameShark RAM writes; Game Genie and ROM addresses are refused. */
 private static void decodeToken(String t,String p,EmulatorMemory.Bank bank,ArrayList<Write> writes){
  if(t.startsWith("0x")&&(p.equals("gc")||p.equals("wii2"))){
   String[] f=t.split(":");int width=f[1].equals("byte")?1:f[1].equals("word")?2:4;add(writes,bank,Long.parseUnsignedLong(f[0].substring(2),16),width,Long.parseUnsignedLong(f[2].substring(2),16));return;
  }
  if(t.contains("?"))throw new IllegalArgumentException(ROM_PATCH);
  String hex=t.replace(":","").replace("-","");boolean colon=t.contains(":");
  switch(p){
   case "nes":{
    if(t.matches(NES_GG)&&!t.matches("[0-9A-F]+"))throw new IllegalArgumentException(ROM_PATCH);
    long addr,value;
    if(colon||t.matches("[0-9A-F]{4}-[0-9A-F]{2}")){String[] f=t.split("[:-]");addr=hexOf(f[0]);value=hexOf(f[1]);}
    else if(hex.matches("[0-9A-F]{6}")){addr=hexOf(hex.substring(0,4));value=hexOf(hex.substring(4));}
    else if(hex.matches("00[0-9A-F]{6}")){addr=hexOf(hex.substring(2,6));value=hexOf(hex.substring(6));}
    else throw new IllegalArgumentException(ROM_PATCH);
    if(addr>=0x6000&&addr<0x8000)throw new IllegalArgumentException("Cartridge RAM (6000-7FFF) is outside the 2 KiB NES RAM bank.");
    if(addr>=0x2000)throw new IllegalArgumentException(ROM_PATCH);
    add(writes,bank,addr&0x7FF,1,value);return;
   }
   case "snes":{
    if(t.matches("[0-9A-F]{4}-[0-9A-F]{4}"))throw new IllegalArgumentException(ROM_PATCH);
    long addr,value;
    if(colon){String[] f=t.split(":");addr=hexOf(f[0]);value=hexOf(f[1]);}else if(hex.length()==8){addr=hexOf(hex.substring(0,6));value=hexOf(hex.substring(6));}else throw new IllegalArgumentException("Use Pro Action Replay codes (BBAAAAVV).");
    int bankByte=(int)(addr>>>16);long low=addr&0xFFFF;
    if(bankByte==0x7E||bankByte==0x7F){add(writes,bank,addr,valueWidth(value),value);return;}
    if((bankByte<0x40||bankByte>=0x80&&bankByte<0xC0)&&low<0x2000){add(writes,bank,0x7E0000L|low,valueWidth(value),value);return;}
    throw new IllegalArgumentException(ROM_PATCH);
   }
   case "gb":{
    if(t.matches("[0-9A-F]{3}-[0-9A-F]{3}(-[0-9A-F]{3})?"))throw new IllegalArgumentException(ROM_PATCH);
    long addr,value;int wramBank=1;
    if(colon){String[] f=t.split(":");addr=hexOf(f[0]);value=hexOf(f[1]);}
    else if(hex.matches("[0-9A-F]{8}")){int type=(int)hexOf(hex.substring(0,2));value=hexOf(hex.substring(2,4));addr=hexOf(hex.substring(6,8)+hex.substring(4,6));
     if(type==0x00||type==0x01)wramBank=1;else if(type>=0x80&&type<=0x87)wramBank=Math.max(1,type&7);else if(type>=0x90&&type<=0x97)wramBank=Math.max(1,type&7);else throw unsupported(hexOf(hex));}
    else throw new IllegalArgumentException("Use GameShark codes (01VVAAAA).");
    if(addr>=0xE000&&addr<0xFE00)addr-=0x2000;
    if(addr<0xC000||addr>=0xE000)throw new IllegalArgumentException(addr<0x8000?ROM_PATCH:"Address "+Long.toHexString(addr).toUpperCase(Locale.ROOT)+" is outside Game Boy work RAM.");
    long guest=addr<0xD000?addr:0xC000L+0x1000L*wramBank+(addr&0xFFF);
    add(writes,bank,guest,1,value);return;
   }
   case "genesis":{
    if(t.matches("[0-9A-Z]{4}-[0-9A-Z]{4}"))throw new IllegalArgumentException(ROM_PATCH);
    String a,v;if(colon){String[] f=t.split(":");a=f[0];v=f[1];}else if(hex.length()==10){a=hex.substring(0,6);v=hex.substring(6);}else if(hex.length()==8){a=hex.substring(0,6);v=hex.substring(6);}else throw new IllegalArgumentException("Use Pro Action Replay codes (FFAAAA:VVVV).");
    long addr=hexOf(a),value=hexOf(v);int width=v.length()<=2?1:2;
    if(addr<0x400000)throw new IllegalArgumentException(ROM_PATCH);
    if(addr<0xE00000)throw new IllegalArgumentException("Address "+a+" is outside Genesis 68K RAM.");
    add(writes,bank,0xFF0000L|(addr&0xFFFF),width,value);return;
   }
   case "sms":{
    if(t.matches("[0-9A-F]{3}-[0-9A-F]{3}(-[0-9A-F]{3})?"))throw new IllegalArgumentException(ROM_PATCH);
    long addr,value;
    if(colon){String[] f=t.split(":");addr=hexOf(f[0]);value=hexOf(f[1]);}else if(hex.matches("00[0-9A-F]{6}")){addr=hexOf(hex.substring(2,6));value=hexOf(hex.substring(6));}else throw new IllegalArgumentException("Use Pro Action Replay codes (00AA-AAVV).");
    if(addr<0xC000)throw new IllegalArgumentException(ROM_PATCH);
    add(writes,bank,0xC000L|(addr&0x1FFF),1,value);return;
   }
   case "pce":{
    long addr,value;
    if(colon){String[] f=t.split(":");addr=hexOf(f[0]);value=hexOf(f[1]);}else if(hex.length()==8){addr=hexOf(hex.substring(0,6));value=hexOf(hex.substring(6));}else throw new IllegalArgumentException("Use RAM codes (1F0AAA:VV).");
    long guest;
    if(addr>=0x1F0000&&addr<0x1F8000)guest=addr;else if((addr>>>16)==0xF8)guest=0x1F0000L|(addr&0x1FFF);else if(addr>=0x2000&&addr<0x4000)guest=0x1F0000L|(addr&0x1FFF);else throw new IllegalArgumentException(ROM_PATCH);
    add(writes,bank,guest,valueWidth(value),value);return;
   }
   default:throw new IllegalArgumentException("Code "+t+" is not a supported "+p.toUpperCase(Locale.ROOT)+" code.");
  }
 }
 private static long hexOf(String s){if(s.isEmpty()||s.length()>8)throw new IllegalArgumentException("Malformed code.");return Long.parseUnsignedLong(s,16);}
 private static int valueWidth(long value){return value>0xFF?2:1;}
}
