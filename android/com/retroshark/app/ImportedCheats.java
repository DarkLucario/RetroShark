package com.retroshark.app;
import java.util.*;
/**
 * Cheat file parsing and write planning. Every supported code is a constant RAM write (held by the cheat loop);
 * conditionals, pointers, ROM patches (Game Genie) and encrypted codes are listed with a reason and never written.
 * Two-word codes ({@link Entry#codes}) and single-token codes ({@link Entry#tokens}) are decoded at activation time by
 * the verified bank's console profile, so one file format can serve several consoles.
 */
final class ImportedCheats {
 static final class Entry{String id,name,game="",source,problem,format;boolean profile,bigEndian;int profileKind;long offset,value;final ArrayList<long[]> codes=new ArrayList<>();final ArrayList<String> tokens=new ArrayList<>();}
 static final class Write{final long address;final int kind;final byte[] value;Write(long a,int k,byte[] v){address=a;kind=k;value=v;}}
 static final int MAX_WRITES=4096;
 static final String ROM_PATCH="Game Genie / ROM patch: it changes cartridge ROM reads, which RetroShark cannot patch safely. Enable it in the emulator's cheat menu.";

 /** Chooses the parser from the file's content: RetroArch .cht, CWCheat, or any other text cheat file. */
 static ArrayList<Entry> parseAny(String text,String source){
  return unpack(NativeLogic.importedCheatsParse(text,source,0));
 }
 static ArrayList<Entry> parse(String input,String source){
  return unpack(NativeLogic.importedCheatsParse(input,source,1));
 }
 static ArrayList<Entry> parseProfile(String input,String source){
  return unpack(NativeLogic.importedCheatsParse(input,source,2));
 }
 // Shared JNI field order matches cheat_fields and cheat_entries in logic_jni.rs.
 private static String[] pack(List<Entry> rows){
  ArrayList<String> data=new ArrayList<>();
  for(Entry e:rows){
   Collections.addAll(data,e.id,e.name,e.game,e.source,e.problem,e.format,Boolean.toString(e.profile),
       Boolean.toString(e.bigEndian),Integer.toString(e.profileKind),Long.toString(e.offset),Long.toString(e.value),
       Integer.toString(e.codes.size()));
   for(long[] code:e.codes){
    data.add(Integer.toString(code.length));
    for(long word:code)data.add(Long.toString(word));
   }
   data.add(Integer.toString(e.tokens.size()));
   data.addAll(e.tokens);
  }
  return data.toArray(new String[0]);
 }
 static boolean romOnly(String t){ return NativeLogic.importedCheatsRomOnly(t); }
 private static ArrayList<Entry> unpack(String[] data){
  ArrayList<Entry> rows=new ArrayList<>();
  for(int i=0;i<data.length;){
   Entry e=new Entry();
   e.id=data[i++];e.name=data[i++];e.game=data[i++];e.source=data[i++];
   String problem=data[i++],format=data[i++];
   e.problem=problem.isEmpty()?null:problem;
   e.format=format.isEmpty()?null:format;
   e.profile=Boolean.parseBoolean(data[i++]);e.bigEndian=Boolean.parseBoolean(data[i++]);
   e.profileKind=Integer.parseInt(data[i++]);e.offset=Long.parseLong(data[i++]);e.value=Long.parseLong(data[i++]);
   int count=Integer.parseInt(data[i++]);
   for(int j=0;j<count;j++){
    long[] code=new long[Integer.parseInt(data[i++])];
    for(int k=0;k<code.length;k++)code[k]=Long.parseLong(data[i++]);
    e.codes.add(code);
   }
   count=Integer.parseInt(data[i++]);
   for(int j=0;j<count;j++)e.tokens.add(data[i++]);
   rows.add(e);
  }
  return rows;
 }
 static ArrayList<Entry> parseNative(String input,String source){
  return unpack(NativeLogic.importedCheatsParse(input,source,3));
 }
 // Editing uses the same entry transport as parsing.
 static ArrayList<Entry> savedEdits(List<Entry> rows,String[] changes){
  return unpack(NativeLogic.importedCheatsEdit(pack(rows),changes,true));
 }
 static String editableCodes(Entry entry){
  return NativeLogic.importedCheatsText(null,pack(Collections.singletonList(entry)));
 }
 static String normalizeCodes(String text){return NativeLogic.importedCheatsText(text,null);}
 static Entry edited(Entry original,String name,String source){
  return unpack(NativeLogic.importedCheatsEdit(pack(Collections.singletonList(original)),new String[]{name,source},false)).get(0);
 }
 static ArrayList<Write> plan(Entry e,EmulatorMemory.Bank bank){
  return plans(Collections.singletonList(e),bank).get(0);
 }
 static ArrayList<ArrayList<Write>> plans(List<Entry> entries,EmulatorMemory.Bank bank){
  long[] bounds=bank==null?null:new long[]{bank.host,bank.end,bank.guest,bank.order,bank.verified?1:0};
  String[] data=NativeLogic.importedCheatsPlan(pack(entries),bounds,bank==null?"":bank.profile);
  ArrayList<ArrayList<Write>> batches=new ArrayList<>();
  for(int i=0;i<data.length;){
   int count=Integer.parseInt(data[i++]);
   ArrayList<Write> rows=new ArrayList<>(count);
   for(int j=0;j<count;j++){
    long address=Long.parseLong(data[i++]);
    int kind=Integer.parseInt(data[i++]);
    byte[] value=new byte[Integer.parseInt(data[i++])];
    for(int k=0;k<value.length;k++)value[k]=(byte)Integer.parseInt(data[i++]);
    rows.add(new Write(address,kind,value));
   }
   batches.add(rows);
  }
  return batches;
 }
}
