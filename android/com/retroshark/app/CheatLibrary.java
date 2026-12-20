package com.retroshark.app;
import android.content.*;import android.net.Uri;import android.database.Cursor;import android.provider.DocumentsContract;import java.io.*;import java.nio.charset.StandardCharsets;import java.nio.file.*;import java.security.MessageDigest;import java.util.*;import java.util.zip.*;
/** Bounded SAF library access. Imported code is data and never executes during import. */
final class CheatLibrary {
 static final int MAX_FILE=16*1024*1024,MAX_TOTAL=64*1024*1024,MAX_FILES=512;
 static final String[] FORMATS={"CWCheat (PSP) .ini","GameShark (PS1 / N64) .cht","CodeBreaker (PS2) .pnach","Action Replay (DS / 3DS) .txt","Gecko / Action Replay (GC / Wii) .ini","RetroArch .cht","Atmosphere (Switch) .txt"};
 static String extension(int format){ return NativeLogic.cheatLibraryExtension(format); }
 static String template(int format){ return NativeLogic.cheatLibraryTemplate(format); }
 private static final class Pages{
  final InputStream input;
  final byte[] page=new byte[8192];
  Pages(InputStream input){this.input=input;}
  byte[] next()throws IOException{
   int n=input.read(page);
   return n<0?null:n==page.length?page:Arrays.copyOf(page,n);
  }
 }
 static byte[] read(InputStream in,int limit)throws IOException{
  return NativeLogic.cheatLibraryRead(in==null?null:new Pages(in),limit);
 }
 static String name(Context c,Uri uri){try(Cursor q=c.getContentResolver().query(uri,new String[]{"_display_name"},null,null,null)){if(q!=null&&q.moveToFirst())return q.getString(0);}catch(Exception ignored){}return "cheats.txt";}
 static void archive(Context c,String name,byte[] data)throws Exception{File folder=new File(c.getFilesDir(),"cheat-imports");folder.mkdirs();StringBuilder id=new StringBuilder();for(byte b:MessageDigest.getInstance("SHA-256").digest(data))id.append(String.format(Locale.ROOT,"%02x",b&255));String clean=NativeLogic.cheatLibraryCleanArchiveName(name);File destination=new File(folder,id.substring(0,16)+"-"+clean);Files.write(destination.toPath(),data);}
 /** Deletes the two leftover default cheats (gg-list-default.txt archive and the "Set byte at 0x200" profile) once per install. */
 static synchronized void removeLegacyDefaults(Context c){SharedPreferences prefs=c.getSharedPreferences("cheat-library",0);if(prefs.getBoolean("legacyDefaultsRemoved",false))return;ArrayList<File> candidates=new ArrayList<>();File[] archived=new File(c.getFilesDir(),"cheat-imports").listFiles();if(archived!=null)candidates.addAll(Arrays.asList(archived));candidates.add(new File(c.getFilesDir(),"retroshark-profile.cht"));candidates.add(new File(c.getFilesDir(),"cwcheat-import.txt"));
  for(int start=0;start<candidates.size();start+=32){
   int n=Math.min(32,candidates.size()-start);
   String[] names=new String[n],texts=new String[n];
   for(int i=0;i<n;i++)try{
    File file=candidates.get(start+i);
    if(!file.isFile())continue;
    names[i]=file.getName();
    if(file.length()<65536)texts[i]=new String(Files.readAllBytes(file.toPath()),StandardCharsets.UTF_8);
   }catch(Exception ignored){}
   for(long index:NativeLogic.cheatLibraryFiles(names,texts))try{
    File file=candidates.get(start+(int)index);
    if(file.isFile()&&!file.delete())android.util.Log.w("RetroShark","Could not remove legacy cheat "+file.getName());
   }catch(Exception ignored){}
  }
  prefs.edit().putBoolean("legacyDefaultsRemoved",true).apply();}
 static int importDatabase(Context c,Uri uri)throws Exception{
  byte[] data;
  try(InputStream in=c.getContentResolver().openInputStream(uri)){data=read(in,MAX_TOTAL);}
  if(!NativeLogic.cheatLibraryZip(data)){archive(c,name(c,uri),data);return 1;}
  int count=0,total=0;
  try(ZipInputStream zip=new ZipInputStream(new ByteArrayInputStream(data))){
   ZipEntry entry;
   while((entry=zip.getNextEntry())!=null){
    if(entry.isDirectory())continue;
    count=NativeLogic.cheatLibraryLimit(0,count+1);
    byte[] bytes=read(zip,MAX_FILE);
    total=NativeLogic.cheatLibraryLimit(1,total+bytes.length);
    archive(c,new File(entry.getName().replace('\\','/')).getName(),bytes);
   }
  }
  return count;
 }
 static ArrayList<ImportedCheats.Entry> parse(String text,String source){return ImportedCheats.parseAny(text,source);}
 /** Parsed entries per cheat file, reused while the file's modified time and size are unchanged (avoids SAF re-reads on tab switches). */
 private static final java.util.Map<String,Object[]> PARSED=new java.util.HashMap<>();
 static synchronized ArrayList<ImportedCheats.Entry> cached(String key,String stamp){Object[] hit=PARSED.get(key);return hit!=null&&stamp.equals(hit[0])?(ArrayList<ImportedCheats.Entry>)hit[1]:null;}
 static synchronized void remember(String key,String stamp,ArrayList<ImportedCheats.Entry> entries){if(PARSED.size()>1024)PARSED.clear();PARSED.put(key,new Object[]{stamp,new ArrayList<>(entries)});}
 static ArrayList<ImportedCheats.Entry> directory(Context c)throws Exception{
  ArrayList<ImportedCheats.Entry> entries=new ArrayList<>();
  String value=c.getSharedPreferences("cheat-library",0).getString("tree","");
  if(value.isEmpty())return entries;
  Uri tree=Uri.parse(value);
  ArrayDeque<String> pending=new ArrayDeque<>();
  pending.add(DocumentsContract.getTreeDocumentId(tree));
  int files=0,total=0,dirs=0;
  while(!pending.isEmpty()){
   dirs=NativeLogic.cheatLibraryLimit(2,dirs+1);
   Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(tree,pending.removeFirst());
   try(Cursor q=c.getContentResolver().query(children,new String[]{"document_id","_display_name","mime_type","last_modified","_size"},null,null,null)){
    if(q==null)continue;
    while(!q.isAfterLast()){
     ArrayList<String> ids=new ArrayList<>(),names=new ArrayList<>(),stamps=new ArrayList<>();
     while(ids.size()<128&&q.moveToNext()){
      String id=q.getString(0);
      if(DocumentsContract.Document.MIME_TYPE_DIR.equals(q.getString(2))){pending.add(id);continue;}
      ids.add(id);names.add(q.getString(1));
      stamps.add((q.isNull(3)?0:q.getLong(3))+":"+(q.isNull(4)?-1:q.getLong(4)));
     }
     if(ids.isEmpty())break;
     for(long index:NativeLogic.cheatLibraryFiles(names.toArray(new String[0]),null)){
      int i=(int)index;
      String id=ids.get(i),name=names.get(i),stamp=stamps.get(i);
      files=NativeLogic.cheatLibraryLimit(3,files+1);
      ArrayList<ImportedCheats.Entry> hit=cached("dir:"+id,stamp);
      if(hit!=null){NativeLogic.cheatLibraryLimit(5,entries.size()+hit.size());entries.addAll(hit);continue;}
      byte[] data;
      try(InputStream in=c.getContentResolver().openInputStream(DocumentsContract.buildDocumentUriUsingTree(tree,id))){
       data=read(in,MAX_FILE);
      }
      total=NativeLogic.cheatLibraryLimit(4,total+data.length);
      try{
       ArrayList<ImportedCheats.Entry> parsed=parse(new String(data,StandardCharsets.UTF_8),name);
       NativeLogic.cheatLibraryLimit(5,entries.size()+parsed.size());
       for(ImportedCheats.Entry e:parsed)e.id=id+":"+e.id;
       remember("dir:"+id,stamp,parsed);
       entries.addAll(parsed);
      }catch(Exception e){
       ImportedCheats.Entry row=new ImportedCheats.Entry();
       row.id=id;row.name=name;row.source=name;row.problem=e.getMessage();entries.add(row);
      }
     }
    }
   }
  }
  return entries;
 }
}
