package com.retroshark.app;
import android.content.*;import android.net.Uri;import android.database.Cursor;import android.provider.DocumentsContract;import org.json.*;import java.io.*;import java.nio.charset.StandardCharsets;import java.util.*;
/** Saved-value profiles are data; loading never writes memory or arms a freeze. */
final class SavedProfiles {
 static final String PREFS="saved-profile-storage";static final int MAX=32*1024*1024;
 static final class Ref{final String name;final Uri uri;final File file;final long modified;Ref(String n,Uri u,File f){this(n,u,f,f==null?0:f.lastModified());}Ref(String n,Uri u,File f,long m){name=n;uri=u;file=f;modified=m;}}
 /** Lightweight per-file metadata (package, gameId, name) so callers can match profiles without parsing full payloads. */
 static final class Meta{final String pkg,gameId,name;Meta(String p,String g,String n){pkg=p;gameId=g;name=n;}}
 static final String INDEX="saved-profile-index";
 static Meta meta(Context c,Ref ref)throws Exception{android.content.SharedPreferences index=c.getSharedPreferences(INDEX,0);String key=ref.name;String cached=index.getString(key,null);if(cached!=null){String[] f=cached.split("\t",-1);if(f.length==4&&Long.toString(ref.modified).equals(f[0]))return new Meta(f[1],f[2],f[3]);}JSONObject root=read(c,ref);Meta m=new Meta(root.optString("package",""),root.optString("gameId",""),root.optString("name",ref.name));remember(c,key,ref.modified,m);return m;}
 private static void remember(Context c,String key,long modified,Meta m){c.getSharedPreferences(INDEX,0).edit().putString(key,modified+"\t"+m.pkg.replace('\t',' ')+"\t"+m.gameId.replace('\t',' ')+"\t"+m.name.replace('\t',' ')).apply();}
 private static long[] bankData(EmulatorMemory.Bank bank) {
  return bank==null?null:new long[]{bank.host,bank.end,bank.guest,bank.order,bank.verified?1:0};
 }
 static JSONObject capture(String name,String app,String pid,String token,List<LiveSavedList.Entry> entries,EmulatorMemory.Bank bank)throws Exception{return capture(name,app,pid,token,entries,bank,"","");}
 static JSONObject capture(String name,String app,String pid,String token,List<LiveSavedList.Entry> entries,EmulatorMemory.Bank bank,String gameId,String gameTitle)throws Exception{
  String[] meta={name,app,pid,token,gameId,gameTitle,bank==null?null:bank.profile};
  return new JSONObject(NativeLogic.savedProfilesCapture(meta,System.currentTimeMillis(),bankData(bank),SavedListWire.pack(entries)));
 }
 static ArrayList<LiveSavedList.Entry> decode(JSONObject root,String app,String pid,String token,EmulatorMemory.Bank bank)throws Exception{
  String[] meta={app,pid,token,bank==null?null:bank.profile};
  byte[] packed=NativeLogic.savedProfilesDecode(root.toString(),meta,bankData(bank));
  ArrayList<LiveSavedList.Entry> rows=SavedListWire.unpack(packed);
  for(LiveSavedList.Entry e:rows){e.held=null;e.available=false;}
  return rows;
 }
 static ArrayList<Ref> list(Context c)throws Exception{ArrayList<Ref> out=new ArrayList<>();String selected=c.getSharedPreferences(PREFS,0).getString("tree","");if(selected.isEmpty()){File dir=new File(c.getFilesDir(),"saved-profiles");File[] files=dir.listFiles();if(files!=null)for(File f:files)if(f.isFile()&&f.getName().endsWith(".dsprofile.json"))out.add(new Ref(f.getName(),null,f));}else{Uri tree=Uri.parse(selected);Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(tree,DocumentsContract.getTreeDocumentId(tree));try(Cursor q=c.getContentResolver().query(children,new String[]{"document_id","_display_name","mime_type","last_modified"},null,null,null)){if(q==null)throw new IOException("Cannot read profile directory.");while(q.moveToNext()){if(out.size()>=512)throw new IOException("Profile directory exceeds512 files.");if(q.getString(1).endsWith(".dsprofile.json"))out.add(new Ref(q.getString(1),DocumentsContract.buildDocumentUriUsingTree(tree,q.getString(0)),null,q.isNull(3)?0:q.getLong(3)));}}}out.sort((a,b)->a.name.compareToIgnoreCase(b.name));return out;}
 static JSONObject read(Context c,Ref ref)throws Exception{try(InputStream in=ref.uri==null?new FileInputStream(ref.file):c.getContentResolver().openInputStream(ref.uri);ByteArrayOutputStream out=new ByteArrayOutputStream()){if(in==null)throw new IOException("Cannot read profile.");byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(out.size()+n>MAX)throw new IOException("Profile exceeds 32 MiB.");out.write(b,0,n);}return new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));}}
 static void save(Context c,JSONObject profile)throws Exception{byte[] data=profile.toString(2).getBytes(StandardCharsets.UTF_8);if(data.length>MAX)throw new IOException("Profile exceeds 32 MiB.");String name=NativeLogic.savedProfilesSanitizeFilename(profile.getString("name"),System.currentTimeMillis());String selected=c.getSharedPreferences(PREFS,0).getString("tree","");if(selected.isEmpty()){File dir=new File(c.getFilesDir(),"saved-profiles");if(!dir.isDirectory()&&!dir.mkdirs())throw new IOException("Cannot create profile directory.");File tmp=new File(dir,name+".tmp");java.nio.file.Files.write(tmp.toPath(),data);java.nio.file.Files.move(tmp.toPath(),new File(dir,name).toPath(),java.nio.file.StandardCopyOption.ATOMIC_MOVE);}else{Uri tree=Uri.parse(selected),parent=DocumentsContract.buildDocumentUriUsingTree(tree,DocumentsContract.getTreeDocumentId(tree)),doc=DocumentsContract.createDocument(c.getContentResolver(),parent,"application/json",name);if(doc==null)throw new IOException("Cannot create profile file.");try(OutputStream out=c.getContentResolver().openOutputStream(doc)){if(out==null)throw new IOException("Cannot write profile file.");out.write(data);}}}
}
