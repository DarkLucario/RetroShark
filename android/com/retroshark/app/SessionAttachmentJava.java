package com.retroshark.app;
import java.io.File;
/** Clear only the transient process attachment, never saved lists/imports/settings. */
final class SessionAttachmentJava {
 static void clear(File directory){for(String name:new String[]{"live-session.json","live-session.dsw","live-session.json.tmp","live-session.dsw.tmp"}){File file=new File(directory,name);if(file.exists()&&!file.delete())android.util.Log.w("RetroShark","Could not remove process attachment "+name);}
  File cache=new File(directory,"numeric-results");
  try{if(cache.isDirectory()&&cache.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile())){File[] files=cache.listFiles();if(files!=null)for(File file:files)if(file.getName().matches("results-[0-9]+\\.dsr(?:\\.idx)?")&&!file.isDirectory()&&file.getCanonicalFile().getParentFile().equals(cache.getCanonicalFile()))if(!file.delete())android.util.Log.w("RetroShark","Could not remove transient result store "+file.getName());}}catch(java.io.IOException e){android.util.Log.w("RetroShark","Could not clean transient result stores",e);}
 }
}
