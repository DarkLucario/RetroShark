package com.retroshark.app;
import android.content.*;
import android.content.pm.*;
import android.graphics.drawable.Drawable;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

final class ProcessCatalog {
    private static final Map<String, EmulatorTools.GameId> GAME_IDS = new HashMap<>();

    static final class Entry {
        static final int EMULATOR = 0, GAME = 1, INSTALLED = 2, SYSTEM = 3;
        String pid,token,command,packageName,name,architecture,gameTitle,gameInfo;
        long kib;boolean installed;int category;Drawable icon;
        private String description;
        String information(){ return description != null ? description : NativeLogic.processCatalogFormatInformation(name,architecture,pid,kib,gameInfo); }
        Intent target(Context context){return new Intent(context,LiveOverlayService.class).putExtra("pid",pid).putExtra("token",token)
            .putExtra("name",name).putExtra("package",packageName).putExtra("architecture",architecture).putExtra("rss",kib);}
    }
    // The package and executable rules live in process_catalog.rs.
    private static String pcGameExeName(String command){ return NativeLogic.processCatalogPcGameExeName(command); }
    static boolean isEmulator(Entry e){ return NativeLogic.processCatalogIsEmulator(e.packageName,e.name); }
    /** Root managers, HakuX UI wrapper, and browser helper/sandbox processes are listed with system processes. */
    static boolean treatedAsSystem(Entry e){ return NativeLogic.processCatalogTreatedAsSystem(e.packageName,e.name,e.command); }
    static ArrayList<Entry> load(Context context, boolean refreshGameIds)throws Exception {
        File helper=HelperInstaller.install(context);
        Process p=RootBridge.helper(helper.getAbsolutePath(),"list");
        byte[] raw=RootBridge.readStdout(p,4*1024*1024,30,"Process list");
        ArrayList<Entry> result=new ArrayList<>();PackageManager pm=context.getPackageManager();
        String[] rows = NativeLogic.processCatalogRows(new String(raw,StandardCharsets.UTF_8));
        String[] fields = new String[rows.length / 9 * 5];
        for(int r=0; r<rows.length; r+=9) {
            Entry e = new Entry();
            e.pid=rows[r]; e.token=rows[r+1]; e.command=rows[r+2];
            e.packageName=rows[r+3]; e.name=rows[r+4]; e.architecture=rows[r+5];
            e.kib=Long.parseLong(rows[r+6]);
            boolean game=Boolean.parseBoolean(rows[r+8]);
            if(game){
                e.installed=true;
            }else try {
                ApplicationInfo a=pm.getApplicationInfo(e.packageName,0);e.name=pm.getApplicationLabel(a).toString();if(e.command.contains(":"))e.name+=" ("+e.command.substring(e.command.indexOf(':')+1)+")";
                e.installed=(a.flags&ApplicationInfo.FLAG_SYSTEM)==0;
                game=(a.flags&ApplicationInfo.FLAG_IS_GAME)!=0||(android.os.Build.VERSION.SDK_INT>=26&&a.category==ApplicationInfo.CATEGORY_GAME);
                if(e.installed)e.icon=pm.getApplicationIcon(a);
            }catch(PackageManager.NameNotFoundException ignored){}
            int offset=result.size()*5;
            fields[offset]=e.packageName; fields[offset+1]=e.name; fields[offset+2]=e.command;
            fields[offset+3]=Boolean.toString(e.installed); fields[offset+4]=Boolean.toString(game);
            result.add(e);
        }
        byte[] categories=NativeLogic.processCatalogCategories(fields);
        for(int i=0; i<result.size(); i++) {
            Entry e=result.get(i);
            int uid=Integer.parseInt(rows[i*9+7]);
            e.category=categories[i];
            e.installed=e.category!=Entry.SYSTEM;
            // Show the detected game below its emulator or PC-game process in the picker. This
            // detector can scan guest RAM, so reuse results during four-second live refreshes;
            // an explicit refresh asks for a new detection (useful after changing games).
            if(Boolean.parseBoolean(rows[i*9+8])||e.category==Entry.EMULATOR){
                String key=e.pid+":"+e.token;
                EmulatorTools.GameId detected;
                boolean cached;
                synchronized(GAME_IDS){cached=!refreshGameIds&&GAME_IDS.containsKey(key);detected=cached?GAME_IDS.get(key):null;}
                if(!cached){
                    try{detected=EmulatorTools.detectGameId(helper.getAbsolutePath(),e.pid,e.token);}
                    catch(Exception ignored){detected=null;}
                    synchronized(GAME_IDS){GAME_IDS.put(key,detected);}
                }
                if(detected!=null&&detected.found()){
                    e.gameTitle=detected.displayTitle(true);
                    e.gameInfo=detected.summary();
                }
            }
            if(e.icon==null&&uid>0){
                try{String[] pkgs=pm.getPackagesForUid(uid);if(pkgs!=null&&pkgs.length>0)e.icon=pm.getApplicationIcon(pkgs[0]);}catch(Exception ignored){}
            }
            if(e.icon==null)e.icon=pm.getDefaultActivityIcon();
            fields[i*5]=e.name; fields[i*5+1]=e.architecture; fields[i*5+2]=e.pid;
            fields[i*5+3]=Long.toString(e.kib); fields[i*5+4]=e.gameInfo;
        }
        String[] descriptions=NativeLogic.processCatalogDescriptions(fields);
        for(int i=0; i<result.size(); i++) result.get(i).description=descriptions[i];
        synchronized(GAME_IDS){
            HashSet<String> live=new HashSet<>();
            for(Entry e:result)live.add(e.pid+":"+e.token);
            GAME_IDS.keySet().retainAll(live);
        }
        result.sort((a,b)->{int c=Integer.compare(a.category,b.category);if(c==0)c=a.name.compareToIgnoreCase(b.name);if(c==0)c=a.pid.compareTo(b.pid);return c;});
        return result;
    }
}
