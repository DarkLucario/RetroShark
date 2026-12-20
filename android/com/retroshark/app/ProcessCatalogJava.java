package com.retroshark.app;
import android.content.*;
import android.content.pm.*;
import android.graphics.drawable.Drawable;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

final class ProcessCatalogJava {
    private static final Map<String, EmulatorTools.GameId> GAME_IDS = new HashMap<>();

    static final class Entry {
        static final int EMULATOR = 0, GAME = 1, INSTALLED = 2, SYSTEM = 3;
        String pid,token,command,packageName,name,architecture,gameTitle,gameInfo;
        long kib;boolean installed;int category;Drawable icon;
        String information(){return name+" ["+architecture+"] ["+pid+"] ["+(kib/1024)+" MiB RSS]"+(gameInfo!=null&&!gameInfo.isEmpty()?"\n"+gameInfo:"");}
        Intent target(Context context){return new Intent(context,LiveOverlayService.class).putExtra("pid",pid).putExtra("token",token)
            .putExtra("name",name).putExtra("package",packageName).putExtra("architecture",architecture).putExtra("rss",kib);}
    }
    private static final String[] EMULATOR_TOKENS={
        "retroarch","ppsspp","dolphin","duckstation","aethersx2","nethersx2","citra","lime3ds","azahar",
        "yuzu","sudachi","suyu","eden","skyline","strato","ryujinx","eggns","drastic","melonds",
        "mupen64","redream","flycast","vita3k","winlator","scummvm","myboy","myoldboy","johnemulators",
        "pizzaboy","lemuroid","epsxe","fpse","explusalpha","snes9x","dosbox","magicbox","exagear","mobox",
        "hakux","haku_x","xemu"
    };
    private static final String[] WINE_SYSTEM_EXES={
        "steam.exe","winedevice.exe","services.exe","explorer.exe","plugplay.exe","svchost.exe",
        "rpcss.exe","conhost.exe","tabtip.exe","winemenubuilder.exe","rundll32.exe","start.exe",
        "wineboot.exe","wineserver.exe","lsass.exe","csrss.exe","wininit.exe","smss.exe",
        "spoolsv.exe","dllhost.exe","msiexec.exe","regedit.exe","taskmgr.exe"
    };
    private static String pcGameExeName(String command){
        if(command==null)return null;
        String norm=command.replace('\\','/');
        int slash=norm.lastIndexOf('/');
        String base=slash>=0?norm.substring(slash+1):norm;
        String low=base.toLowerCase(Locale.ROOT);
        if(!low.endsWith(".exe"))return null;
        if(low.startsWith("unitycrashhandler")||low.equals("crashpad_handler.exe"))return null;
        for(String sys:WINE_SYSTEM_EXES)if(low.equals(sys))return null;
        return base;
    }
    static boolean isEmulator(Entry e){
        String pkg=e.packageName==null?"":e.packageName.toLowerCase(Locale.ROOT);
        String name=e.name==null?"":e.name.toLowerCase(Locale.ROOT);
        for(String token:EMULATOR_TOKENS)if(pkg.contains(token)||name.contains(token))return true;
        return false;
    }
    /** Root managers, HakuX UI wrapper, and browser helper/sandbox processes are listed with system processes. */
    static boolean treatedAsSystem(Entry e){
        String pkg=e.packageName==null?"":e.packageName,name=e.name==null?"":e.name;
        if(pkg.equals("com.topjohnwu.magisk")||name.equals("Magisk")||name.startsWith("Magisk ("))return true;
        if(pkg.equals("com.rfandango.haku_x")&&(e.command==null||!e.command.contains(":native")))return true;
        boolean firefox=pkg.startsWith("org.mozilla.")||name.startsWith("Firefox");
        return firefox&&e.command!=null&&e.command.contains(":");
    }
    static ArrayList<Entry> load(Context context, boolean refreshGameIds)throws Exception {
        File helper=HelperInstaller.install(context);
        Process p=RootBridge.helper(helper.getAbsolutePath(),"list");
        byte[] raw=RootBridge.readStdout(p,4*1024*1024,30,"Process list");
        ArrayList<Entry> result=new ArrayList<>();PackageManager pm=context.getPackageManager();
        for(String line:new String(raw,StandardCharsets.UTF_8).split("\n")){
            String[] f=line.split("\t");if(f.length<3)continue;
            if(f[2].startsWith("com.retroshark.app")||f[2].contains("/com.retroshark.app/"))continue;
            Entry e=new Entry();e.pid=f[0];e.token=f[1];e.command=f[2];
            String exe=pcGameExeName(f[2]);
            e.packageName=exe!=null?exe:f[2].split(":",2)[0];
            e.name=exe!=null?exe.substring(0,exe.length()-4):e.packageName;
            e.architecture=f.length>3?f[3]:"unknown";try{e.kib=f.length>4?Long.parseLong(f[4]):0;}catch(NumberFormatException ignored){}
            int uid=0;if(f.length>5)try{uid=Integer.parseInt(f[5]);}catch(NumberFormatException ignored){}
            boolean game=exe!=null;
            if(exe!=null){
                e.installed=true;
            }else try {
                ApplicationInfo a=pm.getApplicationInfo(e.packageName,0);e.name=pm.getApplicationLabel(a).toString();if(e.command.contains(":"))e.name+=" ("+e.command.substring(e.command.indexOf(':')+1)+")";
                e.installed=(a.flags&ApplicationInfo.FLAG_SYSTEM)==0;
                game=(a.flags&ApplicationInfo.FLAG_IS_GAME)!=0||(android.os.Build.VERSION.SDK_INT>=26&&a.category==ApplicationInfo.CATEGORY_GAME);
                if(e.installed)e.icon=pm.getApplicationIcon(a);
            }catch(PackageManager.NameNotFoundException ignored){}
            if(e.installed&&treatedAsSystem(e))e.installed=false;
            e.category=!e.installed?Entry.SYSTEM:isEmulator(e)?Entry.EMULATOR:game?Entry.GAME:Entry.INSTALLED;
            // Show the detected game below its emulator or PC-game process in the picker. This
            // detector can scan guest RAM, so reuse results during four-second live refreshes;
            // an explicit refresh asks for a new detection (useful after changing games).
            if(exe!=null||e.category==Entry.EMULATOR){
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
            result.add(e);
        }
        synchronized(GAME_IDS){
            HashSet<String> live=new HashSet<>();
            for(Entry e:result)live.add(e.pid+":"+e.token);
            GAME_IDS.keySet().retainAll(live);
        }
        result.sort((a,b)->{int c=Integer.compare(a.category,b.category);if(c==0)c=a.name.compareToIgnoreCase(b.name);if(c==0)c=a.pid.compareTo(b.pid);return c;});
        return result;
    }
}
