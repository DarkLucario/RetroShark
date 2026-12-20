package com.retroshark.app;
import android.app.*;
import android.content.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.*;

final class EmulatorToolsJava {
    interface Range {void use(long start,long end);}
    static final class GameId {
        final String source,system,profile,gameId,title,path;final long bankStart;
        /** From `gameidfull`: the region catalog and raw /proc maps read during detection; empty otherwise. */
        String regions="",maps="";
        /** Release region (USA, EU, JP, ...); empty when the ID carries none. */
        String region="";
        GameId(String source,String system,String profile,String gameId,String title,String path,long bankStart){this.source=source;this.system=system;this.profile=profile;this.gameId=gameId;this.title=title;this.path=path;this.bankStart=bankStart;}
        boolean found(){return !"none".equals(source)&&!gameId.isEmpty();}
        String displayTitle(){return displayTitle(false);}
        /** `<name> [<region>] [<id>]` when showRegion and a region is known, otherwise `<name> [<id>]`. */
        String displayTitle(boolean showRegion){
            if(!found())return "";
            String tag=showRegion&&!region.isEmpty()?"["+region+"] ":"";
            return title.isEmpty()?(system+" · "+tag+"["+gameId+"]"):(title+" "+tag+"["+gameId+"]");
        }
        String summary(){
            if(!found())return "No console game ID detected in open files or guest RAM.";
            String via="fd".equals(source)?"Open ROM/ISO (/proc/pid/fd)":"Guest RAM signature";
            return system+" · "+gameId+(region.isEmpty()?"":" · "+region)+(title.isEmpty()?"":" · "+title)+"\nSource: "+via+(path.isEmpty()?"":"\nPath: "+path);
        }
    }
    static GameId detectGameId(String helper,String pid,String token)throws Exception{
        return parseGameId(new String(root(helper,"gameid",pid,token,"0","0"),StandardCharsets.UTF_8).trim());
    }
    static android.graphics.drawable.Drawable loadGameIcon(Context context,String helper,String pid,String token,String appId){
        try{
            String id=appId!=null&&appId.matches("[0-9]+")?appId:"0";
            byte[] raw=root(helper,"gameicon",pid,token,id,"0");
            if(raw.length==0)return null;
            android.graphics.Bitmap bmp=android.graphics.BitmapFactory.decodeByteArray(raw,0,raw.length);
            return bmp==null?null:new android.graphics.drawable.BitmapDrawable(context.getResources(),bmp);
        }catch(Exception ignored){return null;}
    }
    /** One root call for attach/resume: detection plus the region catalog and maps it read. */
    static GameId detectGameIdFull(String helper,String pid,String token)throws Exception{
        String raw=new String(root(helper,"gameidfull",pid,token,"0","0"),StandardCharsets.UTF_8);
        int r=raw.indexOf("\n--REGIONS--\n"),m=raw.indexOf("\n--MAPS--\n");
        if(r<0||m<r)return parseGameId(raw.trim());
        GameId det=parseGameId(raw.substring(0,r).trim());
        det.regions=raw.substring(r+13,m+1);det.maps=raw.substring(m+10);
        return det;
    }
    private static GameId parseGameId(String raw)throws Exception{
        org.json.JSONObject json=new org.json.JSONObject(raw);
        String bankHex=json.optString("bankStart","");
        long bankStart=bankHex.isEmpty()?0:Long.parseUnsignedLong(bankHex,16);
        GameId det=new GameId(json.optString("source","none"),json.optString("system",""),json.optString("profile",""),json.optString("gameId",""),json.optString("title",""),json.optString("path",""),bankStart);
        det.region=json.optString("region","");
        return det;
    }
    private static byte[] root(String helper,String operation,String pid,String token,String address,String size)throws Exception{
        if(!operation.matches("[a-z]+")||!pid.matches("[0-9]+")||!token.matches("[0-9]+")||!address.matches("[0-9]+")||!size.matches("[0-9]+"))throw new IOException("Invalid request.");
        Process p=RootBridge.helper(helper,operation,pid,token,address,size);p.getOutputStream().close();
        ByteArrayOutputStream errors=new ByteArrayOutputStream();Thread err=new Thread(()->{try{int v;while((v=p.getErrorStream().read())>=0)if(errors.size()<4096)errors.write(v);}catch(IOException ignored){}});
        err.start();ScheduledExecutorService timer=Executors.newSingleThreadScheduledExecutor();ScheduledFuture<?> timeout=timer.schedule(()->p.destroyForcibly(),15,TimeUnit.SECONDS);
        try{ByteArrayOutputStream bytes=new ByteArrayOutputStream();byte[] b=new byte[8192];int n;while((n=p.getInputStream().read(b))!=-1){if(bytes.size()+n>2*1024*1024)throw new IOException("Response is too large.");bytes.write(b,0,n);}int exit=p.waitFor();err.join();if(exit!=0)throw new IOException(new String(errors.toByteArray(),StandardCharsets.UTF_8));return bytes.toByteArray();}
        finally{timeout.cancel(false);timer.shutdownNow();p.destroy();}
    }
    static void show(WorkspaceWindow host,String pid,String token,String helper,Range range){
        show(host,pid,token,helper,range,null);
    }
    static void show(WorkspaceWindow host,String pid,String token,String helper,Range range,Runnable verified){
        String[] titles=new String[EmulatorMemory.PROFILES.length];for(int i=0;i<titles.length;i++)titles[i]=EmulatorMemory.PROFILES[i].title;
        AlertDialog profiles=new AlertDialog.Builder(host).setTitle("Emulator memory profile").setItems(titles,(d,index)->openProfile(host,pid,token,helper,EmulatorMemory.PROFILES[index],range,verified))
            .setNeutralButton("Detect Game ID",(d,w)->detectAndShow(host,pid,token,helper,range,verified)).setNegativeButton("Cancel",null).create();host.showDialog(profiles);
    }
    private static void detectAndShow(WorkspaceWindow host,String pid,String token,String helper,Range range,Runnable verified){
        ExecutorService worker=Executors.newSingleThreadExecutor();
        worker.submit(()->{
            try{
                GameId det=detectGameId(helper,pid,token);
                host.runOnUiThread(()->{
                    EmulatorMemory.Profile matched=null;
                    for(EmulatorMemory.Profile p:EmulatorMemory.PROFILES)if(p.id.equals(det.profile)){matched=p;break;}
                    final EmulatorMemory.Profile target=matched;
                    AlertDialog.Builder b=new AlertDialog.Builder(host).setTitle("Detected Game ID").setMessage(det.summary()).setNegativeButton("Close",null);
                    if(target!=null&&target.sizes.length>0)b.setPositiveButton("Scan "+target.id.toUpperCase(Locale.ROOT)+" RAM",(d,w)->openProfile(host,pid,token,helper,target,range,verified));
                    host.showDialog(b.create());
                });
            }catch(Exception e){host.runOnUiThread(()->message(host,e.getMessage()));}finally{worker.shutdown();}
        });
    }
    private static void openProfile(WorkspaceWindow host,String pid,String token,String helper,EmulatorMemory.Profile profile,Range range,Runnable verified){
        if(profile.sizes.length==0){message(host,"Use an AoB signature or a validated pointer chain for fragmented/guest-virtual memory.");return;}
        ExecutorService worker=Executors.newSingleThreadExecutor();
        worker.submit(()->{
            try{
                String maps=new String(root(helper,"maps",pid,token,"0","0"),StandardCharsets.UTF_8);
                ArrayList<EmulatorMemory.Bank> candidates=EmulatorMemory.candidates(maps,profile);
                host.runOnUiThread(()->{
                    // Small consoles (NES, SNES, Game Boy, Genesis, ...) live inside a core's own memory, not a separate
                    // mapping: anchor the bank from one known value instead.
                    if(candidates.isEmpty()){anchor(host,pid,token,helper,profile,verified);return;}
                    String[] rows=new String[candidates.size()];
                    for(int i=0;i<rows.length;i++){EmulatorMemory.Bank b=candidates.get(i);rows[i]=String.format(Locale.ROOT,"%X–%X · %d KiB · %s",b.host,b.end,(b.end-b.host)/1024,b.name);}
                    host.showDialog(new AlertDialog.Builder(host).setTitle("Unverified RAM candidates").setItems(rows,(dialog,which)->validate(host,pid,token,helper,candidates.get(which),range,verified)).setNeutralButton("Anchor by Address",(d,w)->anchor(host,pid,token,helper,profile,verified)).setNegativeButton("Cancel",null).create());
                });
            }catch(Exception e){host.runOnUiThread(()->message(host,e.getMessage()));}finally{worker.shutdown();}
        });
    }
    /**
     * Anchors a bank from one known value: the host address where a known guest address lives (found with Search).
     * The bank is host-(guest-base) .. +profile size, and is saved only after the known value reads back exactly.
     */
    private static void anchor(WorkspaceWindow host,String pid,String token,String helper,EmulatorMemory.Profile profile,Runnable verified){
        LinearLayout form=new LinearLayout(host);form.setOrientation(1);
        TextView info=new TextView(host);info.setTextColor(UiStyle.WHITE);info.setText(profile.title+": no separate RAM mapping was found. Search for a value whose guest address you know (for example the address in one of your cheats), then enter where it was found. The value is read back before anything is trusted.");form.addView(info);
        EditText guestAddress=field(host,"Known guest address (hex)",Long.toHexString(profile.guest));
        EditText hostAddress=field(host,"Host address where it was found (hex)","");
        EditText expected=field(host,"Its current unsigned value (decimal)","");
        Spinner order=new Spinner(host);order.setAdapter(new ArrayAdapter<>(host,android.R.layout.simple_spinner_dropdown_item,EmulatorMemory.ORDER_NAMES));order.setSelection(profile.order);
        Spinner width=new Spinner(host);width.setAdapter(new ArrayAdapter<>(host,android.R.layout.simple_spinner_dropdown_item,new String[]{"Byte","Word","Dword","Qword"}));width.setSelection(0);
        String[] sizeLabels=new String[profile.sizes.length];for(int i=0;i<sizeLabels.length;i++)sizeLabels[i]=(profile.sizes[i]/1024)+" KiB RAM";
        Spinner size=new Spinner(host);size.setAdapter(new ArrayAdapter<>(host,android.R.layout.simple_spinner_dropdown_item,sizeLabels));
        form.addView(guestAddress);form.addView(hostAddress);form.addView(expected);form.addView(order);form.addView(width);if(sizeLabels.length>1)form.addView(size);
        TextView state=new TextView(host);state.setTextColor(UiStyle.WHITE);form.addView(state);
        ScrollView scroll=new ScrollView(host);scroll.addView(form);
        AlertDialog dialog=new AlertDialog.Builder(host).setTitle("Anchor "+profile.id.toUpperCase(Locale.ROOT)+" RAM").setView(scroll).setNegativeButton("Cancel",null).setPositiveButton("Validate",null).create();
        host.showDialog(dialog);
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                long guest=Long.parseUnsignedLong(guestAddress.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                long at=Long.parseUnsignedLong(hostAddress.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                long ramSize=profile.sizes[Math.max(0,size.getSelectedItemPosition())];
                int kind=width.getSelectedItemPosition();int bytes=1<<kind;
                EmulatorMemory.Bank bank=EmulatorMemory.anchoredBank(at,guest,bytes,profile,ramSize,order.getSelectedItemPosition());
                byte[] wanted=LiveValue.encode(NumericFields.evaluate(expected.getText().toString()),kind,at);
                ExecutorService worker=Executors.newSingleThreadExecutor();state.setText("Reading known value…");
                worker.submit(()->{
                    try{
                        byte[] actual=root(helper,"read",pid,token,Long.toUnsignedString(at),Integer.toString(bytes));
                        if(!Arrays.equals(bank.logicalLittle(actual),wanted))throw new IOException("Known value did not match. Nothing was saved.");
                        root(helper,"read",pid,token,Long.toUnsignedString(bank.host),"1");
                        root(helper,"read",pid,token,Long.toUnsignedString(bank.end-1),"1");
                        org.json.JSONObject json=new org.json.JSONObject().put("pid",pid).put("token",token).put("host",Long.toUnsignedString(bank.host)).put("end",Long.toUnsignedString(bank.end)).put("guest",Long.toUnsignedString(bank.guest)).put("order",bank.order).put("profile",bank.profile).put("method","anchor");
                        host.getSharedPreferences("emulator-bank",0).edit().putString("verified",json.toString()).apply();
                        host.runOnUiThread(()->{if(dialog.isShowing())dialog.dismiss();if(verified!=null)verified.run();else message(host,"RAM anchored and verified for this process instance.");});
                    }catch(Exception e){host.runOnUiThread(()->state.setText(e.getMessage()));}finally{worker.shutdown();}
                });
            }catch(Exception e){state.setText(e.getMessage()==null?"Check the fields.":e.getMessage());}
        });
    }
    private static EditText field(WorkspaceWindow h,String hint,String value){EditText f=new EditText(h);f.setSingleLine(true);f.setTextColor(UiStyle.WHITE);f.setHintTextColor(0xffaaaaaa);f.setHint(hint);f.setText(value);return f;}
    private static void validate(WorkspaceWindow host,String pid,String token,String helper,EmulatorMemory.Bank candidate,Range use,Runnable verified){
        LinearLayout form=new LinearLayout(host);form.setOrientation(1);
        TextView info=new TextView(host);info.setTextColor(UiStyle.WHITE);info.setText("A size match is only a candidate. Validate a known guest value before translating cheat addresses.");form.addView(info);
        EditText base=field(host,"Guest base (hex)",Long.toHexString(candidate.guest));
        EditText address=field(host,"Known guest address (hex)",Long.toHexString(candidate.guest));
        EditText expected=field(host,"Known unsigned value (decimal)","");
        Spinner order=new Spinner(host);order.setAdapter(new ArrayAdapter<>(host,android.R.layout.simple_spinner_dropdown_item,EmulatorMemory.ORDER_NAMES));order.setSelection(candidate.order);
        Spinner width=new Spinner(host);width.setAdapter(new ArrayAdapter<>(host,android.R.layout.simple_spinner_dropdown_item,new String[]{"Byte","Word","Dword","Qword"}));width.setSelection(2);
        form.addView(base);form.addView(address);form.addView(expected);form.addView(order);form.addView(width);
        TextView state=new TextView(host);state.setTextColor(UiStyle.WHITE);form.addView(state);
        ScrollView scroll=new ScrollView(host);scroll.addView(form);
        AlertDialog.Builder builder=new AlertDialog.Builder(host).setTitle("Validate RAM translation").setView(scroll)
            .setNegativeButton("Cancel",null).setPositiveButton("Validate",null);
        if(use!=null)builder.setNeutralButton("Scan this range",(d,w)->use.use(candidate.host,candidate.end));
        AlertDialog dialog=builder.create();
        host.showDialog(dialog);
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                long guestBase=Long.parseUnsignedLong(base.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                long guest=Long.parseUnsignedLong(address.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                EmulatorMemory.Bank bank=new EmulatorMemory.Bank(candidate.host,candidate.end,guestBase,order.getSelectedItemPosition(),candidate.profile,candidate.name);
                int kind=width.getSelectedItemPosition();int size=1<<kind;long at=bank.translate(guest,size);
                byte[] wanted=LiveValue.encode(NumericFields.evaluate(expected.getText().toString()),kind,at);
                ExecutorService worker=Executors.newSingleThreadExecutor();state.setText("Reading known value…");
                worker.submit(()->{
                    try{
                        byte[] actual=root(helper,"read",pid,token,Long.toUnsignedString(at),Integer.toString(size));
                        if(!Arrays.equals(bank.logicalLittle(actual),wanted))throw new IOException("Known value did not match. Candidate remains unverified.");
                        bank.verified=true;
                        org.json.JSONObject json=new org.json.JSONObject().put("pid",pid).put("token",token).put("host",Long.toUnsignedString(bank.host)).put("end",Long.toUnsignedString(bank.end)).put("guest",Long.toUnsignedString(bank.guest)).put("order",bank.order).put("profile",bank.profile);
                        host.getSharedPreferences("emulator-bank",0).edit().putString("verified",json.toString()).apply();
                        host.runOnUiThread(()->{
                            if(verified!=null){if(dialog.isShowing())dialog.dismiss();verified.run();}
                            else if(dialog.isShowing()){state.setText("Known guest value verified. Translation is bound to this process instance.");dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText("Validate again");}
                        });
                    }catch(Exception e){host.runOnUiThread(()->state.setText(e.getMessage()));}finally{worker.shutdown();}
                });
            }catch(Exception e){state.setText(e.getMessage());}
        });
    }
    /**
     * Automatic verification: succeeds only when the detected profile has exactly one exact-size RAM mapping and the
     * game-ID signature scan found the console header inside that same mapping. Size alone never verifies a bank.
     */
    interface Reader{byte[] read(long address,int length)throws Exception;}
    /** True when the detected game ID text (with or without its dash) occurs inside the bank. Reads at most 64 MiB in 1 MiB chunks. */
    static boolean bankHoldsGameId(EmulatorMemory.Bank bank,GameId det,Reader reader){
        String id=det.gameId.trim();if(id.length()<6)return false;
        byte[][] needles={id.getBytes(StandardCharsets.US_ASCII),id.replace("-","").getBytes(StandardCharsets.US_ASCII)};
        int chunk=1<<20,overlap=16;long size=Math.min(bank.end-bank.host,64L<<20);
        for(long at=0;at<size;at+=chunk){
            int length=(int)Math.min(chunk+overlap,size-at);
            byte[] data;try{data=reader.read(bank.host+at,length);}catch(Exception e){return false;}
            for(byte[] needle:needles)outer:for(int i=0;i+needle.length<=data.length;i++){for(int j=0;j<needle.length;j++)if(data[i+j]!=needle[j])continue outer;return true;}
        }
        return false;
    }
    static boolean autoVerify(WorkspaceWindow host,String helper,String pid,String token,GameId det,String maps){return autoVerify(host,helper,pid,token,det,maps,null);}
    /**
     * Also accepts the single candidate when {@code reader} finds the detected game ID inside it (for games detected
     * from the open disc image, where the signature scan reports no RAM address).
     */
    static boolean autoVerify(WorkspaceWindow host,String helper,String pid,String token,GameId det,String maps,Reader reader){
        if(det==null||!det.found()||(det.bankStart==0&&reader==null))return false;
        EmulatorMemory.Profile profile=null;for(EmulatorMemory.Profile p:EmulatorMemory.PROFILES)if(p.id.equals(det.profile)){profile=p;break;}
        if(profile==null||profile.sizes.length==0)return false;
        try{
            if(maps==null||maps.isEmpty())maps=new String(root(helper,"maps",pid,token,"0","0"),StandardCharsets.UTF_8);
            ArrayList<EmulatorMemory.Bank> candidates=EmulatorMemory.candidates(maps,profile);
            if(candidates.size()!=1)return false;
            EmulatorMemory.Bank bank=candidates.get(0);
            boolean signatureInBank=det.bankStart!=0&&Long.compareUnsigned(det.bankStart,bank.host)>=0&&Long.compareUnsigned(det.bankStart,bank.end)<0;
            if(!signatureInBank&&(reader==null||!bankHoldsGameId(bank,det,reader)))return false;
            org.json.JSONObject json=new org.json.JSONObject().put("pid",pid).put("token",token).put("host",Long.toUnsignedString(bank.host)).put("end",Long.toUnsignedString(bank.end)).put("guest",Long.toUnsignedString(bank.guest)).put("order",bank.order).put("profile",bank.profile).put("method","game-id-signature");
            host.getSharedPreferences("emulator-bank",0).edit().putString("verified",json.toString()).apply();
            return true;
        }catch(Exception e){return false;}
    }
    /** Opens the manual verification flow, starting at the detected profile's RAM candidates when one is known. */
    static void verifyFor(WorkspaceWindow host,String pid,String token,String helper,String profileId,Runnable verified){
        for(EmulatorMemory.Profile p:EmulatorMemory.PROFILES)if(p.id.equals(profileId)&&p.sizes.length>0){openProfile(host,pid,token,helper,p,null,verified);return;}
        show(host,pid,token,helper,null,verified);
    }
    static EmulatorMemory.Bank verifiedBank(WorkspaceWindow host,String pid,String token)throws Exception{
        org.json.JSONObject json=new org.json.JSONObject(host.getSharedPreferences("emulator-bank",0).getString("verified","{}"));
        if(!pid.equals(json.optString("pid"))||!token.equals(json.optString("token")))throw new IllegalArgumentException("Validate an emulator RAM bank for this process first.");
        EmulatorMemory.Bank bank=new EmulatorMemory.Bank(Long.parseUnsignedLong(json.getString("host")),Long.parseUnsignedLong(json.getString("end")),Long.parseUnsignedLong(json.getString("guest")),json.getInt("order"),json.getString("profile"),"verified");bank.verified=true;return bank;
    }
    static void export(WorkspaceWindow host,String pid,String token,long address,byte[] raw){
        try{
            org.json.JSONObject json=new org.json.JSONObject(host.getSharedPreferences("emulator-bank",0).getString("verified","{}"));
            if(!pid.equals(json.getString("pid"))||!token.equals(json.getString("token")))throw new IllegalArgumentException("Validate an emulator RAM candidate for this process first.");
            EmulatorMemory.Bank bank=new EmulatorMemory.Bank(Long.parseUnsignedLong(json.getString("host")),Long.parseUnsignedLong(json.getString("end")),Long.parseUnsignedLong(json.getString("guest")),json.getInt("order"),json.getString("profile"),"verified");
            bank.verified=true;String code=EmulatorMemory.format(bank,address,raw);
            AlertDialog dialog=new AlertDialog.Builder(host).setTitle("Generated cheat code").setMessage(code).setNegativeButton("Close",null)
                .setPositiveButton("Stage export",(d,w)->java.util.concurrent.Executors.newSingleThreadExecutor().execute(()->{
                    try{Files.write(new File(host.getFilesDir(),"retroshark-generated-cheat.txt").toPath(),code.getBytes(StandardCharsets.UTF_8));host.runOnUiThread(()->message(host,"Code staged. Export generated cheat from the launcher file menu."));}
                    catch(Exception e){host.runOnUiThread(()->message(host,e.getMessage()));}
                })).create();host.showDialog(dialog);
        }catch(Exception e){message(host,e.getMessage());}
    }
    private static void message(WorkspaceWindow host,String text){host.showDialog(new AlertDialog.Builder(host).setTitle("Emulator memory").setMessage(text).setPositiveButton("OK",null).create());}
}
