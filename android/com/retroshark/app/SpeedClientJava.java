package com.retroshark.app;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.*;

/** One leased root controller per attached process. Never injects the Android UI process. */
final class SpeedClientJava implements AutoCloseable {
    interface Listener { void changed(State state); }
    static final class State {
        final double rate; final int mask, hooks, rng; final long calls, offsetNanos, rngCalls; final boolean active, pending, staleTarget; final String message;
        State(double r,int m,int h,long c,boolean a,boolean p,String s){this(r,m,h,c,a,p,s,false);}
        State(double r,int m,int h,long c,boolean a,boolean p,String s,boolean stale){this(r,m,h,c,a,p,s,stale,0,0,0);}
        State(double r,int m,int h,long c,boolean a,boolean p,String s,boolean stale,long offset,int random,long randomCalls){staleTarget=stale;rate=r;mask=m;hooks=h;calls=c;active=a;pending=p;message=s;offsetNanos=offset;rng=random;rngCalls=randomCalls;}
    }
    private final String pid,token,controller,agent,controller32,agent32,ownerToken;
    private final int owner=android.os.Process.myPid();
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ScheduledExecutorService io=Executors.newSingleThreadScheduledExecutor();
    private volatile boolean closed;
    private volatile State state=new State(1,3,0,0,false,false,"Not enabled");
    private volatile Listener listener;
    private Process process; private OutputStream input; private InputStream output;
    private final StringBuilder received=new StringBuilder();

    SpeedClientJava(Context context,String pid,String token) throws IOException {
        if(!pid.matches("[0-9]+")||!token.matches("[0-9]+"))throw new IOException("Invalid target identity");
        this.pid=pid;this.token=token;
        File dir=new File(context.getApplicationInfo().nativeLibraryDir);
        controller=new File(dir,"libretroshark_speed_control.so").getAbsolutePath();
        agent=new File(dir,"libretroshark_speed.so").getAbsolutePath();
        if(!new File(controller).canExecute()||!new File(agent).isFile())throw new IOException("Native speed engine is missing from this installation");
        controller32=installCompat(context,"libretroshark_speed_control.so",true);
        agent32=installCompat(context,"libretroshark_speed.so",false);
        String stat=new String(java.nio.file.Files.readAllBytes(new File("/proc/self/stat").toPath()),StandardCharsets.UTF_8);
        String[] fields=stat.substring(stat.lastIndexOf(") ")+2).trim().split("\\s+");
        if(fields.length<=19)throw new IOException("Cannot read owner identity");ownerToken=fields[19];
        io.scheduleWithFixedDelay(()->{if(closed||process==null||state.pending)return;try{publish(parse(command("PING")));}catch(Exception error){failed(error);}},1,1,TimeUnit.SECONDS);
    }
    private static long compatApkVersion = -1;
    private static synchronized String installCompat(Context context,String name,boolean executable) throws IOException {
        File dir=new File(context.getFilesDir(),"speed-armeabi-v7a");
        if(!dir.isDirectory()&&!dir.mkdirs())throw new IOException("Cannot prepare ARM32 speed helpers");
        File destination=new File(dir,name);
        long version=HelperInstaller.apkTimestamp(context);
        if(version>0&&compatApkVersion==version&&destination.isFile()&&destination.length()>0&&(!executable||destination.canExecute()))return destination.getAbsolutePath();
        File temporary=File.createTempFile("speed-", ".tmp",dir);
        try {
            try(java.util.zip.ZipFile apk=new java.util.zip.ZipFile(context.getApplicationInfo().sourceDir)){
                java.util.zip.ZipEntry entry=apk.getEntry("lib/armeabi-v7a/"+name);
                if(entry==null||entry.getSize()<1||entry.getSize()>8*1024*1024)throw new IOException("ARM32 speed helper missing or invalid");
                try(InputStream in=apk.getInputStream(entry);OutputStream out=new FileOutputStream(temporary)){
                    byte[] buffer=new byte[8192];int count;long total=0;
                    while((count=in.read(buffer))!=-1){total+=count;if(total>8*1024*1024)throw new IOException("ARM32 helper exceeds limit");out.write(buffer,0,count);}
                }
            }
            if(executable&&!temporary.setExecutable(true,true))throw new IOException("Cannot prepare ARM32 controller");
            java.nio.file.Files.move(temporary.toPath(),destination.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            if(version>0&&!executable)compatApkVersion=version;
            return destination.getAbsolutePath();
        } finally {temporary.delete();}
    }
    /** SR-03 gg.allocatePage through the root controller's remote mmap. GG PROT bits; returns the page address. */
    static long allocatePage(Context context,String pid,String token,int mode,long address) throws IOException {
        if(!pid.matches("[0-9]+")||!token.matches("[0-9]+"))throw new IOException("Invalid target identity");
        if((mode&~7)!=0)throw new IOException("Invalid page protection");
        File dir=new File(context.getApplicationInfo().nativeLibraryDir);
        String controller=new File(dir,"libretroshark_speed_control.so").getAbsolutePath(),controller32=installCompat(context,"libretroshark_speed_control.so",true);
        Process p=RootBridge.nativeCommand(controller,"allocate",pid,token,Integer.toString(mode),Long.toUnsignedString(address),controller32);
        byte[] raw=RootBridge.readStdout(p,8192,15,"allocatePage");
        String text=new String(raw,StandardCharsets.UTF_8).trim();java.util.regex.Matcher m=java.util.regex.Pattern.compile("PAGE ([0-9]+)").matcher(text);
        if(!m.find())throw new IOException(text.isEmpty()?"allocatePage failed":text.replaceFirst("^ERROR:?\\s*",""));
        return Long.parseUnsignedLong(m.group(1));
    }
    static long[] allocateRegion(Context context,String pid,String token,long size,long near) throws IOException {
        if(!pid.matches("[0-9]+")||!token.matches("[0-9]+"))throw new IOException("Invalid target identity");
        if(size<1||size>64L*1024*1024)throw new IOException("Allocation size must be 1 byte to 64 MiB");
        File dir=new File(context.getApplicationInfo().nativeLibraryDir);String controller=new File(dir,"libretroshark_speed_control.so").getAbsolutePath(),controller32=installCompat(context,"libretroshark_speed_control.so",true);
        Process p=RootBridge.nativeCommand(controller,"allocate-bytes",pid,token,"7",Long.toUnsignedString(near),Long.toString(size),controller32);
        String text=new String(RootBridge.readStdout(p,8192,15,"Auto Assembler allocation"),StandardCharsets.UTF_8).trim();
        java.util.regex.Matcher m=java.util.regex.Pattern.compile("PAGE ([0-9]+) ([0-9]+)").matcher(text);
        if(!m.find())throw new IOException(text.isEmpty()?"Remote allocation failed":text.replaceFirst("^ERROR:?\\s*",""));
        return new long[]{Long.parseUnsignedLong(m.group(1)),Long.parseLong(m.group(2))};
    }
    static void deallocateRegion(Context context,String pid,String token,long address,long size) throws IOException {
        if(!pid.matches("[0-9]+")||!token.matches("[0-9]+")||address==0||size<1||size>64L*1024*1024)throw new IOException("Invalid remote allocation identity or range");
        File dir=new File(context.getApplicationInfo().nativeLibraryDir);String controller=new File(dir,"libretroshark_speed_control.so").getAbsolutePath(),controller32=installCompat(context,"libretroshark_speed_control.so",true);
        Process p=RootBridge.nativeCommand(controller,"deallocate",pid,token,Long.toUnsignedString(address),Long.toString(size),controller32);
        String text=new String(RootBridge.readStdout(p,8192,15,"Auto Assembler deallocation"),StandardCharsets.UTF_8).trim();
        if(!text.equals("FREED"))throw new IOException(text.isEmpty()?"Remote deallocation failed":text.replaceFirst("^ERROR:?\\s*",""));
    }
    State state(){return state;}
    void listen(Listener listener){this.listener=listener;if(listener!=null)listener.changed(state);}
    private void publish(State next){state=next;main.post(()->{Listener current=listener;if(!closed&&current!=null)current.changed(next);});}
    private final Object setLock=new Object();
    private boolean hasQueuedSet,setRunning;
    private double queuedRate=1.0;
    private int queuedMask=3;
    private java.util.function.Consumer<String> queuedDone;
    void set(double speed,int mask){set(speed,mask,null);}
    void set(double speed,int mask,java.util.function.Consumer<String> done){
        if(closed){if(done!=null)done.accept("Speed session closed");return;}
        if(!Double.isFinite(speed)||speed<.1||speed>1000||mask<=0||(mask&~31)!=0){String m="Choose 0.1x-1000x and at least one timer";publish(new State(state.rate,state.mask,state.hooks,state.calls,state.active,false,m));if(done!=null)done.accept(m);return;}
        State previous=state;
        publish(new State(speed,mask,previous.hooks,previous.calls,previous.active,true,String.format(Locale.ROOT,"Applying %.2fx...",speed)));
        boolean launch;
        synchronized(setLock){
            queuedRate=speed;queuedMask=mask;queuedDone=done;hasQueuedSet=true;
            launch=!setRunning;if(launch)setRunning=true;
        }
        if(!launch)return;
        io.execute(()->{
            while(!closed){
                final double targetRate;final int targetMask;final java.util.function.Consumer<String> targetDone;
                synchronized(setLock){
                    if(!hasQueuedSet){setRunning=false;return;}
                    targetRate=queuedRate;targetMask=queuedMask;targetDone=queuedDone;
                    hasQueuedSet=false;queuedDone=null;
                }
                String err=null;
                try{
                    ensureSession();
                    State applied=parse(command(String.format(Locale.ROOT,"SET %.6f %d",targetRate,targetMask)));
                    synchronized(setLock){if(!hasQueuedSet)publish(applied);}
                }catch(Exception error){err=error.getMessage()==null?error.toString():error.getMessage();failed(error);}
                final String r=err;
                if(targetDone!=null)main.post(()->targetDone.accept(r));
            }
            synchronized(setLock){setRunning=false;}
        });
    }
    /** Returns the target to 1x and ends the root session; the lease lapses, so nothing stays accelerated. */
    void deactivate(){
        if(closed)return;
        synchronized(setLock){hasQueuedSet=false;queuedDone=null;}
        publish(new State(1,state.mask,state.hooks,state.calls,state.active,true,"Turning speed off..."));
        io.execute(()->{
            if(process!=null)try{command(String.format(Locale.ROOT,"SET %.6f %d",1.0,state.mask));}catch(Exception ignored){}
            disconnect();
            publish(new State(1,state.mask,0,0,false,false,"Speed off · game runs at normal speed"));
        });
    }
    private void ensureSession() throws IOException {
        if(process==null){process=RootBridge.nativeCommand(controller,"session",pid,token,agent,Integer.toString(owner),ownerToken,controller32,agent32);input=process.getOutputStream();output=process.getInputStream();received.setLength(0);String ready=readLine(4000);if(!ready.matches("READY [0-9]+ [0-9]+"))throw new IOException(ready);}
    }
    /** SR-07: jump the target's selected timers by seconds (fractional; negative jumps may hang or corrupt the game). */
    void jump(double seconds,java.util.function.Consumer<String> done){runCommand(String.format(Locale.ROOT,"JUMP %.9f",seconds),done);}
    /** SR-08: mask 1 = integer functions (value+step·n), 2 = drand48 (value+step·n), 0 = real random functions. */
    void randomize(int mask,long qValue,long qStep,double dValue,double dStep,java.util.function.Consumer<String> done){runCommand(mask==0?"RNG 0":String.format(Locale.ROOT,"RNG %d %d %d %.17g %.17g",mask,qValue,qStep,dValue,dStep),done);}
    /** SR-05: also hook timer/random imports of the target's system libraries (ART/Java timers); false restores them. */
    void scope(boolean all,java.util.function.Consumer<String> done){runCommand(all?"SCOPE 1":"SCOPE 0",done);}
    private void runCommand(String command,java.util.function.Consumer<String> done){
        if(closed){done.accept("Speed session closed");return;}
        io.execute(()->{String error=null;try{ensureSession();publish(parse(command(command)));}catch(Exception e){error=e.getMessage()==null?e.toString():e.getMessage();failed(e);}final String result=error;main.post(()->done.accept(result));});
    }
    private String command(String command) throws IOException {input.write((command+"\n").getBytes(StandardCharsets.US_ASCII));input.flush();return readLine(3000);}
    private String readLine(long timeout) throws IOException {
        long deadline=SystemClock.elapsedRealtime()+timeout;
        while(!closed&&SystemClock.elapsedRealtime()<deadline){
            int end=received.indexOf("\n");if(end>=0){String line=received.substring(0,end).trim();received.delete(0,end+1);return line;}
            while(output.available()>0){int ch=output.read();if(ch<0)break;received.append((char)ch);if(received.length()>4096)throw new IOException("Speed response exceeded its limit");}
            if(!process.isAlive()&&output.available()==0&&received.indexOf("\n")<0)throw new IOException(received.length()==0?"Root speed controller exited":received.toString().trim());
            SystemClock.sleep(1);
        }
        throw new IOException(closed?"Speed session closed":"Root speed controller timed out");
    }
    private State parse(String line) throws IOException {
        String[] f=line.split("\\s+");if((f.length!=7&&f.length!=10)||!f[0].equals("OK"))throw new IOException(line);
        try{boolean extended=f.length==10;return new State(Double.parseDouble(f[1]),Integer.parseInt(f[2]),Integer.parseInt(f[3]),Long.parseLong(f[4])+Long.parseLong(f[5])+Long.parseLong(f[6]),true,false,"Native timers connected",false,extended?Long.parseLong(f[7]):0,extended?Integer.parseInt(f[8]):0,extended?Long.parseLong(f[9]):0);}catch(RuntimeException error){throw new IOException("Invalid speed response",error);}
    }
    private void failed(Exception error){disconnect();publish(new State(1,state.mask,0,0,false,false,(error.getMessage()==null?"Speed controller unavailable":error.getMessage())+". Timer acceleration resets within 5 seconds.",error.getMessage()!=null&&error.getMessage().startsWith("STALE_TARGET:")));}
    private void disconnect(){
        Process old=process;process=null;
        try{if(input!=null){input.write("QUIT\n".getBytes(StandardCharsets.US_ASCII));input.flush();input.close();}}catch(IOException ignored){}
        try{if(output!=null)output.close();}catch(IOException ignored){}
        input=null;output=null;received.setLength(0);
        if(old!=null)try{if(!old.waitFor(1500,TimeUnit.MILLISECONDS))old.destroy();}catch(InterruptedException ignored){Thread.currentThread().interrupt();old.destroy();}
    }
    @Override public void close(){if(closed)return;closed=true;listener=null;io.execute(this::disconnect);io.shutdown();}
}
