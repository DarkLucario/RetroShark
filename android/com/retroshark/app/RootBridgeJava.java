package com.retroshark.app;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Process-compatible connection to the user-started Thor root helper bridge. */
final class RootBridgeJava {
    private static final String SOCKET="/data/local/tmp/retroshark-root-bridge/bridge.sock";
    private static final java.util.concurrent.ScheduledExecutorService TIMEOUTS=java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"RetroShark-root-timeout");t.setDaemon(true);return t;});
    private RootBridgeJava(){}
    static byte[] readStdout(Process p,int maxBytes,int timeoutSeconds,String label)throws IOException{
        try{p.getOutputStream().close();}catch(IOException ignored){}
        Thread errDrain=new Thread(()->{try(InputStream err=p.getErrorStream()){byte[] b=new byte[2048];while(err.read(b)!=-1){}}catch(IOException ignored){}},"RetroShark-stderr-drain");
        errDrain.setDaemon(true);errDrain.start();
        java.util.concurrent.ScheduledFuture<?> deadline=TIMEOUTS.schedule(p::destroyForcibly,timeoutSeconds,TimeUnit.SECONDS);
        ByteArrayOutputStream data=new ByteArrayOutputStream();
        try{
            byte[] b=new byte[8192];int n;
            while((n=p.getInputStream().read(b))!=-1){if(data.size()+n>maxBytes)throw new IOException(label+" exceeds limit.");data.write(b,0,n);}
            int exit=p.waitFor();
            if(exit!=0)throw new IOException(new String(data.toByteArray(),StandardCharsets.UTF_8));
            return data.toByteArray();
        }catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(label+" interrupted",e);}
        finally{deadline.cancel(false);p.destroy();}
    }

    static Process helper(String helper,String... args)throws IOException{
        if(helper==null||!helper.endsWith("/retroshark-memory"))throw new IOException("Invalid helper.");
        String[] request=args;
        return start(request,"'"+helper+"' "+joinQuoted(args));
    }
    static Process nativeCommand(String executable,String... args)throws IOException{
        String[] request=new String[args.length+2];request[0]="exec";request[1]=executable;System.arraycopy(args,0,request,2,args.length);
        return start(request,"'"+executable+"' "+joinQuoted(args));
    }
    static Process getevent()throws IOException{return start(new String[]{"getevent"},"/system/bin/getevent -q");}
    static Process killGetevent(int pid)throws IOException{return start(new String[]{"killgetevent",Integer.toString(pid)},"if [ \"$(cat /proc/"+pid+"/comm 2>/dev/null)\" = getevent ]; then kill -TERM "+pid+"; fi");}
    static Process regionLog()throws IOException{return start(new String[]{"regionlog"},Diagnostics.REGION_SCRIPT);}
    private static String joinQuoted(String[] args){StringBuilder b=new StringBuilder();for(String arg:args){if(b.length()>0)b.append(' ');b.append('\'').append(arg.replace("'","'\\''")).append('\'');}return b.toString();}
    private static Process start(String[] commandArgs,String fallback)throws IOException{
        LocalSocket socket=new LocalSocket();
        try{socket.connect(new LocalSocketAddress(SOCKET,LocalSocketAddress.Namespace.FILESYSTEM));}
        catch(IOException bridgeError){try{socket.close();}catch(IOException ignored){}try{return new ProcessBuilder("su","-c",fallback).start();}catch(IOException noSu){throw new IOException("Thor root bridge unavailable. Run retroshark-root-bridge.sh from Settings > Thor settings > Run script as Root.",bridgeError);}}
        try{
            DataOutputStream out=new DataOutputStream(socket.getOutputStream());
            writeLittle(out,commandArgs.length);
            for(String arg:commandArgs){byte[] b=arg.getBytes(StandardCharsets.UTF_8);if(b.length==0||b.length>4096)throw new IOException("Invalid root request.");writeLittle(out,b.length);out.write(b);}
            out.flush();
            return new BridgeProcess(socket);
        }catch(IOException error){try{socket.close();}catch(IOException ignored){}throw error;}
    }
    private static void writeLittle(OutputStream out,int value)throws IOException{out.write(value&255);out.write((value>>>8)&255);out.write((value>>>16)&255);out.write((value>>>24)&255);}

    private static final class BridgeProcess extends Process{
        private final LocalSocket socket;
        private final PipedInputStream stdout;
        private final PipedOutputStream stdoutWriter;
        private final PipedInputStream stderr;
        private final PipedOutputStream stderrWriter;
        private final CountDownLatch ended=new CountDownLatch(1);
        private volatile int code=-1;
        private final OutputStream stdin;
        BridgeProcess(LocalSocket socket)throws IOException{
            this.socket=socket;stdout=new PipedInputStream(65536);stdoutWriter=new PipedOutputStream(stdout);stderr=new PipedInputStream(8192);stderrWriter=new PipedOutputStream(stderr);
            OutputStream raw=socket.getOutputStream();
            stdin=new FilterOutputStream(raw){private boolean closed;@Override public void close()throws IOException{if(closed)return;closed=true;flush();socket.shutdownOutput();}};
            Thread reader=new Thread(()->readFrames(socket,stdoutWriter,stderrWriter),"RetroShark-root-bridge");reader.setDaemon(true);reader.start();
        }
        private void readFrames(LocalSocket socket,PipedOutputStream outPipe,PipedOutputStream errPipe){
            try(BufferedInputStream in=new BufferedInputStream(socket.getInputStream(),65536);PipedOutputStream out=outPipe;PipedOutputStream err=errPipe){
                byte[] buf=new byte[65536];
                for(;;){int framed=readLittle(in);if(framed==-1){code=readLittle(in);break;}boolean isErr=framed<0;int length=framed&0x7fffffff;if(length>1024*1024)throw new IOException("Invalid root bridge frame.");OutputStream dest=isErr?err:out;int left=length;while(left>0){int n=in.read(buf,0,Math.min(left,buf.length));if(n<0)throw new EOFException();dest.write(buf,0,n);left-=n;}dest.flush();}
            }catch(IOException ignored){if(code<0)code=1;}
            finally{ended.countDown();try{socket.close();}catch(IOException ignored){}}
        }
        private static int readLittle(InputStream in)throws IOException{int a=in.read(),b=in.read(),c=in.read(),d=in.read();if((a|b|c|d)<0)throw new EOFException();return a|(b<<8)|(c<<16)|(d<<24);}
        @Override public OutputStream getOutputStream(){return stdin;}
        @Override public InputStream getInputStream(){return stdout;}
        @Override public InputStream getErrorStream(){return stderr;}
        @Override public int waitFor()throws InterruptedException{ended.await();return code;}
        @Override public boolean waitFor(long timeout,TimeUnit unit)throws InterruptedException{return ended.await(timeout,unit);}
        @Override public int exitValue(){if(ended.getCount()!=0)throw new IllegalThreadStateException("Root operation is still running.");return code;}
        @Override public void destroy(){
            // close() alone does not wake a thread already blocked reading this socket; shutdown does.
            try{socket.shutdownInput();}catch(IOException ignored){}
            try{socket.shutdownOutput();}catch(IOException ignored){}
            try{socket.close();}catch(IOException ignored){}
        }
        @Override public Process destroyForcibly(){destroy();return this;}
        @Override public boolean isAlive(){return ended.getCount()!=0;}
    }
}
