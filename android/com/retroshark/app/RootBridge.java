package com.retroshark.app;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Process-compatible connection to the user-started Thor root helper bridge. */
final class RootBridge {
    private static final String SOCKET="/data/local/tmp/retroshark-root-bridge/bridge.sock";
    private static final java.util.concurrent.ScheduledExecutorService TIMEOUTS=java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"RetroShark-root-timeout");t.setDaemon(true);return t;});
    private RootBridge(){}
    static byte[] readStdout(Process p,int maxBytes,int timeoutSeconds,String label)throws IOException{
        try{p.getOutputStream().close();}catch(IOException ignored){}
        Thread errDrain=new Thread(()->{try(InputStream err=p.getErrorStream()){byte[] b=new byte[2048];while(err.read(b)!=-1){}}catch(IOException ignored){}},"RetroShark-stderr-drain");
        errDrain.setDaemon(true);errDrain.start();
        java.util.concurrent.ScheduledFuture<?> deadline=TIMEOUTS.schedule(p::destroyForcibly,timeoutSeconds,TimeUnit.SECONDS);
        try{
            return NativeLogic.rootBridgeRead(new OutputPages(p),maxBytes,label);
        }catch(InterruptedException e){Thread.currentThread().interrupt();throw new IOException(label+" interrupted",e);}
        finally{deadline.cancel(false);p.destroy();}
    }

    static Process helper(String helper,String... args)throws IOException{
        NativeLogic.rootBridgeValidateHelper(helper);
        String[] request=args;
        return start(request,"'"+helper+"' "+joinQuoted(args));
    }
    static Process nativeCommand(String executable,String... args)throws IOException{
        String[] request=new String[args.length+2];request[0]="exec";request[1]=executable;System.arraycopy(args,0,request,2,args.length);
        return start(request,"'"+executable+"' "+joinQuoted(args));
    }
    static Process getevent()throws IOException{return start(new String[]{"getevent"},"/system/bin/getevent -q");}
    static Process killGetevent(int pid)throws IOException{return start(new String[]{"killgetevent",Integer.toString(pid)},NativeLogic.rootBridgeKillGeteventCommand(pid));}
    static Process regionLog()throws IOException{return start(new String[]{"regionlog"},Diagnostics.REGION_SCRIPT);}
    private static String joinQuoted(String[] args){ return NativeLogic.rootBridgeJoinQuoted(args); }
    private static Process start(String[] commandArgs,String fallback)throws IOException{
        LocalSocket socket=new LocalSocket();
        try{socket.connect(new LocalSocketAddress(SOCKET,LocalSocketAddress.Namespace.FILESYSTEM));}
        catch(IOException bridgeError){try{socket.close();}catch(IOException ignored){}try{return new ProcessBuilder("su","-c",fallback).start();}catch(IOException noSu){throw new IOException("Thor root bridge unavailable. Run retroshark-root-bridge.sh from Settings > Thor settings > Run script as Root.",bridgeError);}}
        try{
            OutputStream out=socket.getOutputStream();
            out.write(NativeLogic.rootBridgeEncodeRequest(commandArgs));
            out.flush();
            return new BridgeProcess(socket);
        }catch(IOException error){try{socket.close();}catch(IOException ignored){}throw error;}
    }
    private static final class OutputPages{
        final Process process;
        final byte[] page=new byte[8192];
        OutputPages(Process process){this.process=process;}
        byte[] next()throws IOException{
            int n=process.getInputStream().read(page);
            return n<0?null:n==page.length?page:java.util.Arrays.copyOf(page,n);
        }
        int exitCode()throws InterruptedException{return process.waitFor();}
    }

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
                for(;;){int framed=NativeLogic.rootBridgeFrame(readLittle(in));if(framed==Integer.MIN_VALUE){code=readLittle(in);break;}boolean isErr=framed<0;int length=isErr?~framed:framed;OutputStream dest=isErr?err:out;int left=length;while(left>0){int n=in.read(buf,0,Math.min(left,buf.length));if(n<0)throw new EOFException();dest.write(buf,0,n);left-=n;}dest.flush();}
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
