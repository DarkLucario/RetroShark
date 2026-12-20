package com.retroshark.app;

import java.io.*;
import java.util.concurrent.*;

/** One root-authorized, read-only helper connection for foreground live values. */
final class LiveReader implements AutoCloseable {
    private final Process process;
    private final InputStream input;
    private final OutputStream output;
    private final ScheduledExecutorService deadlines = Executors.newSingleThreadScheduledExecutor();
    LiveReader(String helper, String pid, String token) throws IOException {
        process = RootBridge.helper(helper,"watch",pid,token,"0","0");
        input = new BufferedInputStream(process.getInputStream());
        output = new BufferedOutputStream(process.getOutputStream());
        Thread errors = new Thread(() -> {
            try (InputStream stream = process.getErrorStream()) { byte[] bytes = new byte[512]; while (stream.read(bytes) >= 0) { } }
            catch (IOException ignored) { }
        }, "RetroShark-live-stderr");
        errors.setDaemon(true); errors.start();
    }
    byte[][] read(long[] addresses, byte[] kinds) throws IOException {
        byte[] request=NativeLogic.liveReaderEncodeRequest(addresses,kinds);
        ScheduledFuture<?> timeout = deadlines.schedule(() -> process.destroyForcibly(), 10, TimeUnit.SECONDS);
        try {
            output.write(request);
            output.flush();
            byte[] page=NativeLogic.liveReaderPage(this,addresses.length);
            byte[][] rows=new byte[addresses.length][];
            for(int i=0;i<rows.length;i++)
                if(page[9*i]!=0)rows[i]=java.util.Arrays.copyOfRange(page,9*i+1,9*i+9);
            return rows;
        } finally { timeout.cancel(false); }
    }
    private byte[] readChunk(int remaining)throws IOException{
        byte[] block=new byte[remaining];
        int n=input.read(block);
        return n==remaining?block:java.util.Arrays.copyOf(block,Math.max(0,n));
    }
    @Override public void close() { process.destroyForcibly(); deadlines.shutdownNow(); }
}
