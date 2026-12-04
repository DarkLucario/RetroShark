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
        process = new ProcessBuilder("su", "-c", "'" + helper + "' watch " + pid + " " + token + " 0 0").start();
        input = new BufferedInputStream(process.getInputStream());
        output = new BufferedOutputStream(process.getOutputStream());
        Thread errors = new Thread(() -> {
            try (InputStream stream = process.getErrorStream()) { byte[] bytes = new byte[512]; while (stream.read(bytes) >= 0) { } }
            catch (IOException ignored) { }
        }, "RetroShark-live-stderr");
        errors.setDaemon(true); errors.start();
    }
    byte[][] read(long[] addresses, byte[] kinds) throws IOException {
        if (addresses.length < 1 || addresses.length > 64 || kinds.length != addresses.length) throw new IOException("Invalid live page.");
        ScheduledFuture<?> timeout = deadlines.schedule(() -> process.destroyForcibly(), 10, TimeUnit.SECONDS);
        try {
            little(addresses.length, 4);
            for (int i = 0; i < addresses.length; i++) { little(addresses[i], 8); output.write(LiveValue.WIDTHS[kinds[i]]); }
            output.flush();
            int count = 0;
            for (int i = 0; i < 4; i++) count |= next() << (i * 8);
            if (count != addresses.length) throw new IOException("Invalid live response.");
            byte[][] rows = new byte[count][];
            for (int i = 0; i < count; i++) {
                int valid = next(); if (valid > 1) throw new IOException("Invalid live value.");
                byte[] value = new byte[8]; for (int j = 0; j < 8; j++) value[j] = (byte)next();
                if (valid == 1) rows[i] = value;
            }
            return rows;
        } finally { timeout.cancel(false); }
    }
    private void little(long value, int width) throws IOException { for (int i = 0; i < width; i++) output.write((int)(value >>> (i * 8)) & 255); }
    private int next() throws IOException { int value = input.read(); if (value < 0) throw new IOException("Live reader disconnected. Reopen the target if it restarted."); return value; }
    @Override public void close() { process.destroyForcibly(); deadlines.shutdownNow(); }
}
