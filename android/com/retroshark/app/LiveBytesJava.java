package com.retroshark.app;

/** Apply confirmed raw-byte edits to overlapping typed snapshots. */
final class LiveBytesJava {
    static void overlay(long address, byte[] bytes, int offset, int width, long editedAddress, byte[] edited) {
        for (int i = 0; i < width; i++) {
            long delta = address + i - editedAddress;
            if (Long.compareUnsigned(delta, edited.length) < 0) bytes[offset + i] = edited[(int)delta];
        }
    }
}
