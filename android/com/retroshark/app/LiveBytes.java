package com.retroshark.app;

/** Apply confirmed raw-byte edits to overlapping typed snapshots. */
final class LiveBytes {
    static void overlay(long address, byte[] bytes, int offset, int width, long editedAddress, byte[] edited) {
        NativeLogic.liveBytesOverlay(address, bytes, offset, width, editedAddress, edited);
    }
}
