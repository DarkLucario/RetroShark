package com.retroshark.app;

import java.util.ArrayList;
import java.util.List;

/** Recursive multi-level pointer scanner & .ptr rescan engine for Android UI. */
final class PointerScanner {
    private PointerScanner() {}

    static final class Chain {
        final String baseModule;
        final long baseOffset;
        final long[] offsets;

        private final String serialized, display;
        private Chain(String[] rows, int i) {
            baseModule = rows[i];
            baseOffset = Long.parseLong(rows[i+1]);
            String[] parts = rows[i+2].split(",");
            offsets = new long[parts.length];
            for (int k=0; k<parts.length; k++) offsets[k] = Long.parseLong(parts[k]);
            serialized = rows[i+3];
            display = rows[i+4];
        }
        String formatCe() { return display; }
        String serialize() { return serialized; }

        static Chain parse(String line) {
            String[] rows = NativeLogic.pointerScannerParse(new String[]{line});
            return rows.length == 0 ? null : new Chain(rows, 0);
        }
    }

    static final class CePointerMap {
        final byte[] data;
        final int maxLevel, count;
        final boolean specificBase;
        final long baseStart, baseStop;
        private CePointerMap(byte[] data, long[] info) {
            this.data=data;
            maxLevel=(int)info[0];
            specificBase=info[1]!=0;
            baseStart=info[2];
            baseStop=info[3];
            count=(int)info[4];
        }
        static CePointerMap parse(byte[] data) {
            return new CePointerMap(data, NativeLogic.pointerScannerMap(data));
        }
    }

    // Keep snapshots together until scan or rescan so Rust builds and consumes the index in one call.
    static final class Index {
        final String[] bases;
        final byte[][] chunks;
        final int width, order;
        private Index(List<long[]> ranges, List<byte[]> snapshots, int width, int order) {
            bases = new String[ranges.size()];
            chunks = new byte[bases.length][];
            for (int i=0; i<bases.length; i++) {
                bases[i] = Long.toString(ranges.get(i)[0]);
                chunks[i] = snapshots.get(i);
            }
            this.width=width;
            this.order=order;
        }

        static Index build(List<long[]> ranges, List<byte[]> snapshots, int width, int order) {
            return new Index(ranges, snapshots, width, order);
        }
    }

    static ArrayList<Chain> rescan(Index index, List<MemoryView.Region> statics, List<Chain> chains, long newTarget) {
        String[] saved = new String[chains.size()];
        for (int i = 0; i < saved.length; i++) saved[i] = chains.get(i).serialize();
        return decode(NativeLogic.pointerScannerScan(index.bases, index.chunks, index.width, index.order,
            regions(statics), newTarget, 0, 0, 0, saved));
    }

    static ArrayList<Chain> scan(Index index, List<MemoryView.Region> statics, long target, int depth, long offset, int limit) {
        return decode(NativeLogic.pointerScannerScan(index.bases, index.chunks, index.width, index.order,
            regions(statics), target, depth, offset, limit, null));
    }

    static ArrayList<Chain> scan(CePointerMap map, long target, int depth, long offset, int limit) {
        return decode(NativeLogic.pointerScannerImport(map.data, target, depth, offset, limit));
    }

    private static String[] regions(List<MemoryView.Region> list) {
        String[] rows = new String[list.size()*4];
        int i = 0;
        for (MemoryView.Region r : list) {
            rows[i++] = Long.toString(r.start);
            rows[i++] = Long.toString(r.end);
            rows[i++] = r.label;
            rows[i++] = r.name;
        }
        return rows;
    }

    static ArrayList<Chain> parseLines(List<String> lines) {
        return decode(NativeLogic.pointerScannerParse(lines.toArray(new String[0])));
    }

    private static ArrayList<Chain> decode(String[] rows) {
        ArrayList<Chain> out = new ArrayList<>(rows.length/5);
        for (int i=0; i<rows.length; i+=5) out.add(new Chain(rows, i));
        return out;
    }
}
