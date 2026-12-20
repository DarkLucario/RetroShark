package com.retroshark.app;

import java.nio.ByteBuffer;
import java.util.ArrayList;

/** Bounded, read-only analysis of a snapshot in a single native call per operation. */
final class MemoryAnalysis {
    static final int MAX_PATTERN_OVERLAP = 512;

    static final class Diff {
        final int offset, length;
        final byte[] before, after;
        Diff(int offset, int length, byte[] before, byte[] after) {
            this.offset=offset; this.length=length; this.before=before; this.after=after;
        }
    }
    static final class Match {
        final String rule, stringId;
        final int offset;
        Match(String rule, String stringId, int offset) {
            this.rule=rule; this.stringId=stringId; this.offset=offset;
        }
    }
    private MemoryAnalysis() {}

    static String summarize(byte[] bytes, long base) {
        return NativeLogic.memoryAnalysisSummary(bytes, base);
    }

    static ArrayList<Diff> diff(byte[] before, byte[] after, int maximum) {
        ByteBuffer rows = ByteBuffer.wrap(NativeLogic.memoryAnalysisDiff(before, after, maximum));
        ArrayList<Diff> changes = new ArrayList<>();
        while (rows.hasRemaining()) {
            int offset = rows.getInt(), length = rows.getInt(), preview = rows.get() & 255;
            byte[] oldBytes = new byte[preview], newBytes = new byte[preview];
            rows.get(oldBytes).get(newBytes);
            changes.add(new Diff(offset, length, oldBytes, newBytes));
        }
        return changes;
    }

    static ArrayList<Match> scanRules(String source, byte[] data) {
        return scanRules(source,data,data==null?0:data.length);
    }

    static ArrayList<Match> scanRules(String source,byte[] data,long fileSize) {
        return scanRules(source,data,fileSize,0);
    }

    static ArrayList<Match> scanRules(String source, byte[] data, long fileSize, long baseOffset) {
        String[] rows = NativeLogic.memoryAnalysisScan(source, data, fileSize, baseOffset);
        ArrayList<Match> matches = new ArrayList<>(rows.length);
        for (String row : rows) {
            String[] fields = row.split("\t", 3);
            matches.add(new Match(fields[0], fields[1], Integer.parseInt(fields[2])));
        }
        return matches;
    }
}
