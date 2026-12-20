package com.retroshark.app;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Locale;

/**
 * Android-free formatting for Settings → Diagnostics (SD-05, SD-07, SD-08).
 * The region-log layout follows a captured GameGuardian 102.0 log (work/GG_13_API_33.log):
 * date, Release, SDK, "list:" (ls -l /proc), "cat /proc/<entry>/maps:" for every /proc entry,
 * "current pid:", "search results:" and "saved list:".
 */
final class Diagnostics {
    private Diagnostics() { }

    /** RetroShark kinds 0..6 (Byte, Word, Dword, Qword, Float, Double, address-XOR) and their GG type flags. */
    static final String[] GG_TYPES = {"Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"};
    static final int[] GG_FLAGS = {1, 2, 4, 32, 16, 64, 8};
    /** Same-address order seen in the GG log: Dword, Word, Byte, Qword; others follow. */
    private static final int[] GG_RANK = {2, 1, 0, 3, 4, 5, 6};
    static int rank(int kind) { return NativeLogic.diagnosticsRank(kind); }

    /** Shell script run through su; prints the GG log header and every /proc entry's maps (failures print nothing). */
    static final String REGION_SCRIPT =
            "date; echo \"Release: $(getprop ro.build.version.release)\"; echo \"SDK: $(getprop ro.build.version.sdk)\"; " +
            "echo 'list:'; ls -l /proc; for f in /proc/*; do echo \"cat $f/maps:\"; cat \"$f/maps\" 2>/dev/null; done";

    /** One GG result/saved row: "12C43268 1,953,705,762 Dword (100)". */
    static String ggLine(long address, int kind, String value) { return NativeLogic.diagnosticsGgLine(address, kind, value); }
    /** GG groups integer digits with commas: 1,722,500,929 and -21,224. Decimal text keeps its fraction ungrouped. */
    static String grouped(String plain) { return NativeLogic.diagnosticsGrouped(plain); }
    /** Plain decimal for floats/doubles (no exponent) so grouping applies; non-finite values stay as Java prints them. */
    static String plainDecimal(String javaText) { return NativeLogic.diagnosticsPlainDecimal(javaText); }

    // ---- logcat (SD-07) ----
    static final String LEVELS = "VDIWEF";
    static final String[] LEVEL_NAMES = {"Verbose", "Debug", "Info", "Warning", "Error", "Fatal"};
    /** Level letter of a "threadtime" line (MM-DD HH:MM:SS.mmm PID TID L TAG: msg), or '?' for other lines. */
    static char level(String line) { return (char) NativeLogic.diagnosticsLevel(line); }
    static int pid(String line) { return NativeLogic.diagnosticsPid(line); }
    /**
     * Keeps the last {@code limit} lines at or above {@code minLevel} that contain {@code text} (case-insensitive).
     * Non-threadtime lines (buffer banners, continuation text) follow the level filter of the line before them.
     */
    static ArrayList<String> filterLog(Iterable<String> lines, int minLevel, String text, int limit) {
        ArrayList<String> input=new ArrayList<>();
        for(String line:lines)input.add(line);
        return new ArrayList<>(java.util.Arrays.asList(NativeLogic.diagnosticsFilter(
                input.toArray(new String[0]),minLevel,text,limit)));
    }
    /** Builds the su command for the viewer: bounded dump, threadtime, minimum priority, optional PID. */
    static String logcatCommand(int tail, int minLevel, String pid) { return NativeLogic.diagnosticsLogcatCommand(tail, minLevel, pid); }

    // ---- statistics (SD-08) ----
    /** Per-type counts in GG type order for the statistics dialog and the log summary. */
    static String typeBreakdown(long[] counts) { return NativeLogic.diagnosticsTypeBreakdown(counts); }

    // ---- SR-07 time jump input ----
    /** GG time format: seconds, or colon-separated [days:]hours:minutes:seconds; fractions allowed. */
    static double parseJump(String text) { return NativeLogic.diagnosticsParseJump(text); }

    // ---- help (SD-06) ----
    static final class Topic {
        final String title, body;
        Topic(String title, String body) { this.title = title; this.body = body; }
    }
    /** Topics are "## Title" headings followed by body text. */
    static ArrayList<Topic> parseHelp(String text) {
        return topics(NativeLogic.diagnosticsTopics(text,null,null));
    }

    private static ArrayList<Topic> topics(String[] rows) {
        ArrayList<Topic> out=new ArrayList<>();
        for(int i=0;i<rows.length;i+=2)out.add(new Topic(rows[i],rows[i+1]));
        return out;
    }
    /** Every whitespace-separated term must appear in the title or body; title matches rank first. */
    static ArrayList<Topic> searchHelp(ArrayList<Topic> topics, String query) {
        String[] rows=new String[topics.size()*2];
        int i=0;
        for(Topic topic:topics){rows[i++]=topic.title;rows[i++]=topic.body;}
        return topics(NativeLogic.diagnosticsTopics(null,rows,query));
    }
}
