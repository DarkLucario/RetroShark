package com.retroshark.app;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Locale;

/**
 * Android-free formatting for Settings â†’ DiagnosticsJava (SD-05, SD-07, SD-08).
 * The region-log layout follows a captured GameGuardian 102.0 log (work/GG_13_API_33.log):
 * date, Release, SDK, "list:" (ls -l /proc), "cat /proc/<entry>/maps:" for every /proc entry,
 * "current pid:", "search results:" and "saved list:".
 */
final class DiagnosticsJava {
    private DiagnosticsJava() { }

    /** RetroShark kinds 0..6 (Byte, Word, Dword, Qword, Float, Double, address-XOR) and their GG type flags. */
    static final String[] GG_TYPES = {"Byte", "Word", "Dword", "Qword", "Float", "Double", "Xor"};
    static final int[] GG_FLAGS = {1, 2, 4, 32, 16, 64, 8};
    /** Same-address order seen in the GG log: Dword, Word, Byte, Qword; others follow. */
    private static final int[] GG_RANK = {2, 1, 0, 3, 4, 5, 6};
    static int rank(int kind) { return kind >= 0 && kind < GG_RANK.length ? GG_RANK[kind] : 9; }

    /** Shell script run through su; prints the GG log header and every /proc entry's maps (failures print nothing). */
    static final String REGION_SCRIPT =
            "date; echo \"Release: $(getprop ro.build.version.release)\"; echo \"SDK: $(getprop ro.build.version.sdk)\"; " +
            "echo 'list:'; ls -l /proc; for f in /proc/*; do echo \"cat $f/maps:\"; cat \"$f/maps\" 2>/dev/null; done";

    /** One GG result/saved row: "12C43268 1,953,705,762 Dword (100)". */
    static String ggLine(long address, int kind, String value) {
        return Long.toHexString(address).toUpperCase(Locale.ROOT) + " " + value + " " + GG_TYPES[kind] + " (" + Integer.toBinaryString(GG_FLAGS[kind]) + ")";
    }
    /** GG groups integer digits with commas: 1,722,500,929 and -21,224. Decimal text keeps its fraction ungrouped. */
    static String grouped(String plain) {
        if (plain == null || plain.isEmpty()) return plain;
        String sign = plain.startsWith("-") ? "-" : "";
        String body = sign.isEmpty() ? plain : plain.substring(1);
        int cut = body.length();
        for (int i = 0; i < body.length(); i++) if (!Character.isDigit(body.charAt(i))) { cut = i; break; }
        String digits = body.substring(0, cut), rest = body.substring(cut);
        if (digits.isEmpty()) return plain;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < digits.length(); i++) {
            if (i > 0 && (digits.length() - i) % 3 == 0) out.append(',');
            out.append(digits.charAt(i));
        }
        return sign + out + rest;
    }
    /** Plain decimal for floats/doubles (no exponent) so grouping applies; non-finite values stay as Java prints them. */
    static String plainDecimal(String javaText) {
        try {
            double d = Double.parseDouble(javaText);
            if (Double.isNaN(d) || Double.isInfinite(d)) return javaText;
            String s = new BigDecimal(javaText).stripTrailingZeros().toPlainString();
            return s.equals("-0") || (d == 0 && 1 / d < 0) ? "-0" : s;
        } catch (NumberFormatException e) { return javaText; }
    }

    // ---- logcat (SD-07) ----
    static final String LEVELS = "VDIWEF";
    static final String[] LEVEL_NAMES = {"Verbose", "Debug", "Info", "Warning", "Error", "Fatal"};
    /** Level letter of a "threadtime" line (MM-DD HH:MM:SS.mmm PID TID L TAG: msg), or '?' for other lines. */
    static char level(String line) {
        String[] f = line.trim().split("\\s+", 6);
        if (f.length < 6 || !f[0].matches("\\d\\d-\\d\\d") || !f[2].matches("\\d+") || !f[3].matches("\\d+") || f[4].length() != 1) return '?';
        return f[4].charAt(0);
    }
    static int pid(String line) {
        String[] f = line.trim().split("\\s+", 6);
        if (f.length < 6 || !f[2].matches("\\d+")) return -1;
        try { return Integer.parseInt(f[2]); } catch (NumberFormatException e) { return -1; }
    }
    /**
     * Keeps the last {@code limit} lines at or above {@code minLevel} that contain {@code text} (case-insensitive).
     * Non-threadtime lines (buffer banners, continuation text) follow the level filter of the line before them.
     */
    static ArrayList<String> filterLog(Iterable<String> lines, int minLevel, String text, int limit) {
        ArrayList<String> out = new ArrayList<>();
        String needle = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
        boolean previous = true;
        for (String line : lines) {
            if (line.startsWith("--------- beginning of")) { if (needle.isEmpty()) out.add(line); continue; }
            char l = level(line);
            boolean levelOk = l == '?' ? previous : LEVELS.indexOf(l) >= minLevel || l == 'A' && minLevel <= 5;
            if (l != '?') previous = levelOk;
            if (levelOk && (needle.isEmpty() || line.toLowerCase(Locale.ROOT).contains(needle))) out.add(line);
        }
        if (limit > 0 && out.size() > limit) return new ArrayList<>(out.subList(out.size() - limit, out.size()));
        return out;
    }
    /** Builds the su command for the viewer: bounded dump, threadtime, minimum priority, optional PID. */
    static String logcatCommand(int tail, int minLevel, String pid) {
        String p = pid != null && pid.matches("\\d+") ? " --pid=" + pid : "";
        return "logcat -d -v threadtime -t " + Math.max(1, Math.min(20000, tail)) + p + " '*:" + LEVELS.charAt(Math.max(0, Math.min(5, minLevel))) + "'";
    }

    // ---- statistics (SD-08) ----
    /** Per-type counts in GG type order for the statistics dialog and the log summary. */
    static String typeBreakdown(long[] counts) {
        StringBuilder out = new StringBuilder();
        int[] order = {0, 1, 2, 3, 4, 5, 6};
        for (int k : order) if (k < counts.length && counts[k] > 0) {
            if (out.length() > 0) out.append(", ");
            out.append(GG_TYPES[k]).append(' ').append(grouped(Long.toString(counts[k])));
        }
        return out.length() == 0 ? "none" : out.toString();
    }

    // ---- SR-07 time jump input ----
    /** GG time format: seconds, or colon-separated [days:]hours:minutes:seconds; fractions allowed. */
    static double parseJump(String text){String t=text.trim();if(t.isEmpty())throw new IllegalArgumentException("Enter a time.");boolean negative=t.startsWith("-");if(negative)t=t.substring(1);String[] parts=t.split(":");if(parts.length>4)throw new IllegalArgumentException("Use seconds or d:h:m:s.");double[] unit={1,60,3600,86400};double total=0;for(int i=0;i<parts.length;i++){double v=Double.parseDouble(parts[parts.length-1-i].trim());if(!Double.isFinite(v)||v<0)throw new IllegalArgumentException("Invalid time part.");total+=v*unit[i];}if(total>315576000)throw new IllegalArgumentException("Jump up to 10 years at a time.");return negative?-total:total;}

    // ---- help (SD-06) ----
    static final class Topic {
        final String title, body;
        Topic(String title, String body) { this.title = title; this.body = body; }
    }
    /** Topics are "## Title" headings followed by body text. */
    static ArrayList<Topic> parseHelp(String text) {
        ArrayList<Topic> out = new ArrayList<>();
        String title = null; StringBuilder body = new StringBuilder();
        for (String line : text.split("\n", -1)) {
            if (line.startsWith("## ")) {
                if (title != null) out.add(new Topic(title, body.toString().trim()));
                title = line.substring(3).trim(); body.setLength(0);
            } else if (title != null) body.append(line).append('\n');
        }
        if (title != null) out.add(new Topic(title, body.toString().trim()));
        return out;
    }
    /** Every whitespace-separated term must appear in the title or body; title matches rank first. */
    static ArrayList<Topic> searchHelp(ArrayList<Topic> topics, String query) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        if (q.isEmpty()) return new ArrayList<>(topics);
        String[] terms = q.split("\\s+");
        ArrayList<Topic> titled = new ArrayList<>(), bodied = new ArrayList<>();
        for (Topic t : topics) {
            String title = t.title.toLowerCase(Locale.ROOT), all = title + "\n" + t.body.toLowerCase(Locale.ROOT);
            boolean every = true, inTitle = true;
            for (String term : terms) { if (!all.contains(term)) { every = false; break; } if (!title.contains(term)) inTitle = false; }
            if (every) (inTitle ? titled : bodied).add(t);
        }
        titled.addAll(bodied);
        return titled;
    }
}
