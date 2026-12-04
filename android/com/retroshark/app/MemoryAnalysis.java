package com.retroshark.app;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

/** Bounded, read-only analysis helpers for a snapshot of the attached process. */
final class MemoryAnalysis {
    private static final int MAX_RULE_TEXT = 8192;
    private static final int MAX_RULES = 16;
    private static final int MAX_STRINGS_PER_RULE = 4;
    private static final int MAX_PATTERN_BYTES = 64;
    private static final int MAX_MATCHES = 256;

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
    private static final class BytePattern {
        final byte[] values, masks;
        BytePattern(byte[] values, byte[] masks) { this.values=values; this.masks=masks; }
        boolean matches(byte[] data, int at) {
            if (at < 0 || at + values.length > data.length) return false;
            for (int i=0;i<values.length;i++) if ((data[at+i]&masks[i]) != (values[i]&masks[i])) return false;
            return true;
        }
    }
    private static final class Rule {
        final String name, condition;
        final ArrayList<String> ids = new ArrayList<>();
        final ArrayList<BytePattern> patterns = new ArrayList<>();
        Rule(String name,String condition){this.name=name;this.condition=condition;}
    }

    private MemoryAnalysis() {}

    static String summarize(byte[] bytes, long base) {
        if (bytes == null || bytes.length == 0) return "No readable memory snapshot is loaded.";
        long[] counts=new long[256];
        CRC32 crc=new CRC32(); crc.update(bytes);
        for(byte b:bytes) counts[b&255]++;
        double entropy=entropy(counts,bytes.length);
        String sha;
        try {
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder out=new StringBuilder();for(byte b:digest)out.append(String.format(Locale.ROOT,"%02x",b&255));sha=out.toString();
        } catch(Exception e) { sha="unavailable ("+e.getClass().getSimpleName()+")"; }
        StringBuilder out=new StringBuilder();
        out.append("Read-only analysis of ").append(bytes.length).append(" bytes at 0x").append(Long.toUnsignedString(base,16).toUpperCase(Locale.ROOT)).append("\n");
        out.append(String.format(Locale.ROOT,"Shannon entropy: %.4f bits/byte (max 8)\nCRC-32: %08X\nSHA-256: %s\n",entropy,crc.getValue(),sha));
        out.append("Most common bytes:");
        Integer[] order=new Integer[256];for(int i=0;i<256;i++)order[i]=i;
        Arrays.sort(order,(a,b)->Long.compare(counts[b],counts[a]));
        for(int i=0;i<8&&counts[order[i]]>0;i++)out.append(String.format(Locale.ROOT," %02X:%d",order[i],counts[order[i]]));
        out.append("\n64-byte block entropy:");
        for(int start=0;start<bytes.length;start+=64){long[] block=new long[256];int end=Math.min(bytes.length,start+64);for(int i=start;i<end;i++)block[bytes[i]&255]++;out.append(String.format(Locale.ROOT,"\n+%03X  %.4f",start,entropy(block,end-start)));}
        return out.toString();
    }

    private static double entropy(long[] counts,int total) {
        if(total<=0)return 0;double value=0;
        for(long count:counts)if(count>0){double p=(double)count/total;value-=p*(Math.log(p)/Math.log(2));}
        return value;
    }

    static ArrayList<Diff> diff(byte[] before, byte[] after, int maximum) {
        ArrayList<Diff> changes=new ArrayList<>();if(before==null||after==null||maximum<1)return changes;
        int common=Math.min(before.length,after.length),i=0;
        while(i<common&&changes.size()<maximum){if(before[i]==after[i]){i++;continue;}int start=i;while(i<common&&before[i]!=after[i])i++;
            int preview=Math.min(16,i-start);changes.add(new Diff(start,i-start,Arrays.copyOfRange(before,start,start+preview),Arrays.copyOfRange(after,start,start+preview)));}
        if(before.length!=after.length&&changes.size()<maximum)changes.add(new Diff(common,Math.abs(before.length-after.length),new byte[0],new byte[0]));
        return changes;
    }

    static ArrayList<Match> scanRules(String source, byte[] data) {
        if(source==null||source.trim().isEmpty())throw new IllegalArgumentException("Enter at least one YARA-style rule.");
        if(source.length()>MAX_RULE_TEXT)throw new IllegalArgumentException("Rule text is limited to 8 KiB.");
        ArrayList<Rule> rules=parse(source);ArrayList<Match> matches=new ArrayList<>();
        for(Rule rule:rules){int matchedStrings=0;boolean[] matched=new boolean[rule.patterns.size()];ArrayList<Match> hits=new ArrayList<>();
            for(int s=0;s<rule.patterns.size();s++){BytePattern pattern=rule.patterns.get(s);boolean found=false;
                for(int at=0;at+pattern.values.length<=data.length;at++)if(pattern.matches(data,at)){found=true;if(matches.size()+hits.size()<MAX_MATCHES)hits.add(new Match(rule.name,rule.ids.get(s),at));}
                if(found){matchedStrings++;matched[s]=true;}}
            boolean accepted=rule.condition.equals("all of them")?matchedStrings==rule.patterns.size():
                rule.condition.equals("any of them")?matchedStrings>0:matchedStrings>0&&matched[rule.ids.indexOf(rule.condition)];
            if(accepted){matches.addAll(hits);if(matches.size()>=MAX_MATCHES)break;}
        }
        return matches;
    }

    private static ArrayList<Rule> parse(String source) {
        Pattern block=Pattern.compile("(?ms)^\\s*rule\\s+([A-Za-z_][A-Za-z0-9_]*)[^\\{]*\\{(.*?)^\\s*\\}");
        Matcher blocks=block.matcher(source);ArrayList<Rule> rules=new ArrayList<>();int consumed=0;
        while(blocks.find()){
            if(rules.size()>=MAX_RULES)throw new IllegalArgumentException("A maximum of 16 rules is supported.");
            consumed+=blocks.group().length();String body=blocks.group(2),name=blocks.group(1);boolean stringsSection=false;String condition=null;Rule rule=null;
            String[] lines=body.split("\\r?\\n");ArrayList<String> stringLines=new ArrayList<>();
            for(String raw:lines){String line=raw.trim();if(line.isEmpty()||line.startsWith("//"))continue;
                if(line.startsWith("strings:")){stringsSection=true;continue;}
                if(line.startsWith("condition:")){stringsSection=false;condition=line.substring("condition:".length()).trim();continue;}
                if(stringsSection)stringLines.add(line);
            }
            if(condition==null||condition.isEmpty())throw new IllegalArgumentException("Rule "+name+" needs a simple condition.");
            condition=condition.replaceAll("\\s+"," ");
            if(!condition.equals("all of them")&&!condition.equals("any of them")&&!condition.matches("\\$[A-Za-z_][A-Za-z0-9_]*"))
                throw new IllegalArgumentException("Rule "+name+": supported conditions are all of them, any of them, or one string ID.");
            rule=new Rule(name,condition);
            Pattern definition=Pattern.compile("^\\s*(\\$[A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(\\{[^}]*\\}|\"[^\"]*\")(?:\\s+ascii)?\\s*(?://.*)?$");
            for(String line:stringLines){Matcher m=definition.matcher(line);if(!m.matches())throw new IllegalArgumentException("Rule "+name+": unsupported string definition: "+line);
                if(rule.patterns.size()>=MAX_STRINGS_PER_RULE)throw new IllegalArgumentException("A maximum of 4 strings per rule is supported.");
                String id=m.group(1),value=m.group(2);BytePattern parsed=value.startsWith("{")?hexPattern(value.substring(1,value.length()-1)):textPattern(value.substring(1,value.length()-1));
                if(rule.ids.contains(id))throw new IllegalArgumentException("Rule "+name+" repeats "+id+".");rule.ids.add(id);rule.patterns.add(parsed);}
            if(rule.patterns.isEmpty())throw new IllegalArgumentException("Rule "+name+" has no strings.");
            if(condition.startsWith("$")&&!rule.ids.contains(condition))throw new IllegalArgumentException("Rule "+name+" condition names an undefined string.");
            rules.add(rule);
        }
        if(rules.isEmpty()||consumed==0)throw new IllegalArgumentException("No supported rule blocks found.");
        return rules;
    }

    private static BytePattern hexPattern(String text) {
        String[] tokens=text.trim().isEmpty()?new String[0]:text.trim().split("\\s+");
        if(tokens.length==0||tokens.length>MAX_PATTERN_BYTES)throw new IllegalArgumentException("Hex strings must contain 1–64 bytes.");
        byte[] value=new byte[tokens.length],mask=new byte[tokens.length];
        for(int i=0;i<tokens.length;i++){if(!tokens[i].matches("(?i)([0-9a-f?]{2})"))throw new IllegalArgumentException("Use two hex digits or ? wildcards in hex strings.");
            for(int j=0;j<2;j++){char c=tokens[i].charAt(j);if(c=='?')continue;int shift=j==0?4:0;value[i]|=(byte)(Character.digit(c,16)<<shift);mask[i]|=(byte)(15<<shift);}}
        return new BytePattern(value,mask);
    }
    private static BytePattern textPattern(String text) {
        if(text.isEmpty()||text.length()>MAX_PATTERN_BYTES)throw new IllegalArgumentException("Text strings must contain 1–64 characters.");
        byte[] bytes=text.getBytes(java.nio.charset.StandardCharsets.UTF_8),mask=new byte[bytes.length];Arrays.fill(mask,(byte)0xff);return new BytePattern(bytes,mask);
    }
}
