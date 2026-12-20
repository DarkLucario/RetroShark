package com.retroshark.app;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

/** Bounded, read-only analysis helpers for a snapshot of the attached process. */
final class MemoryAnalysisJava {
    private static final int MAX_RULE_TEXT = 8192;
    private static final int MAX_RULES = 64;
    private static final int MAX_STRINGS_PER_RULE = 16;
    private static final int MAX_PATTERN_BYTES = 256;
    static final int MAX_PATTERN_OVERLAP = MAX_PATTERN_BYTES * 2;
    private static final int MAX_MATCHES = 1024;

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
        final boolean nocase,fullword,wide;
        BytePattern(byte[] values, byte[] masks, boolean nocase,boolean fullword,boolean wide) { this.values=values; this.masks=masks; this.nocase=nocase;this.fullword=fullword;this.wide=wide; }
        boolean matches(byte[] data, int at) {
            if (at < 0 || at + values.length > data.length) return false;
            for (int i=0;i<values.length;i++) {
                byte d = data[at+i], v = values[i], m = masks[i];
                if (nocase && ((v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z'))) {
                    if ((d & ~0x20) != (v & ~0x20)) return false;
                } else if ((d & m) != (v & m)) return false;
            }
            if(fullword&&((wordByte(data,at-(wide?2:1),wide))||wordByte(data,at+values.length,wide)))return false;
            return true;
        }
        private static boolean wordByte(byte[] data,int at,boolean wide){if(at<0||at>=data.length)return false;int c=data[at]&255;if(wide){if(at+1>=data.length||data[at+1]!=0)return false;}return c=='_'||c>='0'&&c<='9'||c>='A'&&c<='Z'||c>='a'&&c<='z';}
    }
    private static final class Rule {
        final String name, condition;
        final ArrayList<String> ids = new ArrayList<>();
        final ArrayList<BytePattern> patterns = new ArrayList<>();
        Rule(String name,String condition){this.name=name;this.condition=condition;}
    }

    private MemoryAnalysisJava() {}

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
        return scanRules(source,data,data==null?0:data.length);
    }

    static ArrayList<Match> scanRules(String source,byte[] data,long fileSize) {
        return scanRules(source,data,fileSize,0);
    }

    static ArrayList<Match> scanRules(String source,byte[] data,long fileSize,long baseOffset) {
        if(source==null||source.trim().isEmpty())throw new IllegalArgumentException("Enter at least one YARA-style rule.");
        if(source.length()>MAX_RULE_TEXT)throw new IllegalArgumentException("Rule text is limited to 8 KiB.");
        ArrayList<Rule> rules=parse(source);ArrayList<Match> matches=new ArrayList<>();
        for(Rule rule:rules){int matchedStrings=0;boolean[] matched=new boolean[rule.patterns.size()];ArrayList<BitSet> offsets=new ArrayList<>();for(int i=0;i<rule.patterns.size();i++)offsets.add(new BitSet());ArrayList<Match> hits=new ArrayList<>();
            for(int s=0;s<rule.patterns.size();s++){BytePattern pattern=rule.patterns.get(s);boolean found=false;
                for(int at=0;at+pattern.values.length<=data.length;at++)if(pattern.matches(data,at)){found=true;offsets.get(s).set(at);if(matches.size()+hits.size()<MAX_MATCHES)hits.add(new Match(rule.name,rule.ids.get(s),at));}
                if(found){matchedStrings++;matched[s]=true;}}
            boolean accepted=evalCondition(rule.condition, rule.ids, matched,offsets, matchedStrings, rule.patterns.size(),fileSize,baseOffset);
            if(accepted){matches.addAll(hits);if(matches.size()>=MAX_MATCHES)break;}
        }
        return matches;
    }

    private static boolean evalCondition(String cond, ArrayList<String> ids, boolean[] matched,ArrayList<BitSet> offsets,int matchedStrings, int total,long fileSize,long baseOffset) {
        return new ConditionParser(cond,ids,matched,offsets,matchedStrings,total,fileSize,baseOffset).parse();
    }

    private static final class ConditionParser {
        private static final Pattern FILESIZE=Pattern.compile("(?i)^filesize\\s*(==|!=|<=|>=|<|>)\\s*(0x[0-9a-f]+|[0-9]+)(?![A-Za-z0-9_])");
        private static final Pattern QUANTIFIER=Pattern.compile("(?i)^(all|any|[0-9]+)\\s+of\\s+(them|\\(\\$[A-Za-z_][A-Za-z0-9_]*\\*?\\))(?![A-Za-z0-9_])");
        final String input;final ArrayList<String> ids;final boolean[] matched;final ArrayList<BitSet> offsets;final int matchedStrings,total;final long fileSize,baseOffset;int at;
        ConditionParser(String s,ArrayList<String> i,boolean[] m,ArrayList<BitSet> o,int found,int count,long size,long base){input=s;ids=i;matched=m;offsets=o;matchedStrings=found;total=count;fileSize=size;baseOffset=base;}
        boolean parse(){boolean value=parseOr();space();if(at!=input.length())throw error();return value;}
        private boolean parseOr(){boolean value=parseAnd();while(word("or")){boolean right=parseAnd();value=value||right;}return value;}
        private boolean parseAnd(){boolean value=parseUnary();while(word("and")){boolean right=parseUnary();value=value&&right;}return value;}
        private boolean parseUnary(){space();boolean negate=false;while(word("not"))negate=!negate;boolean value=parsePrimary();return negate?!value:value;}
        private boolean parsePrimary(){
            space();if(at>=input.length())throw error();
            if(input.charAt(at)=='('){at++;boolean value=parseOr();space();if(at>=input.length()||input.charAt(at)!=')')throw error();at++;return value;}
            String tail=input.substring(at);Matcher matcher=FILESIZE.matcher(tail);String atom;
            if(matcher.find()){atom=matcher.group();at+=matcher.end();}
            else{matcher=Pattern.compile("(?i)^\\$[A-Za-z_][A-Za-z0-9_]*\\s+at\\s+(?:0x[0-9a-f]+|[0-9]+)(?![A-Za-z0-9_])").matcher(tail);if(matcher.find()){atom=matcher.group();at+=matcher.end();}
                else{matcher=QUANTIFIER.matcher(tail);if(matcher.find()){atom=matcher.group();at+=matcher.end();}
                else{int start=at;while(at<input.length()&&!Character.isWhitespace(input.charAt(at))&&input.charAt(at)!='('&&input.charAt(at)!=')')at++;if(start==at)throw error();atom=input.substring(start,at);}}}
            if(!validAtom(atom,ids))throw new IllegalArgumentException("Unsupported YARA condition: "+atom);
            return evalAtom(atom,ids,matched,offsets,matchedStrings,total,fileSize,baseOffset);
        }
        private boolean word(String word){space();if(!input.regionMatches(true,at,word,0,word.length()))return false;int end=at+word.length();if(end<input.length()&&(Character.isLetterOrDigit(input.charAt(end))||input.charAt(end)=='_'))return false;at=end;return true;}
        private void space(){while(at<input.length()&&Character.isWhitespace(input.charAt(at)))at++;}
        private IllegalArgumentException error(){return new IllegalArgumentException("Invalid YARA condition near: "+input.substring(Math.min(at,input.length())));}
    }

    private static boolean evalAtom(String atom,ArrayList<String> ids,boolean[] matched,ArrayList<BitSet> offsets,int matchedStrings,int total,long fileSize,long baseOffset){
        Matcher at=Pattern.compile("(?i)^(\\$[A-Za-z_][A-Za-z0-9_]*)\\s+at\\s+(0x[0-9a-f]+|[0-9]+)$").matcher(atom);
        if(at.matches()){int index=ids.indexOf(at.group(1));long wanted=parseInteger(at.group(2));if(index<0||wanted<baseOffset||wanted-baseOffset>Integer.MAX_VALUE)return false;return offsets.get(index).get((int)(wanted-baseOffset));}
        Matcher fs=Pattern.compile("(?i)^filesize\\s*(==|!=|<=|>=|<|>)\\s*(0x[0-9a-f]+|[0-9]+)$").matcher(atom);
        if(fs.matches()){long value=parseInteger(fs.group(2));switch(fs.group(1)){case "==":return fileSize==value;case "!=":return fileSize!=value;case "<":return fileSize<value;case ">":return fileSize>value;case "<=":return fileSize<=value;default:return fileSize>=value;}}
        Matcher quant=Pattern.compile("(?i)^(all|any|[0-9]+)\\s+of\\s+(them|\\(\\$[A-Za-z_][A-Za-z0-9_]*\\*?\\))$").matcher(atom);
        if(quant.matches()){
            String selector=quant.group(2);int selected=0,found=0;String prefix=null;
            if(selector.equalsIgnoreCase("them")){selected=ids.size();found=matchedStrings;}
            else{String pattern=selector.substring(1,selector.length()-1);boolean wildcard=pattern.endsWith("*");if(wildcard)pattern=pattern.substring(0,pattern.length()-1);prefix=pattern;for(int i=0;i<ids.size();i++)if(wildcard?ids.get(i).startsWith(prefix):ids.get(i).equals(prefix)){selected++;if(matched[i])found++;}}
            String count=quant.group(1).toLowerCase(Locale.ROOT);long needed=count.equals("all")?selected:count.equals("any")?1:parseCount(count);return needed>0&&selected>0&&found>=needed;
        }
        int index=ids.indexOf(atom);return index>=0&&matched[index];
    }

    private static boolean validAtom(String atom,ArrayList<String> ids){
        String t=atom.trim();while(t.startsWith("(")&&t.endsWith(")")&&t.length()>2)t=t.substring(1,t.length()-1).trim();while(t.toLowerCase(Locale.ROOT).startsWith("not "))t=t.substring(4).trim();
        if(ids.contains(t))return true;
        Matcher at=Pattern.compile("(?i)^(\\$[A-Za-z_][A-Za-z0-9_]*)\\s+at\\s+(0x[0-9a-f]+|[0-9]+)$").matcher(t);if(at.matches()){if(!ids.contains(at.group(1)))return false;try{parseInteger(at.group(2));return true;}catch(IllegalArgumentException invalid){return false;}}
        if(Pattern.matches("(?i)^(all|any|[1-9][0-9]*)\\s+of\\s+(them|\\(\\$[A-Za-z_][A-Za-z0-9_]*\\*?\\))$",t)){Matcher m=Pattern.compile("(?i)of\\s+\\(\\$([A-Za-z_][A-Za-z0-9_]*)(\\*)?\\)$").matcher(t);if(!m.find())return true;String prefix="$"+m.group(1);if(m.group(2)==null)return ids.contains(prefix);for(String id:ids)if(id.startsWith(prefix))return true;return false;}
        if(Pattern.matches("(?i)^filesize\\s*(==|!=|<=|>=|<|>)\\s*(0x[0-9a-f]+|[0-9]+)$",t))return true;
        return false;
    }

    private static long parseCount(String value){try{return Long.parseLong(value);}catch(NumberFormatException e){return Long.MAX_VALUE;}}
    private static void validateCondition(String condition,ArrayList<String> ids){ArrayList<BitSet> offsets=new ArrayList<>();for(int i=0;i<ids.size();i++)offsets.add(new BitSet());new ConditionParser(condition,ids,new boolean[ids.size()],offsets,0,ids.size(),0,0).parse();}
    private static long parseInteger(String value){try{long number=value.startsWith("0x")||value.startsWith("0X")?Long.parseUnsignedLong(value.substring(2),16):Long.parseLong(value);if(number<0)throw new NumberFormatException();return number;}catch(NumberFormatException e){throw new IllegalArgumentException("filesize literal must fit a nonnegative signed 64-bit byte count.");}}

    private static ArrayList<Rule> parse(String source) {
        Pattern block=Pattern.compile("(?ms)^\\s*rule\\s+([A-Za-z_][A-Za-z0-9_]*)[^\\{]*\\{(.*?)^\\s*\\}");
        Matcher blocks=block.matcher(source);ArrayList<Rule> rules=new ArrayList<>();int consumed=0,lastEnd=0;
        while(blocks.find()){
            if(!onlyWhitespaceOrLineComments(source.substring(lastEnd,blocks.start())))throw new IllegalArgumentException("Unsupported text outside a rule block.");lastEnd=blocks.end();
            if(rules.size()>=MAX_RULES)throw new IllegalArgumentException("A maximum of 64 rules is supported.");
            consumed+=blocks.group().length();String body=blocks.group(2),name=blocks.group(1);boolean stringsSection=false;String condition=null;Rule rule=null;
            String[] lines=body.split("\\r?\\n");ArrayList<String> stringLines=new ArrayList<>();
            for(String raw:lines){String line=raw.trim();if(line.isEmpty()||line.startsWith("//"))continue;
                if(line.startsWith("strings:")){stringsSection=true;continue;}
                if(line.startsWith("condition:")){stringsSection=false;condition=line.substring("condition:".length()).trim();continue;}
                if(stringsSection)stringLines.add(line);else if(condition!=null)condition=condition+(condition.isEmpty()?"":" ")+line;
            }
            if(condition==null||condition.isEmpty())throw new IllegalArgumentException("Rule "+name+" needs a condition.");
            condition=condition.replaceAll("\\s+"," ");
            rule=new Rule(name,condition);
            Pattern definition=Pattern.compile("^\\s*(\\$[A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(\\{[^}]*\\}|\"[^\"]*\")((?:\\s+(?:ascii|wide|nocase|fullword))*)\\s*(?://.*)?$");
            for(String line:stringLines){Matcher m=definition.matcher(line);if(!m.matches())throw new IllegalArgumentException("Rule "+name+": unsupported string definition: "+line);
                if(rule.patterns.size()>=MAX_STRINGS_PER_RULE)throw new IllegalArgumentException("A maximum of 16 strings per rule is supported.");
                String id=m.group(1),value=m.group(2),mods=m.group(3)==null?"":m.group(3);
                boolean nocase=mods.contains("nocase"),wide=mods.contains("wide"),fullword=mods.contains("fullword");
                BytePattern parsed=value.startsWith("{")?hexPattern(value.substring(1,value.length()-1),fullword):textPattern(value.substring(1,value.length()-1),nocase,wide,fullword);
                if(rule.ids.contains(id))throw new IllegalArgumentException("Rule "+name+" repeats "+id+".");rule.ids.add(id);rule.patterns.add(parsed);}
            if(rule.patterns.isEmpty())throw new IllegalArgumentException("Rule "+name+" has no strings.");
            validateCondition(condition,rule.ids);
            rules.add(rule);
        }
        if(rules.isEmpty()||consumed==0)throw new IllegalArgumentException("No supported rule blocks found.");if(!onlyWhitespaceOrLineComments(source.substring(lastEnd)))throw new IllegalArgumentException("Unsupported text after the final rule block.");
        return rules;
    }

    private static boolean onlyWhitespaceOrLineComments(String text){for(String line:text.split("\\r?\\n")){String t=line.trim();if(!t.isEmpty()&&!t.startsWith("//"))return false;}return true;}

    private static BytePattern hexPattern(String text,boolean fullword) {
        String[] tokens=text.trim().isEmpty()?new String[0]:text.trim().split("\\s+");
        if(tokens.length==0||tokens.length>MAX_PATTERN_BYTES)throw new IllegalArgumentException("Hex strings must contain 1–256 bytes.");
        byte[] value=new byte[tokens.length],mask=new byte[tokens.length];
        for(int i=0;i<tokens.length;i++){if(!tokens[i].matches("(?i)([0-9a-f?]{2})"))throw new IllegalArgumentException("Use two hex digits or ? wildcards in hex strings.");
            for(int j=0;j<2;j++){char c=tokens[i].charAt(j);if(c=='?')continue;int shift=j==0?4:0;value[i]|=(byte)(Character.digit(c,16)<<shift);mask[i]|=(byte)(15<<shift);}}
        return new BytePattern(value,mask,false,fullword,false);
    }
    private static BytePattern textPattern(String text, boolean nocase, boolean wide,boolean fullword) {
        if(text.isEmpty()||text.length()>MAX_PATTERN_BYTES)throw new IllegalArgumentException("Text strings must contain 1–256 characters.");
        byte[] bytes=text.getBytes(wide?java.nio.charset.StandardCharsets.UTF_16LE:java.nio.charset.StandardCharsets.UTF_8),mask=new byte[bytes.length];Arrays.fill(mask,(byte)0xff);return new BytePattern(bytes,mask,nocase,fullword,wide);
    }
}
