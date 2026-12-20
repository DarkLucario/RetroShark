package com.retroshark.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Recursive multi-level pointer scanner & .ptr rescan engine for Android UI. */
final class PointerScannerJava {
    private PointerScannerJava() {}

    static final class Chain {
        final String baseModule;
        final long baseOffset;
        final long[] offsets;

        Chain(String baseModule, long baseOffset, long[] offsets) {
            this.baseModule = baseModule;
            this.baseOffset = baseOffset;
            this.offsets = offsets;
        }

        String formatCe() {
            StringBuilder sb = new StringBuilder();
            sb.append('"').append(baseModule).append("\"+").append(Long.toHexString(baseOffset).toUpperCase(Locale.ROOT));
            for (long off : offsets) sb.append(" -> +").append(Long.toHexString(off).toUpperCase(Locale.ROOT));
            return sb.toString();
        }

        String serialize() {
            StringBuilder sb = new StringBuilder();
            sb.append(baseModule).append('\t').append(Long.toHexString(baseOffset));
            for (long off : offsets) sb.append('\t').append(Long.toHexString(off));
            return sb.toString();
        }

        static Chain parse(String line) {
            String[] parts = line.trim().split("\t");
            if (parts.length < 3) return null;
            try {
                long baseOff = Long.parseUnsignedLong(parts[1], 16);
                long[] offs = new long[parts.length - 2];
                for (int i = 2; i < parts.length; i++) offs[i - 2] = Long.parseUnsignedLong(parts[i], 16);
                return new Chain(parts[0], baseOff, offs);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    static final class Entry {
        final long target;
        final long ptrAddr;
        final String staticModule;
        final long staticOffset;
        Entry(long target, long ptrAddr) { this(target,ptrAddr,null,0); }
        Entry(long target,long ptrAddr,String staticModule,long staticOffset){this.target=target;this.ptrAddr=ptrAddr;this.staticModule=staticModule;this.staticOffset=staticOffset;}
    }

    /** Bounded reader for CE's version-1 .scandata pointer map payload (0xCE header). */
    static final class CePointerMap {
        final Index index; final int maxLevel; final boolean specificBase; final long baseStart,baseStop;
        private CePointerMap(Index index,int maxLevel,boolean specificBase,long baseStart,long baseStop){this.index=index;this.maxLevel=maxLevel;this.specificBase=specificBase;this.baseStart=baseStart;this.baseStop=baseStop;}
        static CePointerMap parse(byte[] data){
            if(data==null||data.length<19||data.length>128*1024*1024)throw new IllegalArgumentException("CE pointer map must be 19 bytes to 128 MiB.");
            Cursor c=new Cursor(data);if(c.u8()!=0xce||c.u8()!=1)throw new IllegalArgumentException("Unsupported CE pointer-map header/version.");
            long moduleCount=c.u32();if(moduleCount>65536)throw new IllegalArgumentException("CE pointer map has too many modules.");
            ArrayList<String> modules=new ArrayList<>((int)moduleCount);long[] moduleBases=new long[(int)moduleCount];
            for(int i=0;i<moduleCount;i++){long n=c.u32();if(n==0||n>4096)throw new IllegalArgumentException("Invalid CE module-name length.");modules.add(new String(c.bytes((int)n),java.nio.charset.Charset.forName("windows-1252")));moduleBases[i]=c.u64();}
            int specific=c.u8();if(specific>1)throw new IllegalArgumentException("Invalid CE static-base flag.");long baseStart=0,baseStop=0;if(specific==1){baseStart=c.u64();baseStop=c.u64();if(Long.compareUnsigned(baseStart,baseStop)>=0)throw new IllegalArgumentException("Invalid CE static-base range.");}
            long maxLevel=c.u32(),total=c.u64();if(maxLevel<1||maxLevel>32||total>1_000_000)throw new IllegalArgumentException("CE pointer-map depth or entry count exceeds the import limit.");
            ArrayList<Entry> entries=new ArrayList<>((int)Math.min(total,65536));long parsed=0;
            while(parsed<total){long target=c.u64(),count=c.u32();if(count==0||count>total-parsed)throw new IllegalArgumentException("Invalid CE pointer-map group count.");for(long i=0;i<count;i++){long ptr=c.u64();int hasStatic=c.u8();if(hasStatic>1)throw new IllegalArgumentException("Invalid CE static-pointer flag.");String module=null;long offset=0;if(hasStatic==1){long moduleIndex=c.u32();offset=c.u32();if(moduleIndex>=modules.size())throw new IllegalArgumentException("CE static pointer references an unknown module.");module=modules.get((int)moduleIndex);long root=moduleBases[(int)moduleIndex]+offset;if(Long.compareUnsigned(root,moduleBases[(int)moduleIndex])<0)throw new IllegalArgumentException("CE static pointer root overflows its module base.");if(specific==1&&(Long.compareUnsigned(root,baseStart)<0||Long.compareUnsigned(root,baseStop)>=0))module=null;}entries.add(new Entry(target,ptr,module,offset));}parsed+=count;}
            if(c.remaining()!=0)throw new IllegalArgumentException("Trailing bytes after CE pointer map.");
            Entry[] sorted=entries.toArray(new Entry[0]);Arrays.sort(sorted,Comparator.comparing((Entry e)->e.target,Long::compareUnsigned).thenComparing(e->e.ptrAddr,Long::compareUnsigned));
            return new CePointerMap(new Index(sorted), (int)maxLevel,specific==1,baseStart,baseStop);
        }
    }

    private static final class Cursor {
        final byte[] data;int at;Cursor(byte[] data){this.data=data;}
        int remaining(){return data.length-at;}int u8(){need(1);return data[at++]&255;}
        long u32(){need(4);long v=ByteBuffer.wrap(data,at,4).order(ByteOrder.LITTLE_ENDIAN).getInt()&0xffffffffL;at+=4;return v;}
        long u64(){need(8);long v=ByteBuffer.wrap(data,at,8).order(ByteOrder.LITTLE_ENDIAN).getLong();at+=8;return v;}
        byte[] bytes(int n){need(n);byte[] out=Arrays.copyOfRange(data,at,at+n);at+=n;return out;}
        void need(int n){if(n<0||n>remaining())throw new IllegalArgumentException("Truncated CE pointer map.");}
    }


    static final class Index {
        final Entry[] byTarget;

        private Index(Entry[] byTarget) { this.byTarget = byTarget; }

        static Index build(List<long[]> regionRanges, List<byte[]> regionBytes, int ptrWidth, int byteOrder) {
            ArrayList<Entry> list = new ArrayList<>();
            ByteOrder order = byteOrder == LiveValue.BIG ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
            int step = ptrWidth == 4 ? 4 : 8;
            for (int r = 0; r < regionRanges.size(); r++) {
                long base = regionRanges.get(r)[0];
                byte[] bytes = regionBytes.get(r);
                if (bytes == null || bytes.length < step) continue;
                int first = (int) ((step - (Long.remainderUnsigned(base, step))) % step);
                for (int off = first; off <= bytes.length - step; off += step) {
                    long val = step == 4
                            ? (ByteBuffer.wrap(bytes, off, 4).order(order).getInt() & 0xFFFFFFFFL)
                            : ByteBuffer.wrap(bytes, off, 8).order(order).getLong();
                    if (val != 0) list.add(new Entry(val, base + off));
                }
            }
            Entry[] arr = list.toArray(new Entry[0]);
            Arrays.sort(arr, Comparator.comparingLong((Entry e) -> e.target).thenComparingLong(e -> e.ptrAddr));
            return new Index(arr);
        }

        List<Entry> inRange(long lo, long hi) {
            int start = lowerBound(lo);
            ArrayList<Entry> out = new ArrayList<>();
            for (int i = start; i < byTarget.length; i++) {
                if (Long.compareUnsigned(byTarget[i].target, hi) > 0) break;
                out.add(byTarget[i]);
            }
            return out;
        }

        private int lowerBound(long target) {
            int l = 0, r = byTarget.length;
            while (l < r) {
                int m = (l + r) >>> 1;
                if (Long.compareUnsigned(byTarget[m].target, target) < 0) l = m + 1;
                else r = m;
            }
            return l;
        }

        Long deref(long ptrAddr) {
            for (Entry e : byTarget) {
                if (e.ptrAddr == ptrAddr) return e.target;
            }
            return null;
        }
    }

    static ArrayList<Chain> rescan(Index index, List<MemoryView.Region> statics, List<Chain> chains, long newTarget) {
        ArrayList<Chain> kept = new ArrayList<>();
        for (Chain c : chains) {
            MemoryView.Region st = null;
            for (MemoryView.Region r : statics) {
                String name = r.name == null || r.name.isEmpty() ? r.label : r.name.substring(r.name.lastIndexOf('/') + 1);
                if (name.equals(c.baseModule)) { st = r; break; }
            }
            if (st == null) continue;
            long ptr = st.start + c.baseOffset;
            boolean ok = true;
            for (long off : c.offsets) {
                Long next = index.deref(ptr);
                if (next == null) { ok = false; break; }
                ptr = next + off;
            }
            if (ok && ptr == newTarget) kept.add(c);
        }
        return kept;
    }

    static ArrayList<Chain> scan(Index index, List<MemoryView.Region> staticRegions, long target, int maxDepth, long maxOffset, int maxResults) {
        ArrayList<Chain> results = new ArrayList<>();
        ArrayList<Long> revOffsets = new ArrayList<>();
        recurse(index, staticRegions, target, maxDepth, maxOffset, maxResults, revOffsets, results);
        return results;
    }

    static ArrayList<Chain> scan(CePointerMap map,long target,int maxDepth,long maxOffset,int maxResults){
        ArrayList<Chain> results=new ArrayList<>();recurseCe(map.index,target,Math.min(maxDepth,map.maxLevel),maxOffset,maxResults,new ArrayList<>(),new java.util.HashSet<>(),results);return results;
    }

    private static void recurseCe(Index index,long node,int depthLeft,long maxOffset,int maxResults,ArrayList<Long> reverseOffsets,java.util.HashSet<Long> path,ArrayList<Chain> results){
        if(depthLeft<=0||results.size()>=maxResults)return;long lo=Long.compareUnsigned(node,maxOffset)>=0?node-maxOffset:0L;
        for(Entry e:index.inRange(lo,node)){if(results.size()>=maxResults)break;if(!path.add(e.ptrAddr))continue;reverseOffsets.add(node-e.target);
            if(e.staticModule!=null){long[] offsets=new long[reverseOffsets.size()];for(int i=0;i<offsets.length;i++)offsets[i]=reverseOffsets.get(offsets.length-1-i);results.add(new Chain(e.staticModule,e.staticOffset,offsets));}
            else recurseCe(index,e.ptrAddr,depthLeft-1,maxOffset,maxResults,reverseOffsets,path,results);
            reverseOffsets.remove(reverseOffsets.size()-1);path.remove(e.ptrAddr);
        }
    }

    private static void recurse(Index index, List<MemoryView.Region> statics, long node, int depthLeft, long maxOffset, int maxResults,
                                ArrayList<Long> revOffsets, ArrayList<Chain> results) {
        if (depthLeft <= 0 || results.size() >= maxResults) return;
        long lo = Long.compareUnsigned(node, maxOffset) >= 0 ? node - maxOffset : 0L;
        for (Entry e : index.inRange(lo, node)) {
            if (results.size() >= maxResults) break;
            revOffsets.add(node - e.target);
            MemoryView.Region st = findStatic(statics, e.ptrAddr);
            if (st != null) {
                long[] offs = new long[revOffsets.size()];
                for (int i = 0; i < offs.length; i++) offs[i] = revOffsets.get(offs.length - 1 - i);
                String name = st.name == null || st.name.isEmpty() ? st.label : st.name.substring(st.name.lastIndexOf('/') + 1);
                results.add(new Chain(name, e.ptrAddr - st.start, offs));
            } else if (depthLeft > 1) {
                recurse(index, statics, e.ptrAddr, depthLeft - 1, maxOffset, maxResults, revOffsets, results);
            }
            revOffsets.remove(revOffsets.size() - 1);
        }
    }

    private static MemoryView.Region findStatic(List<MemoryView.Region> statics, long addr) {
        for (MemoryView.Region r : statics) {
            if (r.contains(addr)) return r;
        }
        return null;
    }
}
