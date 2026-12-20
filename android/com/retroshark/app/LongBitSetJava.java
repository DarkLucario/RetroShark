package com.retroshark.app;
import java.util.*;
/** Sparse 64-bit selection intervals; Select All does not allocate a bit per candidate. */
final class LongBitSetJava implements Cloneable {
 private final TreeMap<Long,Long> ranges=new TreeMap<>();
 void set(long i){set(i,true);}void set(long i,boolean on){if(i<0)throw new IndexOutOfBoundsException();if(on)set(i,Math.addExact(i,1));else clear(i);}
 void set(long from,long to){if(from<0||to<from)throw new IndexOutOfBoundsException();if(from==to)return;Map.Entry<Long,Long> e=ranges.floorEntry(from);if(e!=null&&e.getValue()>=from){from=e.getKey();to=Math.max(to,e.getValue());ranges.remove(e.getKey());}e=ranges.ceilingEntry(from);while(e!=null&&e.getKey()<=to){to=Math.max(to,e.getValue());ranges.remove(e.getKey());e=ranges.ceilingEntry(from);}ranges.put(from,to);}
 boolean get(long i){Map.Entry<Long,Long> e=ranges.floorEntry(i);return e!=null&&e.getValue()>i;}
 boolean isEmpty(){return ranges.isEmpty();}
 Set<Map.Entry<Long,Long>> intervals(){return Collections.unmodifiableMap(ranges).entrySet();}
 void clear(long from,long to){if(from<0||to<from)throw new IndexOutOfBoundsException();if(from==to)return;Map.Entry<Long,Long> e=ranges.floorEntry(from);if(e==null||e.getValue()<=from)e=ranges.ceilingEntry(from);while(e!=null&&e.getKey()<to){long a=e.getKey(),b=e.getValue();ranges.remove(a);if(a<from)ranges.put(a,from);if(b>to){ranges.put(to,b);break;}e=ranges.ceilingEntry(from);}}
 void andNot(LongBitSetJava other){if(other==this){clear();return;}for(Map.Entry<Long,Long> e:other.ranges.entrySet())clear(e.getKey(),e.getValue());}
 void clear(){ranges.clear();}void clear(long i){Map.Entry<Long,Long> e=ranges.floorEntry(i);if(e==null||e.getValue()<=i)return;long a=e.getKey(),b=e.getValue();ranges.remove(a);if(a<i)ranges.put(a,i);if(i+1<b)ranges.put(i+1,b);}
 long cardinality(){long n=0;for(Map.Entry<Long,Long> e:ranges.entrySet())n=Math.addExact(n,e.getValue()-e.getKey());return n;}
 long nextSetBit(long from){Map.Entry<Long,Long> e=ranges.floorEntry(from);if(e!=null&&e.getValue()>from)return from;e=ranges.ceilingEntry(from);return e==null?-1:e.getKey();}
 void or(LongBitSetJava other){if(other==this)return;for(Map.Entry<Long,Long> e:other.ranges.entrySet())set(e.getKey(),e.getValue());}
 public LongBitSetJava clone(){LongBitSetJava copy=new LongBitSetJava();copy.ranges.putAll(ranges);return copy;}
}
