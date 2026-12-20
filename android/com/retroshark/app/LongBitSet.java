package com.retroshark.app;
import java.util.*;
/** Sparse 64-bit selection intervals; Select All does not allocate a bit per candidate. */
final class LongBitSet implements Cloneable {
 private final TreeMap<Long,Long> ranges=new TreeMap<>();
 private long[] flat(){long[] out=new long[ranges.size()*2];int i=0;for(Map.Entry<Long,Long> e:ranges.entrySet()){out[i++]=e.getKey();out[i++]=e.getValue();}return out;}
 private void replace(long[] out){ranges.clear();for(int i=0;i+1<out.length;i+=2)ranges.put(out[i],out[i+1]);}
 void set(long i){set(i,true);}void set(long i,boolean on){if(i<0)throw new IndexOutOfBoundsException();if(on)set(i,Math.addExact(i,1));else clear(i);}
 void set(long from,long to){replace(NativeLogic.longBitSetSetRange(flat(),from,to));}
 boolean get(long i){Map.Entry<Long,Long> e=ranges.floorEntry(i);return e!=null&&e.getValue()>i;}
 boolean isEmpty(){return ranges.isEmpty();}
 Set<Map.Entry<Long,Long>> intervals(){return Collections.unmodifiableMap(ranges).entrySet();}
 void clear(long from,long to){replace(NativeLogic.longBitSetClearRange(flat(),from,to));}
 void andNot(LongBitSet other){if(other==this){clear();return;}replace(NativeLogic.longBitSetAndNot(flat(),other.flat()));}
 void clear(){ranges.clear();}void clear(long i){Map.Entry<Long,Long> e=ranges.floorEntry(i);if(e==null||e.getValue()<=i)return;long a=e.getKey(),b=e.getValue();ranges.remove(a);if(a<i)ranges.put(a,i);if(i+1<b)ranges.put(i+1,b);}
 long cardinality(){return NativeLogic.longBitSetCardinality(flat());}
 long nextSetBit(long from){return NativeLogic.longBitSetNextSetBit(flat(),from);}
 void or(LongBitSet other){if(other==this)return;replace(NativeLogic.longBitSetOr(flat(),other.flat()));}
 public LongBitSet clone(){LongBitSet copy=new LongBitSet();copy.ranges.putAll(ranges);return copy;}
}
