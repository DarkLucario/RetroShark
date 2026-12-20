package com.retroshark.app;
import java.util.*;
/** Keep verified edited types and discard overlapping stale type aliases. */
final class SearchEditUpdatesJava {
 static final class Write{final long address;final int kind;final byte[] value;Write(long a,int k,byte[] v){address=a;kind=k;value=v.clone();}}
 static final class Updated{final long[] addresses;final byte[] kinds,values;final int[] source;Updated(long[] a,byte[] k,byte[] v,int[] s){addresses=a;kinds=k;values=v;source=s;}}
 private static boolean overlaps(long a,int an,long b,int bn){return Long.compareUnsigned(a,b)<=0?Long.compareUnsigned(b-a,an)<0:Long.compareUnsigned(a-b,bn)<0;}
 static Updated apply(long[] addresses,byte[] kinds,byte[] values,List<Write> changes){TreeMap<Long,Write> writes=new TreeMap<>(Long::compareUnsigned);for(Write w:changes)writes.put(w.address,w);HashSet<Long> known=new HashSet<>(),kept=new HashSet<>();HashMap<Long,Integer> firstSource=new HashMap<>();int capacity=addresses.length+changes.size(),n=0;long[] a=new long[capacity];byte[] k=new byte[capacity],v=new byte[capacity*8];int[] source=new int[capacity];
  for(int i=0;i<addresses.length;i++){long address=addresses[i];Write exact=writes.get(address);if(exact!=null){known.add(address);firstSource.putIfAbsent(address,i);}boolean edited=exact!=null&&exact.kind==kinds[i];if(!edited){Map.Entry<Long,Write> floor=writes.floorEntry(address),ceil=writes.ceilingEntry(address);int width=LiveValue.WIDTHS[kinds[i]];if(floor!=null&&overlaps(address,width,floor.getKey(),floor.getValue().value.length)||ceil!=null&&overlaps(address,width,ceil.getKey(),ceil.getValue().value.length))continue;}
   a[n]=address;k[n]=kinds[i];source[n]=i;if(edited){System.arraycopy(exact.value,0,v,n*8,exact.value.length);kept.add(address);}else System.arraycopy(values,i*8,v,n*8,8);n++;
  }
  for(Write w:changes)if(known.contains(w.address)&&!kept.contains(w.address)){a[n]=w.address;k[n]=(byte)w.kind;source[n]=firstSource.get(w.address);System.arraycopy(w.value,0,v,n*8,w.value.length);kept.add(w.address);n++;}
  return new Updated(Arrays.copyOf(a,n),Arrays.copyOf(k,n),Arrays.copyOf(v,n*8),Arrays.copyOf(source,n));
 }
}
