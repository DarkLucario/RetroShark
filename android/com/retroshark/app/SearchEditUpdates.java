package com.retroshark.app;
import java.util.*;
/** Keep verified edited types and discard overlapping stale type aliases. */
final class SearchEditUpdates {
 static final class Write{final long address;final int kind;final byte[] value;Write(long a,int k,byte[] v){address=a;kind=k;value=v.clone();}}
 static final class Updated{final long[] addresses;final byte[] kinds,values;final int[] source;Updated(long[] a,byte[] k,byte[] v,int[] s){addresses=a;kinds=k;values=v;source=s;}}
 // Overlap and source-index handling are performed together in Rust.
 static Updated apply(long[] addresses,byte[] kinds,byte[] values,List<Write> changes){
  int m=changes.size();long[] wa=new long[m],wk=new long[m],wl=new long[m];int total=0;
  for(int i=0;i<m;i++){Write w=changes.get(i);wa[i]=w.address;wk[i]=w.kind;wl[i]=w.value.length;total+=w.value.length;}
  byte[] wd=new byte[total];int pos=0;for(Write w:changes){System.arraycopy(w.value,0,wd,pos,w.value.length);pos+=w.value.length;}
  byte[] raw=NativeLogic.searchEditUpdatesApply(addresses,kinds,values,wa,wk,wl,wd);
  java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(raw).order(java.nio.ByteOrder.LITTLE_ENDIAN);
  int n=b.getInt();long[] a=new long[n];for(int i=0;i<n;i++)a[i]=b.getLong();
  byte[] k=new byte[n];b.get(k);byte[] v=new byte[n*8];b.get(v);
  int[] src=new int[n];for(int i=0;i<n;i++)src[i]=b.getInt();
  return new Updated(a,k,v,src);
 }
}
