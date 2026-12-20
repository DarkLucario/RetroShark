package com.retroshark.app;
import java.util.Arrays;
/** Stable primitive index; keeps every typed candidate without duplicating address rows. */
final class AddressGroups {
 final int[] order,starts,groupOf;final long count;final NumericResults disk;
 AddressGroups(NumericResults source){disk=source;count=source.groupCount;order=starts=groupOf=null;}
 long groupOf(long index){return disk!=null?disk.groupOf(index):groupOf[Math.toIntExact(index)];}
 AddressGroups(long[] addresses){
  disk=null;
  long[] p=NativeLogic.addressGroupsBuild(addresses);
  count=p[0];int ol=(int)p[1],sl=(int)p[2],gl=(int)p[3];
  order=new int[ol];starts=new int[sl];groupOf=new int[gl];
  int at=4;
  for(int i=0;i<ol;i++)order[i]=(int)p[at++];
  for(int i=0;i<sl;i++)starts[i]=(int)p[at++];
  for(int i=0;i<gl;i++)groupOf[i]=(int)p[at++];
 }
 long first(long group){return disk!=null?disk.edge(group):order[starts[Math.toIntExact(group)]];}
 int size(long group){return disk!=null?Math.toIntExact(disk.edge(group+1)-disk.edge(group)):starts[Math.toIntExact(group)+1]-starts[Math.toIntExact(group)];}
 long member(long group,int at){return disk!=null?disk.edge(group)+at:order[starts[Math.toIntExact(group)]+at];}
}
