package com.retroshark.app;
import java.util.Arrays;
/** Stable primitive index; keeps every typed candidate without duplicating address rows. */
final class AddressGroupsJava {
 final int[] order,starts,groupOf;final long count;final NumericResults disk;
 AddressGroupsJava(NumericResults source){disk=source;count=source.groupCount;order=starts=groupOf=null;}
 long groupOf(long index){return disk!=null?disk.groupOf(index):groupOf[Math.toIntExact(index)];}
 AddressGroupsJava(long[] addresses){
  disk=null;
  int n=addresses.length;order=new int[n];groupOf=new int[n];boolean sorted=true;
  for(int i=0;i<n;i++){order[i]=i;if(i>0&&Long.compareUnsigned(addresses[i-1],addresses[i])>0)sorted=false;}
  if(!sorted){int[] tmp=new int[n];for(int width=1;width<n;width=width>n/2?n:width*2){for(int a=0;a<n;a+=width*2){int m=Math.min(n,a+width),b=Math.min(n,a+width*2),i=a,j=m,k=a;while(i<m||j<b)tmp[k++]=j>=b||(i<m&&Long.compareUnsigned(addresses[order[i]],addresses[order[j]])<=0)?order[i++]:order[j++];}System.arraycopy(tmp,0,order,0,n);}}
  int[] edges=new int[n+1];int groups=0;
  for(int i=0;i<n;i++){if(i==0||addresses[order[i]]!=addresses[order[i-1]])edges[groups++]=i;groupOf[order[i]]=groups-1;}
  edges[groups]=n;count=groups;starts=Arrays.copyOf(edges,groups+1);
 }
 long first(long group){return disk!=null?disk.edge(group):order[starts[Math.toIntExact(group)]];}
 int size(long group){return disk!=null?Math.toIntExact(disk.edge(group+1)-disk.edge(group)):starts[Math.toIntExact(group)+1]-starts[Math.toIntExact(group)];}
 long member(long group,int at){return disk!=null?disk.edge(group)+at:order[starts[Math.toIntExact(group)]+at];}
}
