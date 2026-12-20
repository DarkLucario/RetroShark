package com.retroshark.app;
/** Shared GG public category masks; native helper classifies the actual mappings. */
final class MemoryRegionsJava {
 static final String[] SHORT={"Jh","Ch","Ca","Cd","Cb","PS","A","J","S","As","V","O","B","Xa","Xs"};
 static final String[] NAMES={"Java Heap","C++ Heap","C++ Alloc","C++ Data","C++ BSS","PPSSPP","Anonymous","Java Runtime","Stack","Ashmem","Video","Other","Bad","App Code","System Code"};
 static final int[] FLAGS={2,1,4,8,16,262144,32,65536,64,524288,1048576,-2080896,131072,16384,32768};
 static final int GAME=262207;
 static int index(String label){for(int i=0;i<SHORT.length;i++)if(SHORT[i].equals(label))return i;return -1;}
 static boolean selected(int mask,int index){return (mask&FLAGS[index])==FLAGS[index];}
 static String labels(int mask){StringBuilder b=new StringBuilder();for(int i=0;i<FLAGS.length;i++)if(selected(mask,i)){if(b.length()>0)b.append(", ");b.append(SHORT[i]);}return b.toString();}
 static long[] sizes(String catalog){long[] sizes=new long[15];for(String line:catalog.split("\n")){String[] f=line.split("\t",5);if(f.length<4||!f[3].startsWith("r"))continue;int i=index(f[0]);if(i>=0){long a=Long.parseUnsignedLong(f[1],16),b=Long.parseUnsignedLong(f[2],16);sizes[i]=Math.addExact(sizes[i],Math.subtractExact(b,a));}}return sizes;}
}
