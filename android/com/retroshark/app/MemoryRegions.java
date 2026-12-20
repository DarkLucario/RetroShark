package com.retroshark.app;
/** Shared GG public category masks; native helper classifies the actual mappings. */
final class MemoryRegions {
 static final String[] SHORT={"Jh","Ch","Ca","Cd","Cb","PS","A","J","S","As","V","O","B","Xa","Xs"};
 static final String[] NAMES={"Java Heap","C++ Heap","C++ Alloc","C++ Data","C++ BSS","PPSSPP","Anonymous","Java Runtime","Stack","Ashmem","Video","Other","Bad","App Code","System Code"};
 static final int[] FLAGS={2,1,4,8,16,262144,32,65536,64,524288,1048576,-2080896,131072,16384,32768};
 static final int GAME=262207;
 static int index(String label){return NativeLogic.memoryRegionsIndex(label);}
 static boolean selected(int mask,int index){return selections(mask)[index]!=0;}
 static byte[] selections(int mask){return NativeLogic.memoryRegionsSelections(mask);}
 static String labels(int mask){return NativeLogic.memoryRegionsLabels(mask);}
 static long[] sizes(String catalog){return NativeLogic.memoryRegionsSizes(catalog);}
}
