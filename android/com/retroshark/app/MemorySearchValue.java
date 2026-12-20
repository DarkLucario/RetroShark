package com.retroshark.app;

import java.util.Arrays;

/** Explicit memory-to-results interpretations; the caller reads bytes without writing. The logic
 *  is in Rust (native/logic-rs/src/memory_search_value.rs); MemorySearchValueJava keeps the Java
 *  version. */
final class MemorySearchValue {
    final long[] addresses;
    final byte[] kinds, values;
    MemorySearchValue(long address,int preferred,byte[] bytes){
        byte[] packed=NativeLogic.memorySearchValue(preferred,bytes);int count=packed.length/9;
        addresses=new long[count];Arrays.fill(addresses,address);
        kinds=Arrays.copyOfRange(packed,0,count);values=Arrays.copyOfRange(packed,count,packed.length);
    }
}
