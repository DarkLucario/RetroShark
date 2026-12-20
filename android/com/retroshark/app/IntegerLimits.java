package com.retroshark.app;
/** Decimal and hexadecimal representations of fixed-width integer maxima. The logic is in Rust
 *  (native/logic-rs/src/integer_limits.rs); IntegerLimitsJava keeps the Java version. */
final class IntegerLimits {
 static byte[] memoryBytes(String[] row,boolean signed){return NativeLogic.integerLimitsMemoryBytes(row,signed);}
 static String[][] rows(){String[] lines=NativeLogic.integerLimitsRows().split("\n");String[][] rows=new String[lines.length][];for(int i=0;i<lines.length;i++)rows[i]=lines[i].split("\t",-1);return rows;}
}
