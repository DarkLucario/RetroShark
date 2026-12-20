package com.retroshark.app;
/** Freeze fill and conditional freeze modes. The logic is in Rust
 *  (native/logic-rs/src/freeze_rules.rs); FreezeRulesJava keeps the Java version. */
final class FreezeRules {
    /** EF-08 GG fill: value for the index-th selected item = input + index × step (step null or blank = input unchanged). */
    static String fill(String input,String step,int index){return NativeLogic.freezeFill(input,step,index);}
    static byte[] desired(int mode,byte[] current,byte[] held,byte[] low,byte[] high,int kind,long address,boolean signed,int byteOrder){
        if(mode==0)return held;
        // Rust names the array to return, so the caller gets back the same object, as before.
        switch(NativeLogic.freezeDesired(mode,current,held,low,high,kind,address,signed,byteOrder)){
            case 0:return current;
            case 1:return held;
            case 2:return low;
            default:return high;
        }
    }
}
