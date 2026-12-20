package com.retroshark.app;
import java.math.BigDecimal;
final class FreezeRulesJava {
    /** EF-08 GG fill: value for the index-th selected item = input + index × step (step null or blank = input unchanged). */
    static String fill(String input,String step,int index){
        if(step==null||step.trim().isEmpty())return input;
        String value=input.trim().replaceFirst("[BbWwDdQqFfEeXx]$","");
        BigDecimal result=new BigDecimal(NumericFields.evaluate(value)).add(new BigDecimal(NumericFields.evaluate(step)).multiply(BigDecimal.valueOf(index)));
        return result.stripTrailingZeros().toPlainString();
    }
    static int compare(byte[] a,byte[] b,int kind,long address,boolean signed,int byteOrder){
        BigDecimal av=new BigDecimal(LiveValue.display(a,kind,address,signed,byteOrder));
        BigDecimal bv=new BigDecimal(LiveValue.display(b,kind,address,signed,byteOrder));return av.compareTo(bv);
    }
    static byte[] desired(int mode,byte[] current,byte[] held,byte[] low,byte[] high,int kind,long address,boolean signed,int byteOrder){
        if(mode==0)return held;
        int direction=compare(current,held,kind,address,signed,byteOrder);
        if(mode==1)return direction<=0?current:held;
        if(mode==2)return direction>=0?current:held;
        if(low==null||high==null||compare(low,high,kind,address,signed,byteOrder)>0)throw new IllegalArgumentException("Invalid freeze range.");
        if(compare(current,low,kind,address,signed,byteOrder)<0)return low;
        if(compare(current,high,kind,address,signed,byteOrder)>0)return high;
        return current;
    }
}
