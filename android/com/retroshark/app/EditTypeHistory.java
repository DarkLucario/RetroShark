package com.retroshark.app;
/** Last successful explicit edit type, bounded per running-process identity. */
final class EditTypeHistory {
 private String encoded;
 EditTypeHistory(String encoded){this.encoded=NativeLogic.editTypeHistoryRememberAll(encoded,new long[0]);}
 void rememberAll(long[] pairs){encoded=NativeLogic.editTypeHistoryRememberAll(encoded,pairs);}

 static final class Choices {
     private long[] rows=new long[32];
     private int used;
     void add(long address,int[] available,int fallback) {
         int end=Math.addExact(Math.addExact(used,3),available.length);
         if(end>rows.length) rows=java.util.Arrays.copyOf(rows,Math.max(end,rows.length*2));
         rows[used++]=address;
         rows[used++]=fallback;
         rows[used++]=available.length;
         for(int kind:available) rows[used++]=kind;
     }
 }
 long[] chooseAll(Choices batch) {
     return NativeLogic.editTypeHistoryChooseAll(encoded,java.util.Arrays.copyOf(batch.rows,batch.used));
 }
 void remember(long address,int kind){encoded=NativeLogic.editTypeHistoryRemember(encoded,address,kind);}
 int choose(long address,int[] available,int fallback){return NativeLogic.editTypeHistoryChoose(encoded,address,available,fallback);}
 String encode(){return encoded;}
}
