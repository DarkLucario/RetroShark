package com.retroshark.app;
import java.math.BigInteger;import java.util.Locale;
/** Decimal and hexadecimal representations of fixed-width integer maxima. */
final class IntegerLimitsJava {
 static byte[] memoryBytes(String[] row,boolean signed){int width=Integer.parseInt(row[1])/8;BigInteger value=new BigInteger(row[signed?2:4]);byte[] bytes=new byte[width];for(int i=0;i<width;i++)bytes[i]=value.shiftRight(8*i).byteValue();return bytes;}
 static String[][] rows(){String[] names={"Byte","Word","Dword","Qword"};String[][] rows=new String[4][];for(int i=0;i<4;i++){int bits=8<<i;BigInteger signed=BigInteger.ONE.shiftLeft(bits-1).subtract(BigInteger.ONE),unsigned=BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);rows[i]=new String[]{names[i],Integer.toString(bits),signed.toString(),"0x"+signed.toString(16).toUpperCase(Locale.ROOT),unsigned.toString(),"0x"+unsigned.toString(16).toUpperCase(Locale.ROOT)};}return rows;}
}
