package com.retroshark.app;
import java.util.*;
/** Logical 96-DPI layout from UI-Grid-and-Keyboard-Layouts.txt: five key rows (the tool and suggestion rows were removed). */
final class KeyboardGrid {
 static final class Slot {final String key;final int row;final float column,span;Slot(String k,int r,float c,float w){key=k;row=r;column=c;span=w;}}
 final boolean full;final int units,width;final int height=234;final ArrayList<Slot> slots=new ArrayList<>();
 KeyboardGrid(boolean full){this.full=full;units=full?34:20;width=full?739:440;
  if(!full){uniform(0,new String[]{"1","2","3","4","5","6","7","8","9","0"});uniform(1,new String[]{"q","w","e","r","t","y","u","i","o","p"});uniform(2,new String[]{"a","s","d","f","g","h","j","k","l","'"});row(3,new String[]{"Shift","z","x","c","v","b","n","m","Backspace"},new int[]{0,2,4,6,8,10,12,14,16},new int[]{2,2,2,2,2,2,2,2,4});row(4,new String[]{"?123",",","Space",".","Enter"},new int[]{0,4,6,14,16},new int[]{4,2,8,2,4});}
  else{
   row(0,new String[]{"Esc","`","1","2","3","4","5","6","7","8","9","0","-","=","Backspace"},new int[]{0,2,4,6,8,10,12,14,16,18,20,22,24,26,28},new int[]{2,2,2,2,2,2,2,2,2,2,2,2,2,2,6});
   row(1,new String[]{"Tab","q","w","e","r","t","y","u","i","o","p","[","]","\\","Del"},new int[]{0,4,6,8,10,12,14,16,18,20,22,24,26,28,30},new int[]{4,2,2,2,2,2,2,2,2,2,2,2,2,2,4});
   row(2,new String[]{"Caps","a","s","d","f","g","h","j","k","l",";","'","Enter"},new int[]{0,4,6,8,10,12,14,16,18,20,22,24,26},new int[]{4,2,2,2,2,2,2,2,2,2,2,2,8});
   row(3,new String[]{"Shift","z","x","c","v","b","n","m",",",".","/","Shift","Up"},new int[]{0,6,8,10,12,14,16,18,20,22,24,26,30},new int[]{6,2,2,2,2,2,2,2,2,2,2,4,2});
   row(4,new String[]{"Ctrl","Win","Alt","Space","Alt","Ctrl","Left","Down","Right"},new int[]{0,3,6,10,18,22,28,30,32},new int[]{3,3,4,8,4,4,2,2,2});
  }
 }
 private int scale(int n){return Math.round(n*units/20f);}private void uniform(int row,String[] keys){for(int i=0;i<keys.length;i++)slots.add(new Slot(keys[i],row,i*2,2));}private void row(int r,String[] keys,int[] starts,int[] spans){for(int i=0;i<keys.length;i++)slots.add(new Slot(keys[i],r,starts[i],spans[i]));}
 float rowTop(int r){return 6+(height-12)*(r*19)/95f;}float rowHeight(int r){return (height-12)*19/95f;}
 int neighbor(int at,int dx,int dy,boolean[] available){Slot from=slots.get(at);if(dx!=0){for(int i=at+dx;i>=0&&i<slots.size()&&slots.get(i).row==from.row;i+=dx)if(available[i])return i;return -1;}for(int r=from.row+dy;r>=0&&r<5;r+=dy){int best=-1;float distance=Float.MAX_VALUE;for(int i=0;i<slots.size();i++){Slot s=slots.get(i);float d=Math.abs(s.column+s.span/2-from.column-from.span/2);if(s.row==r&&available[i]&&d<distance){best=i;distance=d;}}if(best>=0)return best;}return -1;}
}
