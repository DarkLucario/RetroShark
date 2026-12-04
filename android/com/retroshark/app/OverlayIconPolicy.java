package com.retroshark.app;
final class OverlayIconPolicy {
 static int size(int value){return Math.max(32,Math.min(72,value));}
 static int opacity(int value){return Math.max(10,Math.min(100,value));}
 static int timeout(int seconds){return seconds<=0?0:Math.min(300,seconds);}
 static int dockX(int width,int size,boolean right){return right?Math.max(0,width-size):0;}
 static int dockY(int height,int size,int y){return Math.max(0,Math.min(y,Math.max(0,height-size)));}
}
