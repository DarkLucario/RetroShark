package com.retroshark.app;
import android.content.Context;
import android.graphics.*;
import android.view.*;
import android.widget.Button;
import java.util.Locale;

/** A single, unwrapped 16-byte line; header and data share the same geometry. Typed formats draw one cell per value. */
final class MemoryRowButton extends Button {
 static final int ADDRESS_COLUMN_DP=104,COLUMN_GAP_DP=4,SIDE_INSET_DP=8;
 static final int UNREADABLE=0xff7a7a7a;
 interface Cursor { void select(int byteIndex); }
 interface VerticalStep { void step(int delta); }
 interface RightTarget { View find(View from); }
 private final Paint ink=new Paint(3);
 private static final int SEARCH_HIGHLIGHT=0x557cc4ff;
 private static final String[] HEX_BYTE=new String[256];
 static{char[] digits="0123456789ABCDEF".toCharArray();for(int i=0;i<HEX_BYTE.length;i++)HEX_BYTE[i]=new String(new char[]{digits[i>>>4],digits[i&15]});}
 private byte[] bytes;
 private boolean[] valid;
 private boolean[] highlights;
 private byte[] pointers;
 private int start;
 private boolean decimal, ascii, signed=true; private int byteOrder;
 private int format=MemoryView.BYTES;
 private long base;
 private int cursor;
 private final Cursor select;
 private java.util.function.LongConsumer addressSelection;
 private View addressControl,nextAddressControl,rightControl;
 private VerticalStep verticalStep;
 private RightTarget rightTarget;
 private Runnable rightEdgeWrap;
 static final class Geometry {
  final float cell, gap;
  Geometry(float width,boolean ascii) { cell=width/17.8f;gap=cell*.45f; }
  float center(int i) { return gap/2+cell*(i+.5f)+gap*(i/4); }
  int column(float x) { int best=0;for(int i=1;i<16;i++)if(Math.abs(x-center(i))<Math.abs(x-center(best)))best=i;return best; }
 }
 static final class Header extends View {
  final Paint ink=new Paint(3);private boolean ascii;private int format=MemoryView.BYTES;
  private float cachedWidth=-1;private Geometry cachedGeometry;
  private Geometry geometry(int width){if(cachedGeometry==null||cachedWidth!=width){cachedWidth=width;cachedGeometry=new Geometry(width,ascii);}return cachedGeometry;}
  void setFormat(int value){format=value;describe();invalidate();}
  private void describe(){setContentDescription(format==MemoryView.BYTES?"Byte offsets 00 through 0F"+(ascii?", ASCII":""):MemoryView.FORMAT_NAMES[format]+" offsets");}
  Header(Context c){super(c);describe();}
  void setAscii(boolean enabled){ascii=enabled;describe();invalidate();}
  @Override protected void onDraw(Canvas canvas){Geometry g=geometry(getWidth());ink.setTypeface(Typeface.MONOSPACE);ink.setColor(UiStyle.WHITE);ink.setTextSize(Math.min(UiStyle.dp(getContext(),12),g.cell*.68f));float y=(getHeight()-ink.ascent()-ink.descent())/2;
   if(MemoryView.code(format)){String label="Bytes · Instruction";canvas.drawText(label,(getWidth()-ink.measureText(label))/2,y,ink);return;}
   int width=MemoryView.FORMAT_WIDTHS[format];
   for(int i=0;i<16;i+=width){String label=String.format(Locale.ROOT,"%02X",i);float x=(g.center(i)+g.center(i+width-1))/2;canvas.drawText(label,x-ink.measureText(label)/2,y,ink);}}
 }
 MemoryRowButton(Context c,byte[] data,int start,boolean decimal,boolean ascii,int cursor,Cursor select){super(c);this.bytes=data.clone();this.start=start;this.decimal=decimal;this.ascii=ascii;this.cursor=cursor;this.select=select;UiStyle.styleButton(c,this);setOnFocusChangeListener((v,on)->{setBackground(UiStyle.rounded(c,UiStyle.TOOLBAR));setTextColor(UiStyle.WHITE);if(on){this.cursor=snap(Math.min(bytes.length-1,start+(this.cursor&15)));notifySelection();}invalidate();});setPadding(0,0,0,0);setText("");setMinWidth(0);setMinimumWidth(0);setMinHeight(0);setMinimumHeight(0);}
 /** Typed/hole/pointer decoration. valid and pointers may be null (all readable, no pointer colors). */
 void setView(int format,boolean[] valid,byte[] pointers,long base,boolean signed,int byteOrder){this.format=MemoryView.code(format)?MemoryView.BYTES:format;this.valid=valid==null?null:valid.clone();this.pointers=pointers==null?null:pointers.clone();this.base=base;this.signed=signed;this.byteOrder=byteOrder;cursor=snap(cursor);invalidate();}
 private long previewAddress=-1;private int previewWidth;private String previewLabel;
 /** Shows a pending inline-edit value inside the highlighted cell; null clears it. */
 void setPreview(long address,int width,String label){if(label==null){if(previewLabel==null)return;previewLabel=null;previewAddress=-1;}else{previewAddress=address;previewWidth=Math.max(1,width);previewLabel=label;}invalidate();}
 void setHighlights(boolean[] hits){if(java.util.Arrays.equals(this.highlights,hits))return;this.highlights=hits==null?null:hits.clone();invalidate();}
 void bind(byte[] data,int start,boolean[] valid,byte[] pointers,boolean[] hits,int format,long base,boolean decimal,boolean ascii,boolean signed,int byteOrder,int cursor){
  this.bytes=data==null?new byte[0]:data;this.start=start;this.valid=valid;
  this.pointers=pointers;this.highlights=hits;
  this.format=MemoryView.code(format)?MemoryView.BYTES:format;this.base=base;this.decimal=decimal;
  this.ascii=ascii;this.signed=signed;this.byteOrder=byteOrder;this.cursor=snap(cursor);invalidate();
 }
 private boolean highlighted(int index,int w){if(highlights==null)return false;int end=Math.min(highlights.length,index+w);for(int k=index;k<end;k++)if(highlights[k])return true;return false;}
 private int width(){return MemoryView.FORMAT_WIDTHS[format];}
 private int snap(int index){int w=width();if(index<start||index>=start+16)return index;return start+((index-start)/w)*w;}
 private int last(){int w=width();return Math.max(start,Math.min(bytes.length-w,start+16-w));}
 void setAddressControl(View address){addressControl=address;}
 void setNextAddressControl(View address){nextAddressControl=address;}
 void setRightControl(View right){rightControl=right;}
 void setRightTarget(RightTarget target){rightTarget=target;}
 void setRightEdgeWrap(Runnable wrap){rightEdgeWrap=wrap;}
 void setVerticalStep(VerticalStep step){verticalStep=step;}
 void setAddressSelection(java.util.function.LongConsumer listener){addressSelection=listener;}
 long selectedAddress(){return base+Math.max(start,Math.min(last(),cursor));}
 void setAddressCursor(long address){setCursor((int)(address-base));}
 private void notifySelection(){if(addressSelection==null)select.select(cursor);else addressSelection.accept(base+cursor);}
 void focusFirstByte(){cursor=start;notifySelection();setFocusableInTouchMode(true);requestFocus();invalidate();}
 void setCursor(int index){cursor=snap(index);invalidate();}
 int getCursor(){return cursor;}
 void focusLastByte(){cursor=last();notifySelection();setFocusableInTouchMode(true);requestFocus();invalidate();}
 void setAscii(boolean enabled){ascii=enabled;invalidate();}
 void update(byte[] data,boolean decimal,int cursor){if(data==null||this.decimal==decimal&&this.cursor==cursor&&java.util.Arrays.equals(bytes,data))return;bytes=data.clone();this.decimal=decimal;this.cursor=snap(cursor);invalidate();}
 void update(byte[] data,boolean[] valid,byte[] pointers,boolean decimal,int cursor){if(data==null)return;boolean same=this.decimal==decimal&&this.cursor==cursor&&java.util.Arrays.equals(bytes,data)&&java.util.Arrays.equals(this.valid,valid)&&java.util.Arrays.equals(this.pointers,pointers);if(same)return;bytes=data.clone();this.valid=valid==null?null:valid.clone();this.pointers=pointers==null?null:pointers.clone();this.decimal=decimal;this.cursor=snap(cursor);invalidate();}
 private int color(int index,boolean active){if(active)return UiStyle.BLACK;if(!MemoryView.allValid(valid,index,1))return UNREADABLE;int kind=pointers==null||index>=pointers.length?0:pointers[index];return MemoryView.POINTER_COLORS[kind];}
 private float cachedWidth=-1;private Geometry cachedGeometry;
 private Geometry geometry(int width){if(cachedGeometry==null||cachedWidth!=width){cachedWidth=width;cachedGeometry=new Geometry(width,ascii);}return cachedGeometry;}
 @Override protected void onDraw(Canvas canvas){super.onDraw(canvas);int n=Math.min(16,bytes.length-start);if(n<=0)return;Geometry g=geometry(getWidth());ink.setTypeface(Typeface.MONOSPACE);float size=Math.min(UiStyle.dp(getContext(),14),g.cell*(decimal&&!ascii?.49f:.68f));
  int w=width();
  for(int i=0;i+w<=n;i+=w){int index=start+i;boolean active=hasFocus()&&cursor==index;float left=g.center(i)-g.cell/2,right=g.center(i+w-1)+g.cell/2;
   if(active){ink.setColor(UiStyle.SELECTED);float inset=UiStyle.dp(getContext(),2);canvas.drawRoundRect(left+inset,inset,right-inset,getHeight()-inset,UiStyle.dp(getContext(),5),UiStyle.dp(getContext(),5),ink);}
   else if(highlighted(index,w)){ink.setColor(SEARCH_HIGHLIGHT);float inset=UiStyle.dp(getContext(),2);canvas.drawRoundRect(left+inset,inset,right-inset,getHeight()-inset,UiStyle.dp(getContext(),5),UiStyle.dp(getContext(),5),ink);}
   String label;if(format==MemoryView.BYTES){int value=bytes[index]&255;label=!MemoryView.allValid(valid,index,1)?(ascii?"?":"??"):ascii?Character.toString(value>=32&&value<=126?(char)value:'.'):decimal?Integer.toString(value):HEX_BYTE[value];}
   else label=MemoryView.cell(bytes,valid,index,format,base+index,signed,byteOrder);
   boolean previewing=previewLabel!=null&&base+index==previewAddress;if(previewing){label=previewLabel;ink.setColor(active?UiStyle.BLACK:UiStyle.WHITE);ink.setStrokeWidth(UiStyle.dp(getContext(),2));float u=getHeight()-UiStyle.dp(getContext(),5);canvas.drawLine(left+UiStyle.dp(getContext(),6),u,right-UiStyle.dp(getContext(),6),u,ink);}
   ink.setTextSize(size);float room=right-left-UiStyle.dp(getContext(),3);float measured=ink.measureText(label);if(measured>room&&measured>0)ink.setTextSize(Math.max(UiStyle.dp(getContext(),7),size*room/measured));
   ink.setColor(color(index,active));float y=(getHeight()-ink.ascent()-ink.descent())/2;canvas.drawText(label,(left+right)/2-ink.measureText(label)/2,y,ink);
   if(i>0&&i%4==0){float x=(g.center(i-1)+g.center(i))/2;ink.setColor(UiStyle.DIVIDER);ink.setStrokeWidth(UiStyle.dp(getContext(),2));canvas.drawLine(x,UiStyle.dp(getContext(),6),x,getHeight()-UiStyle.dp(getContext(),6),ink);}
  }
 }
 private View resolveRightTarget(){
  if(nextAddressControl!=null)return nextAddressControl;
  if(rightTarget!=null){View t=rightTarget.find(this);if(t!=null)return t;}
  return rightControl;
 }
 @Override public View focusSearch(int direction){
  if(direction==View.FOCUS_RIGHT){if(cursor<last()||rightEdgeWrap!=null)return this;View t=resolveRightTarget();if(t!=null)return t;}
  if(direction==View.FOCUS_LEFT){if(cursor>start)return this;if(addressControl!=null)return addressControl;}
  return super.focusSearch(direction);
 }
 @Override public boolean onKeyUp(int code,KeyEvent event){if(code==KeyEvent.KEYCODE_DPAD_LEFT||code==KeyEvent.KEYCODE_DPAD_RIGHT||((code==KeyEvent.KEYCODE_DPAD_UP||code==KeyEvent.KEYCODE_DPAD_DOWN)&&verticalStep!=null))return true;return super.onKeyUp(code,event);}
 @Override public boolean onKeyDown(int code,KeyEvent event){
  if((code==KeyEvent.KEYCODE_DPAD_UP||code==KeyEvent.KEYCODE_DPAD_DOWN)&&verticalStep!=null){verticalStep.step(code==KeyEvent.KEYCODE_DPAD_UP?-1:1);return true;}
  if(code==KeyEvent.KEYCODE_DPAD_RIGHT&&cursor>=last()){
   if(rightEdgeWrap!=null){rightEdgeWrap.run();return true;}
   View target=resolveRightTarget();
   if(target!=null){target.setFocusableInTouchMode(true);if(target.requestFocus())return true;}
  }
  if(code==KeyEvent.KEYCODE_DPAD_LEFT&&cursor<=start&&addressControl!=null){addressControl.setFocusableInTouchMode(true);if(addressControl.requestFocus())return true;}
  if(code==KeyEvent.KEYCODE_DPAD_LEFT||code==KeyEvent.KEYCODE_DPAD_RIGHT){cursor=Math.max(start,Math.min(last(),cursor+(code==KeyEvent.KEYCODE_DPAD_LEFT?-width():width())));notifySelection();invalidate();return true;}
  return super.onKeyDown(code,event);
 }
 @Override public boolean onTouchEvent(MotionEvent e){if(e.getActionMasked()==MotionEvent.ACTION_DOWN&&bytes.length>0){cursor=snap(Math.max(0,Math.min(bytes.length-1,start+geometry(Math.max(1,getWidth())).column(e.getX()))));notifySelection();}return super.onTouchEvent(e);}
}
