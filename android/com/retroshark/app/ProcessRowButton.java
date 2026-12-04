package com.retroshark.app;
import android.content.Context;
import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.text.TextPaint;
import android.text.TextUtils;
import android.view.Gravity;
import android.widget.Button;
/** Icon, divider and process information share one button and one focus highlight. */
final class ProcessRowButton extends Button {
 private final Drawable icon;private final String topLine,bottomLine;
 private final Paint ink=new Paint(Paint.ANTI_ALIAS_FLAG);
 private final TextPaint textInk=new TextPaint(Paint.ANTI_ALIAS_FLAG);
 ProcessRowButton(Context c,Drawable icon,String label){this(c,icon,label,"",label);}
 ProcessRowButton(Context c,Drawable icon,String topLine,String bottomLine,String description){
  super(c);this.icon=icon;this.topLine=topLine==null?"":topLine;this.bottomLine=bottomLine==null?"":bottomLine;
  UiStyle.styleButton(c,this);setText("");setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);
  setPadding(0,0,0,0);setContentDescription(description);
 }
 @Override protected void onDraw(Canvas canvas){
  super.onDraw(canvas);
  Context c=getContext();
  float side=UiStyle.dp(c,70);
  if(icon!=null){
   float limit=UiStyle.dp(c,40);float w=Math.max(1,icon.getIntrinsicWidth()),h=Math.max(1,icon.getIntrinsicHeight()),scale=Math.min(limit/w,limit/h);w*=scale;h*=scale;
   Rect old=new Rect(icon.getBounds());int left=Math.round((side-w)/2),top=Math.round((getHeight()-h)/2);icon.setBounds(left,top,Math.round(left+w),Math.round(top+h));icon.draw(canvas);icon.setBounds(old);
   ink.setColor(hasFocus()||isSelected()?0xff888888:UiStyle.DIVIDER);ink.setStrokeWidth(UiStyle.dp(c,1));canvas.drawLine(side,UiStyle.dp(c,8),side,getHeight()-UiStyle.dp(c,8),ink);
  }
  float x=(icon==null?0:side)+UiStyle.dp(c,8);
  float maxW=Math.max(0,getWidth()-x-UiStyle.dp(c,8));
  boolean active=hasFocus()||isSelected();
  textInk.setTypeface(Typeface.DEFAULT);
  textInk.setTextSize(UiStyle.dp(c,13));
  textInk.setColor(getCurrentTextColor());
  String top=TextUtils.ellipsize(topLine,textInk,maxW,TextUtils.TruncateAt.END).toString();
  if(bottomLine.isEmpty()){
   float y=(getHeight()-textInk.ascent()-textInk.descent())/2f;
   canvas.drawText(top,x,y,textInk);
  }else{
   float yTop=getHeight()/2f-UiStyle.dp(c,3);
   canvas.drawText(top,x,yTop,textInk);
   textInk.setTextSize(UiStyle.dp(c,11.5f));
   textInk.setColor(active?0xff333333:0xffbdbdbd);
   String bot=TextUtils.ellipsize(bottomLine,textInk,maxW,TextUtils.TruncateAt.END).toString();
   float yBot=getHeight()/2f+UiStyle.dp(c,14);
   canvas.drawText(bot,x,yBot,textInk);
  }
 }
}
