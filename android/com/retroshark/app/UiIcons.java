package com.retroshark.app;

import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.content.Context;
import android.widget.Button;

/** Small vector marks drawn consistently at the current Android density. */
final class UiIcons extends Drawable {
    static final String TARGET="target", SPEED="speed";
    static final String CHEATS="cheats", SEARCH="search", SAVE="save", MEMORY="memory", SETTINGS="settings", EYE="eye", MENU="menu", DELETE="delete", CLEAR="clear", LIST="list", GRID="grid", REFRESH="refresh", SCREEN_TOP="screen-top", SCREEN_BOTTOM="screen-bottom", REWIND="rewind", FAST_FORWARD="fast-forward";
    static final String CHECKBOX="checkbox", CHECKBOX_ON="checkbox-on", PIN="pin", PIN_ON="pin-on", POWER="power";
    static final String NEW_FILE="new-file", IMPORT="import", FOLDER="folder";
    private final String icon;
    private final Paint paint=new Paint(3);
    private int color=UiStyle.WHITE;
    UiIcons(String icon){this.icon=icon;}
    @Override public void draw(Canvas canvas){
        Rect b=getBounds();canvas.save();canvas.translate(b.left,b.top);canvas.scale(b.width()/24f,b.height()/24f);
        paint.setColor(color);paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(1.8f);paint.setStrokeCap(Paint.Cap.ROUND);paint.setStrokeJoin(Paint.Join.ROUND);
        if(TARGET.equals(icon)){canvas.drawCircle(12,12,9,paint);canvas.drawCircle(12,12,5,paint);paint.setStyle(Paint.Style.FILL);canvas.drawCircle(12,12,1.8f,paint);}
        else if(SPEED.equals(icon)||FAST_FORWARD.equals(icon)){paint.setStyle(Paint.Style.FILL);canvas.drawPath(path(new float[]{3,5,12,12,3,19}),paint);canvas.drawPath(path(new float[]{12,5,21,12,12,19}),paint);}
        else if(REWIND.equals(icon)){paint.setStyle(Paint.Style.FILL);canvas.drawPath(path(new float[]{21,5,12,12,21,19}),paint);canvas.drawPath(path(new float[]{12,5,3,12,12,19}),paint);}
        else if(SEARCH.equals(icon)){canvas.drawCircle(10,10,6,paint);canvas.drawLine(14.5f,14.5f,21,21,paint);}
        else if(SAVE.equals(icon)){canvas.drawRoundRect(4,3,20,21,1,1,paint);canvas.drawRect(8,3,16,9,paint);canvas.drawRect(8,14,16,21,paint);}
        else if(MEMORY.equals(icon)){canvas.drawRoundRect(6,6,18,18,1,1,paint);canvas.drawRect(9,9,15,15,paint);for(int i=8;i<=16;i+=4){canvas.drawLine(i,2,i,6,paint);canvas.drawLine(i,18,i,22,paint);canvas.drawLine(2,i,6,i,paint);canvas.drawLine(18,i,22,i,paint);}}
        else if(CHEATS.equals(icon)){for(int y=6;y<=18;y+=6){canvas.drawRect(3,y-1,5,y+1,paint);canvas.drawLine(9,y,21,y,paint);}}
        else if(MENU.equals(icon)){for(int y=6;y<=18;y+=6)canvas.drawLine(4,y,20,y,paint);}
        else if(DELETE.equals(icon)){canvas.drawLine(4,6,20,6,paint);canvas.drawLine(9,3,15,3,paint);canvas.drawPath(path(new float[]{6,6,7,21,17,21,18,6}),paint);canvas.drawLine(10,10,10,17,paint);canvas.drawLine(14,10,14,17,paint);}
        else if(EYE.equals(icon)){Path p=new Path();p.moveTo(2,12);p.cubicTo(7,3,17,3,22,12);p.cubicTo(17,21,7,21,2,12);canvas.drawPath(p,paint);canvas.drawCircle(12,12,3,paint);}
        else if(LIST.equals(icon)){for(int y=5;y<=19;y+=7){canvas.drawRoundRect(3,y-2.5f,21,y+2.5f,1,1,paint);}}
        else if(GRID.equals(icon)){for(int x=3;x<=13;x+=10)for(int y=3;y<=13;y+=10)canvas.drawRoundRect(x,y,x+8,y+8,1,1,paint);}
        else if(REFRESH.equals(icon)){canvas.drawArc(4,4,20,20,-60,290,false,paint);paint.setStyle(Paint.Style.FILL);canvas.drawPath(path(new float[]{16.5f,2.5f,21.5f,6.8f,15.2f,8.6f}),paint);}
        else if(SCREEN_TOP.equals(icon)||SCREEN_BOTTOM.equals(icon)){boolean top=SCREEN_TOP.equals(icon);canvas.drawRoundRect(5,2,19,11,1.5f,1.5f,paint);canvas.drawRoundRect(5,13,19,22,1.5f,1.5f,paint);paint.setStyle(Paint.Style.FILL);if(top)canvas.drawRoundRect(6.5f,3.5f,17.5f,9.5f,1,1,paint);else canvas.drawRoundRect(6.5f,14.5f,17.5f,20.5f,1,1,paint);}
        else if(CHECKBOX.equals(icon)||CHECKBOX_ON.equals(icon)){canvas.drawRoundRect(4,4,20,20,3,3,paint);if(CHECKBOX_ON.equals(icon)){paint.setStrokeWidth(2.4f);canvas.drawPath(path(new float[]{7.5f,12.5f,10.5f,15.5f,16.5f,8.5f}),paint);}}
        else if(PIN.equals(icon)||PIN_ON.equals(icon)){Path body=path(new float[]{9,5,15,5,15.5f,11,18,13.5f,6,13.5f,8.5f,11});body.close();if(PIN_ON.equals(icon)){paint.setStyle(Paint.Style.FILL_AND_STROKE);}canvas.drawPath(body,paint);canvas.drawLine(7.5f,3.5f,16.5f,3.5f,paint);paint.setStyle(Paint.Style.STROKE);canvas.drawLine(12,13.5f,12,21,paint);}
        else if(POWER.equals(icon)){canvas.drawArc(5,5,19,19,-60,300,false,paint);canvas.drawLine(12,3,12,11,paint);}
        else if(NEW_FILE.equals(icon)){Path page=path(new float[]{14,2,5,2,5,22,19,22,19,7,14,2,14,7,19,7});canvas.drawPath(page,paint);canvas.drawLine(12,11,12,18,paint);canvas.drawLine(8.5f,14.5f,15.5f,14.5f,paint);}
        else if(IMPORT.equals(icon)){canvas.drawLine(12,3,12,15,paint);canvas.drawPath(path(new float[]{7,10,12,15,17,10}),paint);canvas.drawPath(path(new float[]{3,14,3,21,21,21,21,14}),paint);}
        else if(FOLDER.equals(icon)){Path f=path(new float[]{2,6,2,20,22,20,22,8,11,8,9,5,3,5});f.close();canvas.drawPath(f,paint);}
        else if(CLEAR.equals(icon)){canvas.drawLine(6,6,18,18,paint);canvas.drawLine(18,6,6,18,paint);}
        else {canvas.drawCircle(12,12,6,paint);canvas.drawCircle(12,12,2,paint);for(int i=0;i<8;i++){canvas.save();canvas.rotate(i*45,12,12);canvas.drawLine(12,2,12,6,paint);canvas.restore();}}
        canvas.restore();
    }
    private Path path(float[] xy){Path p=new Path();p.moveTo(xy[0],xy[1]);for(int i=2;i<xy.length;i+=2)p.lineTo(xy[i],xy[i+1]);return p;}
    @Override public void setAlpha(int a){paint.setAlpha(a);}
    @Override public void setColorFilter(ColorFilter f){paint.setColorFilter(f);}
    @Override public int getOpacity(){return PixelFormat.TRANSLUCENT;}
    @Override public boolean isStateful(){return true;}
    @Override protected boolean onStateChange(int[] states){boolean active=false;for(int s:states)if(s==android.R.attr.state_selected||s==android.R.attr.state_focused)active=true;color=active?UiStyle.BLACK:UiStyle.WHITE;invalidateSelf();return true;}
    /** View tag key holding the icon drawn by {@link #button}; {@link #setIcon} swaps it. */
    static final int R_ICON=0x7f0b0101;
    static void setIcon(Button button,String icon,String description){button.setTag(R_ICON,new UiIcons(icon));button.setContentDescription(description);button.setTooltipText(description);button.invalidate();}
    static Button button(Context context,String icon,String description,Runnable action){
        Button b=new Button(context){
            @Override protected void onDraw(Canvas canvas){
                super.onDraw(canvas);int size=UiStyle.dp(context,23);Object tag=getTag(R_ICON);UiIcons mark=tag instanceof UiIcons?(UiIcons)tag:new UiIcons(icon);if(tag==null)setTag(R_ICON,mark);
                mark.setState(getDrawableState());mark.setBounds((getWidth()-size)/2,(getHeight()-size)/2,(getWidth()+size)/2,(getHeight()+size)/2);mark.draw(canvas);
            }
        };
        UiStyle.styleButton(context,b);b.setText("");b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(0);b.setMinimumHeight(0);
        b.setPadding(0,0,0,0);b.setContentDescription(description);b.setTooltipText(description);
        b.setOnClickListener(v->action.run());return b;
    }
}
