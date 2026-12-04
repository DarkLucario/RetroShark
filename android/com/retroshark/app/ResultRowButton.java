package com.retroshark.app;
import android.content.Context;
import android.graphics.*;
import android.text.TextUtils;
import android.view.Gravity;
import android.widget.Button;
/** One focus target with stable address, value and data type columns. */
final class ResultRowButton extends Button {
    /** Text inset inside each column: the same 12 dp a cheat name has inside its button. */
    static final int INSET_DP=12;
    static final int SAVED_NAME_COLUMN_DP=150,SAVED_ADDRESS_COLUMN_DP=120,SAVED_TYPE_COLUMN_DP=64;
    private final String address;private String name;private boolean separateNameAddress;private final int[] kinds;private String[] values;private int displayIndex;
    private int nameWidth,addressWidth,typeWidth;
    private static final String[] INITIALS={"B","W","D","Q","F","E","X"};
    private static final int[] COLORS={0xffe6a0eb,0xff8cf5b3,0xffabe4ed,0xff679cf3,0xfff2aaaa,0xffeeee9b,0xffaaa7ff};
    private final Paint ink=new Paint(Paint.ANTI_ALIAS_FLAG);
    ResultRowButton(Context context,String address,String[] values,int[] kinds){
        super(context);this.address=address;this.kinds=kinds.clone();UiStyle.styleButton(context,this);setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);setPadding(0,0,0,0);setMinWidth(0);setMinimumWidth(0);updateValues(values);
    }
    void setName(String name){this.name=name;refreshDescription();invalidate();}
    void setSeparateNameAddress(boolean enabled){separateNameAddress=enabled;refreshDescription();invalidate();}
    void setColumns(int nameWidth,int addressWidth,int typeWidth){
        this.nameWidth=nameWidth;this.addressWidth=addressWidth;this.typeWidth=typeWidth;
        invalidate();
    }
    private void refreshDescription(){StringBuilder label=new StringBuilder();if(name!=null)label.append(name).append(", ");label.append(address);if(values!=null)for(int i=0;i<values.length;i++)label.append(", ").append(INITIALS[kinds[i]]).append(": ").append(values[i]);setContentDescription(label.toString());}
    void preferKind(int kind){displayIndex=0;for(int i=0;i<kinds.length;i++)if(kinds[i]==kind){displayIndex=i;break;}invalidate();}
    void updateValues(String[] values){if(java.util.Arrays.equals(this.values,values))return;this.values=values.clone();refreshDescription();invalidate();}
    @Override protected void onDraw(Canvas canvas){
        super.onDraw(canvas);ink.setTextSize(getTextSize());ink.setTypeface(getTypeface());float gap=UiStyle.dp(getContext(),4),baseline=(getHeight()-ink.ascent()-ink.descent())/2;
        float valueX,kindX,valueWidth;ink.setColor(getCurrentTextColor());
        if(separateNameAddress){
            float nameWidth=this.nameWidth>0?this.nameWidth:UiStyle.dp(getContext(),SAVED_NAME_COLUMN_DP);
            float addressWidth=this.addressWidth>0?this.addressWidth:UiStyle.dp(getContext(),SAVED_ADDRESS_COLUMN_DP),left=UiStyle.dp(getContext(),INSET_DP);
            int typeWidth=this.typeWidth>0?this.typeWidth:UiStyle.dp(getContext(),SAVED_TYPE_COLUMN_DP);
            valueX=nameWidth+addressWidth;kindX=Math.max(valueX,getWidth()-typeWidth);valueWidth=Math.max(0,kindX-valueX-gap);
            drawCentered(canvas,name==null?"":name,0,baseline,nameWidth,left);
            drawCentered(canvas,address,nameWidth,baseline,addressWidth,left);
        }else{
            float addressWidth=this.addressWidth>0?this.addressWidth:UiStyle.dp(getContext(),140);
            int typeWidth=this.typeWidth>0?this.typeWidth:UiStyle.dp(getContext(),84);
            valueX=addressWidth;kindX=Math.max(valueX,getWidth()-typeWidth);valueWidth=Math.max(0,kindX-valueX);
            float inset=UiStyle.dp(getContext(),INSET_DP);if(name==null)drawCentered(canvas,address,0,baseline,addressWidth,inset);
            else {float original=ink.getTextSize();ink.setTextSize(Math.min(original,UiStyle.dp(getContext(),12)));drawCentered(canvas,address,0,getHeight()/2f-UiStyle.dp(getContext(),2),addressWidth,inset);ink.setTextSize(UiStyle.dp(getContext(),10));drawCentered(canvas,name,0,getHeight()/2f+UiStyle.dp(getContext(),12),addressWidth,inset);ink.setTextSize(original);}
        }
        // Each column's text is centred in the same span its title is centred over (title row uses identical widths).
        drawCentered(canvas,values.length==0?"":values[Math.min(displayIndex,values.length-1)],valueX,baseline,separateNameAddress?Math.max(0,kindX-valueX):valueWidth,UiStyle.dp(getContext(),INSET_DP));
        float typeSize=Math.min(getTextSize(),UiStyle.dp(getContext(),kinds.length>4?11:14));ink.setTextSize(typeSize);float space=UiStyle.dp(getContext(),4),total=0;for(int kind:kinds)total+=ink.measureText(INITIALS[kind]);total+=space*Math.max(0,kinds.length-1);
        if(total>getWidth()-kindX&&total>0){
            float scale=Math.max(.35f,(getWidth()-kindX)/total);
            space*=scale;total*=scale;ink.setTextSize(typeSize*scale);
        }
        float x=kindX+(getWidth()-kindX-total)/2f,y=(getHeight()-ink.ascent()-ink.descent())/2f;for(int kind:kinds){String initial=INITIALS[kind];ink.setColor(COLORS[kind]);canvas.drawText(initial,x,y,ink);x+=ink.measureText(initial)+space;}
    }
    private void drawCentered(Canvas canvas,String text,float left,float y,float width,float inset){
        float room=width-2*inset;if(room<=0)return;android.text.TextPaint p=new android.text.TextPaint(ink);String shown=TextUtils.ellipsize(text,p,room,TextUtils.TruncateAt.END).toString();
        canvas.drawText(shown,left+(width-ink.measureText(shown))/2f,y,ink);
    }
    private void drawText(Canvas canvas,String text,float x,float y,float width){if(width<=0)return;android.text.TextPaint p=new android.text.TextPaint(ink);canvas.drawText(TextUtils.ellipsize(text,p,width,TextUtils.TruncateAt.END).toString(),x,y,ink);}
}
