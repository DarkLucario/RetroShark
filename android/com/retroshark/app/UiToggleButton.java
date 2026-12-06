package com.retroshark.app;

import android.content.Context;
import android.graphics.Canvas;
import android.widget.ToggleButton;

/** A labeled toggle using the same selection and focus colors as the other buttons.
 *  In icon mode ({@link #icons}) the state is shown by the mark only, so focus keeps its own highlight. */
final class UiToggleButton extends ToggleButton {
    private String iconOff,iconOn;
    private UiIcons markOff,markOn;
    UiToggleButton(Context context,String off,String on,boolean checked){
        super(context);
        UiStyle.styleButton(context,this);
        setTextOff(off);
        setTextOn(on);
        setChecked(checked);
        setText(checked?on:off);
        setMinHeight(UiStyle.dp(context,36));
        setMinimumHeight(UiStyle.dp(context,36));
    }

    /** Icon toggle: checkbox, pin and similar marks that change shape instead of filling the button. */
    static UiToggleButton icon(Context context,String off,String on,boolean checked,String description){
        UiToggleButton b=new UiToggleButton(context,"","",false);
        b.iconOff=off;b.iconOn=on;b.markOff=new UiIcons(off);b.markOn=new UiIcons(on);b.setText("");b.setPadding(0,0,0,0);b.setMinWidth(0);b.setMinimumWidth(0);
        b.setContentDescription(description);b.setTooltipText(description);
        b.setChecked(checked);
        b.setOnFocusChangeListener((v,focused)->b.paintFocus());
        return b;
    }

    boolean iconMode(){return iconOff!=null;}

    /** Background follows focus only; the icon shows the checked state. */
    void paintFocus(){
        setSelected(false);
        setBackground(UiStyle.rounded(getContext(),hasFocus()?UiStyle.SELECTED:UiStyle.TOOLBAR));
        invalidate();
    }

    @Override public void setChecked(boolean checked){
        super.setChecked(checked);
        if(iconOff!=null){setText("");paintFocus();}
        else UiStyle.select(this,checked);
    }

    @Override protected void onDraw(Canvas canvas){
        super.onDraw(canvas);
        if(iconOff==null)return;
        int size=UiStyle.dp(getContext(),22);
        UiIcons mark=isChecked()?markOn:markOff;
        if(mark==null)return;
        mark.setState(getDrawableState());
        mark.setBounds((getWidth()-size)/2,(getHeight()-size)/2,(getWidth()+size)/2,(getHeight()+size)/2);
        mark.draw(canvas);
    }
}
