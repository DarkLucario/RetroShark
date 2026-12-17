package com.retroshark.app;

import android.app.*;
import android.content.*;
import android.graphics.PixelFormat;
import android.graphics.drawable.GradientDrawable;
import android.hardware.display.DisplayManager;
import android.os.*;
import android.view.*;
import android.widget.*;
import android.animation.ValueAnimator;

/** A real overlay surface: it never brings an Activity in front of the emulator. */
abstract class WorkspaceWindow extends android.view.ContextThemeWrapper {
    final LiveOverlayService service;
    private final Intent target;
    private final Handler ui=new Handler(Looper.getMainLooper());
    private final ControllerScroller stickScroll=new ControllerScroller((viewport,direction)->onControllerScrollEdge(viewport,direction));
    private WindowManager windows;
    private final DisplayManager displayManager;
    private final Runnable refreshDisplayLayout=()->refreshDisplayLayout();
    private final DisplayManager.DisplayListener displayListener=new DisplayManager.DisplayListener(){
        @Override public void onDisplayAdded(int id){}
        @Override public void onDisplayRemoved(int id){}
        @Override public void onDisplayChanged(int id){
            if(id!=target.getIntExtra(LiveOverlayService.DISPLAY_ID,Display.DEFAULT_DISPLAY))return;
            // The display event can arrive before the window context receives its new bounds.
            ui.removeCallbacks(refreshDisplayLayout);
            ui.postDelayed(refreshDisplayLayout,150);
        }
    };
    private View surface,lastFocusedControl;
    private ImageButton bubble;
    private Button bubbleSlow,bubbleFast,bubbleSpeed;
    private WindowManager.LayoutParams layout,bubbleLayout;
    private boolean visible,disposed,transition,focused;
    private int dialogDepth;private boolean dispatchingMapped;
    private final java.util.ArrayList<AlertDialog> dialogs=new java.util.ArrayList<>();
    private int dockX,dockY;
    final int toolbarButtonSize(){return Math.max(dp(30),Math.min(LiveWorkspace.STRIP_DP_PX(this)-dp(8),(screenHeight()-dp(12))/8-dp(6)));}
    private int bubbleSize(){int saved=getSharedPreferences("floating-icon",0).getInt("size",0);return saved<=0?toolbarButtonSize():dp(OverlayIconPolicy.size(saved));}
    private final Runnable hideIcon=()->{if(!visible&&dialogDepth==0&&!disposed)removeBubble();};
    private void scheduleIconHide(){ui.removeCallbacks(hideIcon);if(bubble==null||visible||dialogDepth>0)return;int seconds=OverlayIconPolicy.timeout(getSharedPreferences("floating-icon",0).getInt("hideSeconds",0));if(seconds>0)ui.postDelayed(hideIcon,seconds*1000L);}
    private boolean dockRight;
    private Context displayContext;
    WorkspaceWindow(LiveOverlayService service,Intent target){
        super(new MutableContextWrapper(windowContext(service,target.getIntExtra(LiveOverlayService.DISPLAY_ID,Display.DEFAULT_DISPLAY))),android.R.style.Theme_Material_NoActionBar);this.service=service;this.target=new Intent(target);
        selectDisplay(target.getIntExtra(LiveOverlayService.DISPLAY_ID,Display.DEFAULT_DISPLAY));
        displayManager=service.getSystemService(DisplayManager.class);
        displayManager.registerDisplayListener(displayListener,ui);
    }
    private static Context windowContext(LiveOverlayService service,int id){
        Display display=service.getSystemService(DisplayManager.class).getDisplay(id);
        if(display==null)display=service.getSystemService(DisplayManager.class).getDisplay(Display.DEFAULT_DISPLAY);
        return service.createDisplayContext(display).createWindowContext(WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,null);
    }
    private int dp(float n){return UiStyle.dp(this,n);}
    final Intent getIntent(){return target;}
    final void runOnUiThread(Runnable action){ui.post(action);}
    final boolean isFinishing(){return disposed;}
    final boolean isDestroyed(){return disposed;}
    final boolean hasWindowFocus(){return visible&&focused&&dialogDepth==0;}
    final boolean visible(){return visible;}
    final android.content.SharedPreferences getPreferences(int mode){return getSharedPreferences("WholeProcessActivity",mode);}
    @Override public void startActivity(Intent intent){super.startActivity(new Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));}
    void selectDisplay(int id){
        Display display=service.getSystemService(DisplayManager.class).getDisplay(id);
        if(display==null)display=service.getSystemService(DisplayManager.class).getDisplay(Display.DEFAULT_DISPLAY);
        target.putExtra(LiveOverlayService.DISPLAY_ID,display.getDisplayId());
        displayContext=service.createDisplayContext(display).createWindowContext(WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,null);
        ((MutableContextWrapper)getBaseContext()).setBaseContext(displayContext);
        windows=displayContext.getSystemService(WindowManager.class);
        android.content.SharedPreferences p=getSharedPreferences("live-dock-"+display.getDisplayId(),MODE_PRIVATE);
        dockRight=p.getBoolean("right",true);dockY=p.getInt("y",dp(9));
    }
    @Override public android.content.res.Resources getResources(){return displayContext==null?super.getResources():displayContext.getResources();}
    final int screenWidth(){return windows.getCurrentWindowMetrics().getBounds().width();}
    final int screenHeight(){return windows.getCurrentWindowMetrics().getBounds().height();}
    final LinearLayout overlayRoot(){
        LinearLayout view=new LinearLayout(this){
            @Override public boolean dispatchGenericMotionEvent(MotionEvent event){if(stickScroll.motion(this,event))return true;return super.dispatchGenericMotionEvent(event);}
            @Override public boolean dispatchKeyEvent(KeyEvent e){
                if(e.getAction()==KeyEvent.ACTION_DOWN)stickScroll.stop();if(service.handleControllerKey(e))return true;
                KeyEvent mapped=mapControllerEvent(e);int code=mapped.getKeyCode();
                if(code==0)return true;
                if(code==104){setWindowAlpha(e.getAction()==KeyEvent.ACTION_DOWN?.02f:1f);return true;}
                if(e.getAction()==KeyEvent.ACTION_DOWN&&WorkspaceWindow.this.onKeyDown(code,mapped))return true;
                if(e.getAction()==KeyEvent.ACTION_UP&&WorkspaceWindow.this.onKeyUp(code,mapped))return true;
                if(e.getAction()==KeyEvent.ACTION_UP&&(code==102||code==103||code>=131&&code<=139))return true;
                return super.dispatchKeyEvent(mapped);
            }
            @Override public void onWindowFocusChanged(boolean hasFocus){
                super.onWindowFocusChanged(hasFocus);focused=hasFocus;if(hasFocus)ui.post(()->restoreControllerFocus());
                else if(dialogDepth==0){View current=findFocus();if(current!=null&&current!=this)lastFocusedControl=current;}
                if(!hasFocus)ui.postDelayed(()->{
                    if(visible&&!focused&&!transition&&dialogDepth==0&&!disposed)hideWorkspace(true);
                },450);
            }
        };
        view.setOrientation(LinearLayout.VERTICAL);view.setDefaultFocusHighlightEnabled(false);view.setFocusableInTouchMode(true);return view;
    }
    static final String SOLID_TOOLBARS="solid-toolbars";
    /** Settings → System → See-through toolbars (default on): toolbars share the Window Opacity with the content. */
    static boolean seeThroughToolbars(Context context){return context.getSharedPreferences("live-workspace",0).getBoolean("seeThroughToolbars",true);}
    /** Window alpha: solid-toolbar surfaces stay opaque and fade only their centre panel. */
    protected float surfaceAlpha(){return surface!=null&&SOLID_TOOLBARS.equals(surface.getTag())?1f:getSharedPreferences("live-workspace",0).getInt("opacity",94)/100f;}
    private WindowManager.LayoutParams createOverlayLayout(int width,int height){
        boolean portrait=height>width;
        int flags=WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN|WindowManager.LayoutParams.FLAG_FULLSCREEN|WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL;
        if(portrait)flags|=WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS;
        WindowManager.LayoutParams lp=new WindowManager.LayoutParams(width,height,WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,flags,PixelFormat.TRANSLUCENT);
        lp.alpha=surfaceAlpha();lp.gravity=Gravity.TOP|Gravity.LEFT;lp.softInputMode=WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING;
        lp.layoutInDisplayCutoutMode=WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS;
        if(portrait)lp.setFitInsetsTypes(0);
        return lp;
    }
    final void setContentView(View view){
        boolean show=visible||surface==null;
        transition=true;if(surface!=null&&surface.getParent()!=null)windows.removeViewImmediate(surface);
        surface=view;
        layout=createOverlayLayout(screenWidth(),screenHeight());
        if(show)showWorkspace(false);
        ui.post(()->transition=false);
    }
    private void refreshDisplayLayout(){
        if(disposed||layout==null)return;
        if(layout.width==screenWidth()&&layout.height==screenHeight())return;
        stickScroll.stop();
        dismissWorkspaceDialogs();
        onDisplayMoved();
        if(!visible)refreshFloatingIcon();
    }
    final void showWorkspace(boolean animate){
        if(disposed||surface==null)return;

        transition=true;removeBubble();visible=true;
        if(surface.getParent()==null)windows.addView(surface,layout);
        surface.setAlpha(1);surface.setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);onResume();if(lastFocusedControl!=null&&isSurfaceChild(lastFocusedControl)&&lastFocusedControl.isEnabled()){lastFocusedControl.setFocusableInTouchMode(true);lastFocusedControl.requestFocus();}surface.post(()->restoreControllerFocus());
        ui.post(()->transition=false);
    }
    private void restoreControllerFocus(){
        if(!visible||disposed||surface==null||dialogDepth!=0)return;
        View current=surface.findFocus();if(current!=null&&current!=surface&&current.isShown()&&current.isEnabled()){current.setFocusableInTouchMode(true);current.requestFocus();return;}
        View next=lastFocusedControl;
        if(next==null||!isSurfaceChild(next)||!next.isShown()||!next.isEnabled())next=preferredControllerFocus();
        if(next==null||!isSurfaceChild(next)||!next.isShown()||!next.isEnabled()){
            java.util.ArrayList<View> candidates=new java.util.ArrayList<>();surface.addFocusables(candidates,View.FOCUS_FORWARD,View.FOCUSABLES_ALL);next=null;
            for(View candidate:candidates)if(candidate!=surface&&candidate instanceof Button&&candidate.isEnabled()){next=candidate;break;}
        }
        if(next!=null){next.setFocusableInTouchMode(true);next.requestFocus();}
    }
    protected View preferredControllerFocus(){return null;}
    private boolean isSurfaceChild(View view){for(android.view.ViewParent parent=view.getParent();parent instanceof View;parent=parent.getParent())if(parent==surface)return true;return false;}
    private int[] cachedBindings;
    private final SharedPreferences.OnSharedPreferenceChangeListener controllerMapListener=(p,k)->cachedBindings=null;
    private KeyEvent mapControllerEvent(KeyEvent event){
        if(dispatchingMapped)return event;
        int[] bindings=cachedBindings;
        if(bindings==null){
            bindings=ControllerMap.DEFAULTS.clone();android.content.SharedPreferences prefs=getSharedPreferences("controller-map",0);
            prefs.registerOnSharedPreferenceChangeListener(controllerMapListener);
            for(int i=0;i<bindings.length;i++)bindings[i]=prefs.getInt("key"+i,bindings[i]);
            cachedBindings=bindings;
        }
        int code=ControllerMap.translate(bindings,event.getKeyCode());
        return code==event.getKeyCode()?event:new KeyEvent(event.getDownTime(),event.getEventTime(),event.getAction(),code,event.getRepeatCount(),event.getMetaState(),event.getDeviceId(),event.getScanCode(),event.getFlags(),event.getSource());
    }
    final boolean dispatchMappedDialogKey(AlertDialog dialog,KeyEvent event){
        if(dispatchingMapped)return false;KeyEvent mapped=mapControllerEvent(event);if(mapped.getKeyCode()==event.getKeyCode())return false;
        dispatchingMapped=true;try{if(mapped.getKeyCode()!=0)dialog.getWindow().getDecorView().dispatchKeyEvent(mapped);}finally{dispatchingMapped=false;}return true;
    }
    final void hideWorkspace(boolean animate){
        if(disposed)return;
        stickScroll.stop();transition=true;if(surface!=null){View current=surface.findFocus();if(current!=null&&current!=surface)lastFocusedControl=current;}
        for(AlertDialog dialog:new java.util.ArrayList<>(dialogs))dialog.dismiss();
        if(visible){visible=false;onPause();onStop();}
        if(surface!=null&&surface.getParent()!=null)windows.removeViewImmediate(surface);
        showBubble();
        ui.post(()->{if(!disposed)checkpoint();});
        ui.post(()->transition=false);
    }
    private int dockX(boolean right){
        int strip=LiveWorkspace.STRIP_DP_PX(this),size=bubbleSize();
        int inset=Math.max(0,(strip-size)/2);
        return right?Math.max(0,screenWidth()-strip+inset):inset;
    }
    private int clampY(int y){int edge=dp(9);return Math.max(edge,Math.min(y,Math.max(edge,screenHeight()-edge-bubbleSize())));}
    private void showBubble(){
        if(bubble!=null)return;
        bubble=new ImageButton(displayContext);bubble.setImageResource(getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName()));
        int iconInset=dp(4);bubble.setPadding(iconInset,iconInset,iconInset,iconInset);bubble.setScaleType(ImageView.ScaleType.FIT_CENTER);
        bubble.setContentDescription("Open RetroShark");bubble.setDefaultFocusHighlightEnabled(false);bubble.setFocusable(true);
        updateDockShape();
        bubbleLayout=new WindowManager.LayoutParams(bubbleSize(),bubbleSize(),WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE|WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,PixelFormat.TRANSLUCENT);
        bubbleLayout.alpha=OverlayIconPolicy.opacity(getSharedPreferences("floating-icon",0).getInt("opacity",100))/100f;bubbleLayout.gravity=Gravity.TOP|Gravity.LEFT;bubbleLayout.x=dockX(dockRight);bubbleLayout.y=clampY(dockY);
        bubble.setOnClickListener(v->{if(bubbleSlow!=null){removeBubbleSpeedCluster();return;}if(!onBubbleTap())showWorkspace(false);});bubble.setOnLongClickListener(v->{ui.removeCallbacks(hideIcon);onFloatingControls();return true;});
        bubble.setOnTouchListener(new View.OnTouchListener(){
            float x,y;int sx,sy;boolean dragging,longed;final Runnable hold=()->{if(bubble!=null&&!dragging){longed=true;bubble.performLongClick();}};
            public boolean onTouch(View v,android.view.MotionEvent e){
                if(e.getActionMasked()==MotionEvent.ACTION_DOWN){x=e.getRawX();y=e.getRawY();sx=bubbleLayout.x;sy=bubbleLayout.y;dragging=false;longed=false;ui.removeCallbacks(hideIcon);ui.postDelayed(hold,ViewConfiguration.getLongPressTimeout());return true;}
                if(e.getActionMasked()==MotionEvent.ACTION_MOVE){
                    float dx=e.getRawX()-x,dy=e.getRawY()-y;if(Math.abs(dx)+Math.abs(dy)>dp(8)){dragging=true;ui.removeCallbacks(hold);removeBubbleSpeedCluster();}
                    if(dragging){bubbleLayout.x=Math.max(0,Math.min(screenWidth()-bubbleSize(),sx+(int)dx));bubbleLayout.y=clampY(sy+(int)dy);windows.updateViewLayout(bubble,bubbleLayout);}return true;
                }
                if(e.getActionMasked()==MotionEvent.ACTION_UP){
                    ui.removeCallbacks(hold);if(longed){scheduleIconHide();return true;}if(!dragging){v.performClick();return true;}
                    dockRight=bubbleLayout.x>screenWidth()/2;dockY=bubbleLayout.y;updateDockShape();
                    getSharedPreferences("live-dock-"+target.getIntExtra(LiveOverlayService.DISPLAY_ID,0),MODE_PRIVATE).edit().putBoolean("right",dockRight).putInt("y",dockY).apply();
                    animateBubble(dockX(dockRight),dockY,()->scheduleIconHide());return true;
                }if(e.getActionMasked()==MotionEvent.ACTION_CANCEL){ui.removeCallbacks(hold);scheduleIconHide();}return true;
            }
        });
        windows.addView(bubble,bubbleLayout);scheduleIconHide();
    }
    final void floatingIconSettings(){
        String[] options={"Icon Size","Icon Opacity","Hide Icon After","Reset Icon Settings"};AlertDialog menu=new AlertDialog.Builder(this).setTitle("Floating Icon").setItems(options,(d,which)->{if(which==3){getSharedPreferences("floating-icon",0).edit().clear().apply();refreshFloatingIcon();return;}String[] labels=which==0?new String[]{"Match Toolbar","32 dp","44 dp","56 dp","72 dp"}:which==1?new String[]{"100%","85%","60%","40%","10%"}:new String[]{"Never","3 Seconds","5 Seconds","10 Seconds","30 Seconds","60 Seconds"};int[][] values={{0,32,44,56,72},{100,85,60,40,10},{0,3,5,10,30,60}};showDialog(new AlertDialog.Builder(this).setTitle(options[which]+(which==2?" · Restore with Select+RB or notification":"")).setItems(labels,(choice,index)->{getSharedPreferences("floating-icon",0).edit().putInt(new String[]{"size","opacity","hideSeconds"}[which],values[which][index]).apply();refreshFloatingIcon();}).setNegativeButton("Cancel",null).create());}).setNegativeButton("Close",null).create();showDialog(menu);
    }
    private void refreshFloatingIcon(){if(bubble==null)return;removeBubble();showBubble();}
    private final Runnable hideSpeedCluster=()->removeBubbleSpeedCluster();
    private void scheduleSpeedClusterAutoHide(){ui.removeCallbacks(hideSpeedCluster);ui.postDelayed(hideSpeedCluster,6000L);}
    protected void onBubbleSpeedStep(int direction){}
    protected String bubbleSpeedLabel(){return "1\u00d7";}
    protected void onBubbleSpeedTap(){}
    final void updateBubbleSpeedLabel(){if(bubbleSpeed!=null)bubbleSpeed.setText(bubbleSpeedLabel());}
    final void toggleBubbleSpeedCluster(){
        if(bubble==null)return;
        if(bubbleSlow!=null){removeBubbleSpeedCluster();return;}
        int size=bubbleSize(),gap=dp(4);
        int edge=dp(4),satelliteX,cx;
        // The icon stays on its docked edge; the speed controls open toward the middle of the screen.
        if(dockRight){cx=Math.max(size+gap+edge,Math.min(screenWidth()-size-edge,bubbleLayout.x));satelliteX=cx-size-gap;}
        else{cx=Math.max(edge,Math.min(screenWidth()-2*size-gap-edge,bubbleLayout.x));satelliteX=cx+size+gap;}
        int cy=Math.max(size+gap+dp(9),Math.min(screenHeight()-2*size-gap-dp(9),bubbleLayout.y));
        bubbleLayout.x=cx;bubbleLayout.y=cy;
        try{windows.updateViewLayout(bubble,bubbleLayout);}catch(RuntimeException ignored){}
        bubbleSlow=UiIcons.button(displayContext,UiIcons.REWIND,"Slow down",()->{onBubbleSpeedStep(-1);updateBubbleSpeedLabel();scheduleSpeedClusterAutoHide();scheduleIconHide();});
        bubbleFast=UiIcons.button(displayContext,UiIcons.FAST_FORWARD,"Speed up",()->{onBubbleSpeedStep(1);updateBubbleSpeedLabel();scheduleSpeedClusterAutoHide();scheduleIconHide();});
        bubbleSpeed=new Button(displayContext);UiStyle.styleButton(displayContext,bubbleSpeed);
        bubbleSpeed.setText(bubbleSpeedLabel());bubbleSpeed.setSingleLine(true);bubbleSpeed.setPadding(0,0,0,0);bubbleSpeed.setMinWidth(0);bubbleSpeed.setMinimumWidth(0);
        bubbleSpeed.setAutoSizeTextTypeUniformWithConfiguration(8,13,1,android.util.TypedValue.COMPLEX_UNIT_SP);
        bubbleSpeed.setOnClickListener(v->{removeBubbleSpeedCluster();onBubbleSpeedTap();});
        addBubbleSatellite(bubbleSpeed,satelliteX,cy,size);
        addBubbleSatellite(bubbleSlow,satelliteX,cy-size-gap,size);
        addBubbleSatellite(bubbleFast,satelliteX,cy+size+gap,size);
        scheduleSpeedClusterAutoHide();
    }
    private void addBubbleSatellite(View v,int x,int y,int size){
        WindowManager.LayoutParams lp=new WindowManager.LayoutParams(size,size,WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE|WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,PixelFormat.TRANSLUCENT);
        lp.alpha=bubbleLayout.alpha;lp.gravity=Gravity.TOP|Gravity.LEFT;lp.x=x;lp.y=y;
        windows.addView(v,lp);
    }
    final void removeBubbleSpeedCluster(){
        ui.removeCallbacks(hideSpeedCluster);
        for(View v:new View[]{bubbleSlow,bubbleFast,bubbleSpeed}){
            if(v!=null)try{windows.removeViewImmediate(v);}catch(RuntimeException ignored){}
        }
        bubbleSlow=null;bubbleFast=null;bubbleSpeed=null;
        if(bubble!=null&&bubbleLayout!=null){
            bubbleLayout.x=dockX(dockRight);bubbleLayout.y=clampY(dockY);
            try{windows.updateViewLayout(bubble,bubbleLayout);}catch(RuntimeException ignored){}
        }
    }
    protected void onFloatingControls(){showDialog(new AlertDialog.Builder(this).setTitle("Floating Controls").setItems(new String[]{"Open RetroShark","Icon Settings","Switch Screen","Quit RetroShark"},(d,which)->{if(which==0)showWorkspace(false);else if(which==1)floatingIconSettings();else if(which==2)service.switchScreen();else finish();}).setNegativeButton("Close",null).create());}
    private void updateDockShape(){
        if(bubble==null)return;bubble.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));
    }
    private void animateBubble(int x,int y,Runnable done){
        if(bubble==null){if(done!=null)done.run();return;}
        final ImageButton current=bubble;int sx=bubbleLayout.x,sy=bubbleLayout.y;
        ValueAnimator animation=ValueAnimator.ofFloat(0,1);animation.setDuration(120);
        animation.addUpdateListener(a->{if(bubble!=current)return;float f=(float)a.getAnimatedValue();bubbleLayout.x=sx+Math.round((x-sx)*f);bubbleLayout.y=sy+Math.round((y-sy)*f);try{windows.updateViewLayout(bubble,bubbleLayout);}catch(RuntimeException ignored){}});
        animation.addListener(new android.animation.AnimatorListenerAdapter(){@Override public void onAnimationEnd(android.animation.Animator a){if(done!=null&&bubble==current)done.run();}});
        animation.start();
    }
    final void setWindowAlpha(float alpha){if(surface!=null&&layout!=null){surface.setAlpha(1f);layout.alpha=alpha>=.99f?surfaceAlpha():alpha;if(surface.getParent()!=null)windows.updateViewLayout(surface,layout);}}
    final void removeBubble(){ui.removeCallbacks(hideIcon);removeBubbleSpeedCluster();if(bubble!=null){try{windows.removeViewImmediate(bubble);}catch(RuntimeException ignored){}bubble=null;}}
    final void showDialog(AlertDialog dialog){showDialog(dialog,null);}
    final void showDialog(AlertDialog dialog,Runnable onDismiss){
        if(dialogDepth==0&&surface!=null){View current=surface.findFocus();if(current!=null&&current!=surface)lastFocusedControl=current;}
        stickScroll.stop();ui.removeCallbacks(hideIcon);dialogDepth++;dialogs.add(dialog);dialog.getWindow().setType(WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY);
        dialog.setOnDismissListener(d->{if(onDismiss!=null)onDismiss.run();stickScroll.stop();onDialogClosed(dialog);dialogs.remove(dialog);dialogDepth=Math.max(0,dialogDepth-1);if(surface!=null&&visible){surface.setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);restoreControllerFocus();}else scheduleIconHide();});
        dialog.setOnKeyListener((d,code,e)->{if(service.handleControllerKey(e))return true;if(dispatchMappedDialogKey(dialog,e))return true;if((code==KeyEvent.KEYCODE_BUTTON_B||code==KeyEvent.KEYCODE_BACK)&&e.getAction()==KeyEvent.ACTION_UP){dialog.cancel();return true;}return false;});
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);dialog.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);dialog.show();dialog.getWindow().getDecorView().setOnGenericMotionListener((v,event)->stickScroll.motion(v,event));dialog.getWindow().getDecorView().setDefaultFocusHighlightEnabled(false);hideBars(dialog.getWindow());dialog.getWindow().getDecorView().getViewTreeObserver().addOnWindowFocusChangeListener(focused->{if(focused)hideBars(dialog.getWindow());});dialog.getWindow().setLayout(Math.max(dp(280),screenWidth()-dp(32)),android.view.ViewGroup.LayoutParams.WRAP_CONTENT);
        ListView options=dialog.getListView();if(options!=null)options.getViewTreeObserver().addOnGlobalLayoutListener(new ViewTreeObserver.OnGlobalLayoutListener(){@Override public void onGlobalLayout(){options.getViewTreeObserver().removeOnGlobalLayoutListener(this);for(int i=0;i<options.getChildCount();i++)if(options.getChildAt(i) instanceof CheckedTextView)((CheckedTextView)options.getChildAt(i)).setCheckMarkTintList(UiStyle.radioTint());}});
        for(int which:new int[]{AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_NEUTRAL}){
            Button b=dialog.getButton(which);if(b!=null){UiStyle.styleButton(this,b);b.setPadding(dp(10),dp(4),dp(10),dp(4));android.view.ViewGroup.LayoutParams bp=b.getLayoutParams();if(bp instanceof android.view.ViewGroup.MarginLayoutParams){((android.view.ViewGroup.MarginLayoutParams)bp).setMargins(dp(3),0,dp(3),0);b.setLayoutParams(bp);}if(b.getParent() instanceof android.view.ViewGroup){android.view.ViewGroup parent=(android.view.ViewGroup)b.getParent();parent.setPadding(dp(12),dp(8),dp(12),dp(12));}}
        }
        dialog.getWindow().setBackgroundDrawable(UiStyle.rounded(this,UiStyle.WINDOW));
        boolean embeddedKeyboard=dialog.getWindow().getDecorView().findViewWithTag("retroshark-custom-keyboard")!=null;
        if(embeddedKeyboard){dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);View decor=dialog.getWindow().getDecorView();decor.post(()->{android.view.inputmethod.InputMethodManager ime=getSystemService(android.view.inputmethod.InputMethodManager.class);if(ime!=null&&decor.getWindowToken()!=null)ime.hideSoftInputFromWindow(decor.getWindowToken(),0);});}
        boolean systemKeyboard=!embeddedKeyboard&&hasEditor(dialog.getWindow().getDecorView());
        if(systemKeyboard){dialog.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE|WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN);
            View decor=dialog.getWindow().getDecorView();decor.postDelayed(()->{View focus=decor.findFocus();if(focus instanceof EditText&&dialog.isShowing()){android.view.inputmethod.InputMethodManager ime=getSystemService(android.view.inputmethod.InputMethodManager.class);if(ime!=null)ime.showSoftInput(focus,0);}},150);}
        else dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN|WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
    }
    private static boolean hasEditor(View view){if(view instanceof EditText)return view.isShown()||view.getVisibility()==View.VISIBLE;if(view instanceof ViewGroup){ViewGroup group=(ViewGroup)view;for(int i=0;i<group.getChildCount();i++)if(hasEditor(group.getChildAt(i)))return true;}return false;}
    private void hideBars(android.view.Window window){
        if(window==null)return;window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
        android.view.WindowInsetsController c=window.getInsetsController();if(c!=null){c.setSystemBarsBehavior(android.view.WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);c.hide(WindowInsets.Type.systemBars());}
    }
    final void moveWorkspaceToDisplay(int id){
        if(disposed||id==target.getIntExtra(LiveOverlayService.DISPLAY_ID,0))return;stickScroll.stop();
        transition=true;
        for(AlertDialog dialog:new java.util.ArrayList<>(dialogs))dialog.dismiss();
        boolean showing=visible;
        removeBubble();
        if(surface!=null&&surface.getParent()!=null)windows.removeViewImmediate(surface);
        selectDisplay(id);focused=false;
        layout=createOverlayLayout(screenWidth(),screenHeight());
        if(showing){windows.addView(surface,layout);surface.setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);surface.post(()->restoreControllerFocus());}
        else showBubble();
        onDisplayMoved();ui.post(()->{transition=false;if(!disposed)checkpoint();});
    }
    protected void onDisplayMoved(){}
    /** Script UI button (SR-04): return true to consume a floating-icon tap. */
    protected boolean onBubbleTap(){return false;}
    protected boolean onControllerScrollEdge(View viewport,int direction){return false;}
    final void toggleWorkspace(){if(visible)hideWorkspace(false);else showWorkspace(false);}
    final void finish(){LiveOverlayService.active=false;getSharedPreferences("live-workspace",MODE_PRIVATE).edit().putBoolean("stopped",true).apply();service.stopSelf();}
    final void dispose(){if(disposed)return;stickScroll.stop();checkpoint();disposed=true;displayManager.unregisterDisplayListener(displayListener);ui.removeCallbacks(refreshDisplayLayout);for(AlertDialog dialog:new java.util.ArrayList<>(dialogs))dialog.dismiss();onDestroy();removeBubble();if(surface!=null&&surface.getParent()!=null)windows.removeViewImmediate(surface);surface=null;}
    protected final void dismissWorkspaceDialogs(){for(AlertDialog dialog:new java.util.ArrayList<>(dialogs))dialog.dismiss();}
    protected void onDialogClosed(AlertDialog dialog){}
    protected void onCreate(Bundle state){}
    protected void onResume(){}
    protected void onPause(){}
    protected void onStop(){}
    protected void onDestroy(){}
    public boolean onKeyDown(int code,KeyEvent event){return false;}
    public boolean onKeyUp(int code,KeyEvent event){return false;}
    abstract void checkpoint();
}
