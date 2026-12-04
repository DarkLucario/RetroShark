package com.retroshark.app;
import android.app.*;
import android.content.*;
import android.os.*;

public final class LiveOverlayService extends Service {
    static final String DISPLAY_ID = "display";
    private LiveWorkspace workspace;private ControllerHotkey hotkey;private TaskExitMonitor taskExit;
    static volatile boolean active;
    static void stopSession(Context context){
        context.getSharedPreferences("live-workspace",0).edit().putBoolean("stopped",true).commit();active=false;SessionAttachment.clear(context.getFilesDir());
        context.stopService(new Intent(context,LiveOverlayService.class));
    }
    static void exit(Context context){
        stopSession(context);
        for(ActivityManager.AppTask task:context.getSystemService(ActivityManager.class).getAppTasks())task.finishAndRemoveTask();
    }
    @Override public void onTaskRemoved(Intent rootIntent){
        android.util.Log.i("RetroShark","Recents task removed: stopping overlays, controller listener and live session");
        stopSession(this);stopSelf();super.onTaskRemoved(rootIntent);
    }
    private final BroadcastReceiver navigation=new BroadcastReceiver(){
        @Override public void onReceive(Context context,Intent intent){
            String reason=intent.getStringExtra("reason");
            if(workspace!=null&&("homekey".equals(reason)||"recentapps".equals(reason)))workspace.hideWorkspace(false);
        }
    };
    @Override public void onCreate(){
        super.onCreate();taskExit=new TaskExitMonitor(this,()->{stopSession(this);stopSelf();});hotkey=new ControllerHotkey(this);IntentFilter filter=new IntentFilter(Intent.ACTION_CLOSE_SYSTEM_DIALOGS);
        if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(navigation,filter,Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(navigation,filter);
    }
    boolean handleControllerKey(android.view.KeyEvent event){return hotkey!=null&&hotkey.handle(event);}
    void toggleWorkspace(){if(workspace!=null)workspace.toggleWorkspace();}
    void switchScreen(){
        if(workspace==null)return;
        int current=workspace.getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0),next=0;
        if(current==0){for(android.view.Display display:getSystemService(android.hardware.display.DisplayManager.class).getDisplays())if(display.getDisplayId()!=0&&(display.getFlags()&android.view.Display.FLAG_PRESENTATION)!=0){next=display.getDisplayId();break;}}
        if(next==current)return;
        workspace.moveWorkspaceToDisplay(next);getSharedPreferences("overlay-screen",0).edit().putInt("id",next).apply();
    }
    boolean controllerModifierHeld(){return hotkey!=null&&hotkey.modifierHeld();}
    void configureHotkey(WorkspaceWindow host){if(hotkey!=null)hotkey.configure(host);}
    void configureScreenHotkey(WorkspaceWindow host){if(hotkey!=null)hotkey.configure(host,true);}
    void configureHotkey(WorkspaceWindow host,int action){if(hotkey!=null)hotkey.configure(host,action);}
    String hotkeyLabel(int action){return hotkey==null?"":hotkey.label(action);}
    void speedHotkey(int action){if(workspace!=null)workspace.speedHotkey(action);}
    String screenHotkeyLabel(){return hotkey==null?"Select + LB":hotkey.screenLabel();}
    void hotkeyChanged(){if(workspace!=null)workspace.hotkeyChanged();}
    String hotkeyLabel(){return hotkey==null?"Select + RB":hotkey.label();}
    String hotkeyState(){return hotkey==null?"":hotkey.state();}
    @Override public IBinder onBind(Intent i){return null;}
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent!=null&&"hide".equals(intent.getAction())&&workspace!=null){workspace.hideWorkspace(false);return START_STICKY;}
        if(intent!=null&&"stop".equals(intent.getAction())){exit(this);stopSelf();return START_NOT_STICKY;}
        if(intent==null){stopSession(this);stopSelf();return START_NOT_STICKY;}
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("live-workspace","RetroShark live session",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getService(this,4,new Intent(this,LiveOverlayService.class).setAction("show"),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,5,new Intent(this,LiveOverlayService.class).setAction("stop"),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        int icon=getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName());
        startForeground(44,new Notification.Builder(this,"live-workspace").setSmallIcon(icon).setContentTitle("RetroShark")
            .setContentText("Live session retained").setContentIntent(open).addAction(new Notification.Action.Builder(null,"Exit RetroShark",stop).build()).setOngoing(true).build());
        if(!android.provider.Settings.canDrawOverlays(this)){stopSelf();return START_NOT_STICKY;}
        if(intent!=null&&"choose".equals(intent.getAction())){
            int requested=intent.getIntExtra(LiveOverlayService.DISPLAY_ID,-1);
            if(workspace!=null){
                if(requested>=0&&workspace.getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0)!=requested)workspace.moveWorkspaceToDisplay(requested);
                workspace.showWorkspace(true);workspace.openChooseTarget();return START_STICKY;
            }
            getSharedPreferences("live-workspace",0).edit().putBoolean("stopped",false).apply();workspace=new LiveWorkspace(this,intent);active=true;workspace.onCreate(null);
            return START_STICKY;
        }
        if(intent==null||!intent.hasExtra("pid")){
            int requested=intent!=null?intent.getIntExtra(LiveOverlayService.DISPLAY_ID,-1):-1;
            if(workspace!=null){
                if(requested<0||workspace.getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0)==requested){workspace.showWorkspace(true);return START_STICKY;}
                workspace.moveWorkspaceToDisplay(requested);workspace.showWorkspace(false);return START_STICKY;
            }else{intent=LiveWorkspace.restoreTarget(this);if(intent!=null&&requested>=0)intent.putExtra(LiveOverlayService.DISPLAY_ID,requested);}
            if(intent==null){
                intent=new Intent(this,LiveOverlayService.class).setAction("choose").putExtra(LiveOverlayService.DISPLAY_ID,Math.max(0,requested));
                getSharedPreferences("live-workspace",0).edit().putBoolean("stopped",false).apply();workspace=new LiveWorkspace(this,intent);active=true;workspace.onCreate(null);
                return START_STICKY;
            }
        }
        if(workspace!=null&&workspace.sameTarget(intent)){workspace.showWorkspace(true);return START_STICKY;}
        if(workspace!=null)workspace.dispose();
        getSharedPreferences("live-workspace",0).edit().putBoolean("stopped",false).apply();workspace=new LiveWorkspace(this,intent);active=true;workspace.onCreate(null);
        return START_STICKY;
    }
    @Override public void onDestroy(){if(taskExit!=null)taskExit.close();if(hotkey!=null)hotkey.close();unregisterReceiver(navigation);if(workspace!=null){workspace.detachOnClose();workspace.dispose();}workspace=null;active=false;getSharedPreferences("live-workspace",0).edit().putBoolean("stopped",true).commit();SessionAttachment.clear(getFilesDir());stopForeground(true);super.onDestroy();}
}
