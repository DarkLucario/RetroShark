package com.retroshark.app;
import android.app.*;import android.os.*;
/** OEM fallback: some launchers remove the card without delivering onTaskRemoved. */
final class TaskExitMonitor implements AutoCloseable {
 private final Service owner;private final Handler handler=new Handler(Looper.getMainLooper());private final Runnable removed;private boolean closed;
 TaskExitMonitor(Service owner,Runnable removed){this.owner=owner;this.removed=removed;handler.postDelayed(check,500);}
 private final Runnable check=new Runnable(){public void run(){if(closed)return;try{java.util.List<ActivityManager.AppTask> tasks=owner.getSystemService(ActivityManager.class).getAppTasks();if(tasks.isEmpty()){android.util.Log.i("RetroShark","Recents task absent: stopping session");removed.run();return;}}catch(RuntimeException error){android.util.Log.w("RetroShark","Could not check recent task",error);}handler.postDelayed(this,500);}};
 @Override public void close(){closed=true;handler.removeCallbacks(check);}
}
