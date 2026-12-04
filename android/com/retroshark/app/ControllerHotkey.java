package com.retroshark.app;
import android.content.*;import android.app.*;import android.os.*;import android.view.*;import android.widget.*;import java.io.*;import java.util.*;
/** Global controller chords, read from the overlay's key events and from a root getevent listener so they work over the game. */
final class ControllerHotkey {
 static final int TOGGLE=0,SCREEN=1,SPEED_UP=2,SPEED_DOWN=3,SPEED_TOGGLE=4;
 static final String[] ACTIONS={"Minimize / Maximize","Switch Screens","Speed Up","Speed Down","Speed On / Off"};
 private static final String[] COMBO_KEYS={"combo","screenCombo","speedUpCombo","speedDownCombo","speedToggleCombo"};
 private static final String[] LABEL_KEYS={"label","screenLabel","speedUpLabel","speedDownLabel","speedToggleLabel"};
 private static final int[][] DEFAULTS={{109,103},{109,102},{109,19},{109,20},{109,99}};
 private static final String[] DEFAULT_LABELS={"Select + RB","Select + LB","Select + DPAD_UP","Select + DPAD_DOWN","Select + X"};
 private final LiveOverlayService service;private final Handler ui=new Handler(Looper.getMainLooper());private final HotkeyChord[] chords=new HotkeyChord[ACTIONS.length];private final long[] lastFired=new long[ACTIONS.length];private int configuring;private volatile java.lang.Process monitor;private volatile boolean closed,capturing;private volatile int monitorPid;private volatile String state="Starting global controller listener…";
 ControllerHotkey(LiveOverlayService s){service=s;for(int i=0;i<chords.length;i++)chords[i]=new HotkeyChord();load();new Thread(this::watch,"RetroShark-controller").start();}
 private void load(){SharedPreferences prefs=service.getSharedPreferences("controller",0);synchronized(chords){for(int i=0;i<chords.length;i++){ArrayList<Integer> keys=new ArrayList<>();String fallback=join(DEFAULTS[i]);try{for(String key:prefs.getString(COMBO_KEYS[i],fallback).split(","))keys.add(Integer.parseInt(key.trim()));}catch(Exception e){keys.clear();}if(keys.isEmpty())for(int key:DEFAULTS[i])keys.add(key);chords[i].set(keys);}}}
 private static String join(int[] keys){StringBuilder s=new StringBuilder();for(int key:keys){if(s.length()>0)s.append(',');s.append(key);}return s.toString();}
 boolean modifierHeld(){synchronized(chords){return chords[TOGGLE].isDown(109);}}
 String label(int action){return service.getSharedPreferences("controller",0).getString(LABEL_KEYS[action],DEFAULT_LABELS[action]);}
 String label(){return label(TOGGLE);}
 String screenLabel(){return label(SCREEN);}
 String state(){return state;}
 boolean handle(KeyEvent event){if(!HotkeyChord.supported(event.getKeyCode())||capturing)return false;return feed(event.getKeyCode(),event.getAction()==KeyEvent.ACTION_DOWN);}
 private void rawKey(int key,boolean pressed){feed(key,pressed);}
 private boolean feed(int key,boolean pressed){boolean any=false;boolean[] fired=new boolean[chords.length];synchronized(chords){for(int i=0;i<chords.length;i++){fired[i]=chords[i].feed(key,pressed);any|=fired[i];}}for(int i=0;i<fired.length;i++)if(fired[i])dispatch(i);return any;}
 /** Both key sources feed the same chords; a short per-action guard keeps one press from firing twice. */
 private void dispatch(int action){Runnable run=()->{long now=SystemClock.uptimeMillis();if(closed||capturing||now-lastFired[action]<(action>=SPEED_UP?150:60))return;lastFired[action]=now;if(action==SCREEN)service.switchScreen();else if(action==TOGGLE)service.toggleWorkspace();else service.speedHotkey(action);};if(Looper.myLooper()==Looper.getMainLooper())run.run();else ui.post(run);}
 private void watch(){try{
   monitor=new ProcessBuilder("su","-c","owner_token=$(cut -d ' ' -f22 /proc/"+android.os.Process.myPid()+"/stat); /system/bin/getevent -q & child=$!; echo $child; trap 'kill -TERM $child 2>/dev/null' EXIT TERM HUP; while kill -0 $child 2>/dev/null && [ -n \"$owner_token\" ] && [ -r /proc/"+android.os.Process.myPid()+"/stat ] && [ \"$(cut -d ' ' -f22 /proc/"+android.os.Process.myPid()+"/stat 2>/dev/null)\" = \"$owner_token\" ]; do sleep 1; done; kill -TERM $child 2>/dev/null; wait $child; trap - EXIT TERM HUP").redirectErrorStream(true).start();monitor.getOutputStream().close();BufferedReader r=new BufferedReader(new InputStreamReader(monitor.getInputStream()));String line;
   java.util.regex.Pattern pattern=java.util.regex.Pattern.compile(".*:[ ]+([0-9a-fA-F]{4})[ ]+([0-9a-fA-F]{4})[ ]+([0-9a-fA-F]{8}).*");
   while((line=r.readLine())!=null){if(monitorPid==0&&line.trim().matches("[0-9]+")){monitorPid=Integer.parseInt(line.trim());state="Global controller hotkeys enabled";if(closed)break;continue;}if(closed)break;java.util.regex.Matcher m=pattern.matcher(line);if(!m.matches())continue;int type=Integer.parseInt(m.group(1),16),scan=Integer.parseInt(m.group(2),16);long value=Long.parseLong(m.group(3),16);if(capturing)continue;if(type==1&&value<=1){int key=HotkeyChord.androidKey(scan);if(key>=0)rawKey(key,value==1);}else if(type==3&&(scan==16||scan==17)){rawKey(scan==16?21:19,value==0xffffffffL);rawKey(scan==16?22:20,value==1);}}
   if(!closed)state="Root controller listener unavailable";
  }catch(Exception e){state="Root controller listener unavailable: "+e.getMessage();}finally{int pid=monitorPid;if(pid>1)stopRootListener(pid);monitorPid=0;java.lang.Process p=monitor;if(p!=null)p.destroy();monitor=null;}}
 void configure(WorkspaceWindow host){configure(host,TOGGLE);}
 void configure(WorkspaceWindow host,boolean screen){configure(host,screen?SCREEN:TOGGLE);}
 void configure(WorkspaceWindow host,int action){configuring=action;capturing=true;clearAll();LinkedHashSet<Integer> keys=new LinkedHashSet<>(),held=new LinkedHashSet<>();LinearLayout form=new LinearLayout(host);form.setOrientation(1);form.setPadding(UiStyle.dp(host,16),UiStyle.dp(host,12),UiStyle.dp(host,16),UiStyle.dp(host,12));TextView text=new TextView(host);text.setTextColor(UiStyle.WHITE);text.setText("Hold the desired controller combination, then release it. Default: "+names(toList(DEFAULTS[action]))+".");form.addView(text);
  AlertDialog d=new AlertDialog.Builder(host).setTitle(ACTIONS[action]+" hotkey").setView(form).setNeutralButton("Default",null).setNegativeButton("Cancel",null).setPositiveButton("Save",null).create();host.showDialog(d);d.getButton(-1).setEnabled(false);
  d.setOnKeyListener((dialog,code,event)->{if(!capturing||!HotkeyChord.supported(code))return false;if(event.getAction()==KeyEvent.ACTION_DOWN){keys.add(code);held.add(code);}else{held.remove(code);if(held.isEmpty()&&!keys.isEmpty()){capturing=false;d.getButton(-1).setEnabled(true);}}text.setText(names(keys));return true;});
  d.getButton(-1).setOnClickListener(v->{save(keys);d.dismiss();});d.getButton(-3).setOnClickListener(v->{save(toList(DEFAULTS[action]));d.dismiss();});d.getWindow().getDecorView().addOnAttachStateChangeListener(new View.OnAttachStateChangeListener(){public void onViewAttachedToWindow(View v){}public void onViewDetachedFromWindow(View v){capturing=false;clearAll();}});
 }
 private void clearAll(){synchronized(chords){for(HotkeyChord c:chords)c.clear();}}
 private static List<Integer> toList(int[] keys){ArrayList<Integer> out=new ArrayList<>();for(int key:keys)out.add(key);return out;}
 private String names(Collection<Integer> keys){StringBuilder s=new StringBuilder();for(int key:keys){if(s.length()>0)s.append(" + ");s.append(key==109?"Select":key==103?"RB":key==102?"LB":KeyEvent.keyCodeToString(key).replace("KEYCODE_BUTTON_","").replace("KEYCODE_",""));}return s.toString();}
 private void save(Collection<Integer> keys){StringBuilder s=new StringBuilder();for(int key:keys){if(s.length()>0)s.append(',');s.append(key);}service.getSharedPreferences("controller",0).edit().putString(COMBO_KEYS[configuring],s.toString()).putString(LABEL_KEYS[configuring],names(keys)).apply();load();service.hotkeyChanged();}
 private void stopRootListener(int pid){try{new ProcessBuilder("su","-c","if [ \"$(cat /proc/"+pid+"/comm 2>/dev/null)\" = getevent ]; then kill -TERM "+pid+"; fi").start().waitFor();}catch(Exception ignored){}}
 void close(){closed=true;int pid=monitorPid;if(pid>1)new Thread(()->stopRootListener(pid),"controller-stop").start();}
}
