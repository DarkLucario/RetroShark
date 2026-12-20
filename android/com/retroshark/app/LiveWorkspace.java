package com.retroshark.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Shared target, results, saved values and memory pages for the four main tabs. */
final class LiveWorkspace extends WorkspaceWindow {
    private static final int SEARCH = 1, SAVED = 2, MEMORY = 3, CHEATS=4, ANALYSIS=5, SPEED=6;
    private static final int PAGE = 8;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    // Live polling must not sit ahead of user initiated scans if a target memory read blocks.
    private final ExecutorService liveWorker = Executors.newSingleThreadExecutor();
    private final ExecutorService pageLoader = Executors.newFixedThreadPool(2);
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ArrayList<View> controls = new ArrayList<>();
    private final LongBitSet checked = new LongBitSet();
    private final BitSet checkedSaved = new BitSet();
    private volatile Process running;
    private volatile int generation;
    private volatile boolean busy;
    private boolean liveUpdates=true,cheatsCleared;
    private boolean writing, freezeQueued, paused, pauseWanted, detached, targetValid=true;
    private boolean liveQueued, liveFault;
    private volatile boolean resumed;
    private volatile LiveReader liveReader, freezeReader;
    private SpeedClient speedClient; private AlertDialog speedPanel;
    private final HashMap<Long, Button> liveButtons = new HashMap<>();
    private boolean aligned = true, signed = false, autoPause, autoPauseScan, writableData = true, gameData = true;
    private String pid, token, helper, appName, baseAppName;
    private final LinkedHashMap<String,AaAllocation> aaAllocations=new LinkedHashMap<>();
    private static final class AaAllocation {final String name,owner,pid,token;final long address,size;AaAllocation(String n,String o,String p,String t,long a,long s){name=n;owner=o;pid=p;token=t;address=a;size=s;}}
    private static final class AaRequest {final long size,near;AaRequest(long s,long n){size=s;near=n;}}
    private EmulatorTools.GameId detectedGame;private String detectedGameFor="";
    /** The detected game only while it belongs to the attached process, so a previous target's console never leaks into this one. */
    /** Byte order for this process: the detected game's console, else its emulator core (Genesis/Saturn), else little endian. */
    private int detectedByteOrder(){EmulatorTools.GameId game=targetGame();if(game!=null&&!game.profile.isEmpty())return EmulatorMemory.searchOrder(game.profile);return detectedCoreOrder>=0?detectedCoreOrder:LiveValue.LITTLE;}
    private EmulatorTools.GameId targetGame(){return detectedGame!=null&&detectedGameFor.equals(pid+":"+token)?detectedGame:null;}
    private String autoLoadedProfileKey;
    private long lastGameIdCheckMs;
    private boolean showTargetArch, showTargetPid, showTargetSize, showTargetRegion;
    private int regionMask;
    private TextView status, statusDetail, targetStatus, gameStatus, count;
    private LinearLayout root, content, rows, statusSubRow;
    private Button pauseButton, hideButton, peekButton, cancelButton;private ImageButton footerBrand;private ImageButton targetButton;private int savedFocusAfterRender=-1;
    private Button first, next, editButton;
    private final Button[] tabs = new Button[7];
    private ProgressBar progress;
    private EditText query;
    private Spinner type;
    private String queryText = "";
    private int typeIndex, typeMask, tab = SEARCH, savedPage, selectedSaved = -1;
    private long page,selected=-1;
    private Results results;
    private LiveSavedList saved;
    private long memoryBase;
    private long lastScanMillis;
    private int byteOrder,detectedCoreOrder=-1;private boolean manualEndian,encrypted,partialSession;private int comparison;private boolean memoryDecimal,memoryAscii;private MemoryRowButton.Header memoryHeader;
    private String xorKey="",encryptedSeed="",completedQuery="";
    private TextView analysisOutput;
    private String analysisText="Read memory first, then choose a read-only analysis.";
    private String yaraRules="rule sample_signature {\n strings:\n  $magic = { 7F 45 4C 46 }\n condition:\n  any of them\n}";
    private static final int MAX_ANALYSIS_RANGE=1024*1024;
    private static final int MAX_ANALYSIS_SNAPSHOTS=10,MAX_ANALYSIS_SNAPSHOT_NAME=48;
    private static final class AnalysisSnapshot {final String name,key;final long base;final byte[] bytes;AnalysisSnapshot(String n,String k,long b,byte[] v){name=n;key=k;base=b;bytes=v;}}
    private final LinkedHashMap<String,AnalysisSnapshot> analysisSnapshots=new LinkedHashMap<>();
    private String selectedAnalysisSnapshot;
    private byte[] analysisBaseline;
    private long analysisBaselineBase=-1;
    private int analysisBaselineLength;
    private long analysisBase=-1;
    private int analysisLength=512;
    private long firstLimit;
    private long searchFrom,searchTo;
    private String moduleScopeName="";
    private int memorySelected, memoryKind;private boolean memoryFocusPending, skipNextBuildMemoryRead;
    private byte[] memoryBytes;
    // MB-06..MB-08: readable mask, pointer classes, cached region map, display format, wildcard filter and decoded code rows.
    private boolean[] memoryValid;private byte[] memoryPointers;private volatile MemoryView.Map memoryMap;private long memoryMapMillis;private int memoryFormat=MemoryView.BYTES;private java.util.regex.Pattern memoryFilter;private String memoryFilterText="";private ArrayList<MemoryView.Instruction> memoryCode;
    private final EditHistory<ArrayList<Edit>> editHistory=new EditHistory<>(32);
    private Button undoButton,redoButton;private int settingsPage,lastDataTab=SEARCH;private LinearLayout topToolbar,leftToolbar,rightToolbar,centerPanel,infoBar,toolbarNavHost;
    private Diagnostics.Topic activeHelpTopic;
    private static final String[] TYPE_INITIALS={"B","W","D","Q","F","E","X"};
    private static final int[] TYPE_COLORS={0xffe6a0eb,0xff8cf5b3,0xffabe4ed,0xff679cf3,0xfff2aaaa,0xffeeee9b,0xffaaa7ff};
    private String message = "Enter the game value to begin a search.";

    private final ArrayList<Results> retiredResults=new ArrayList<>();
    private void setResults(Results next){Results old=results;results=next;if(old!=null&&old!=next)retiredResults.add(old);tabDirty[SEARCH]=true;if(memoryPageCache!=null)memoryPageCache.clear();}
    private void retireCheckpointedResults(){
        ArrayList<Results> obsolete=new ArrayList<>(retiredResults);retiredResults.clear();
        if(!obsolete.isEmpty())try{worker.execute(()->{for(Results old:obsolete)if(old!=results&&old!=persistedResults)old.discard();});}catch(RejectedExecutionException ignored){}
    }
    private static final class Results extends NumericResults {
        Results(long[] a,byte[] k,byte[] v,long read,long skipped){super(NumericResults.arrays(a,k,v,read,skipped));}
        final LongBitSet carriedSelection=new LongBitSet();
        Results(NumericResults source){super(source);}
        @Override Results subset(LongBitSet keep){return new Results(super.subset(keep));}
    }

    /** At most one visible page or a bounded saved-list refresh, never the scan dataset. */
    private static final class LiveSnapshot {
        final long[] addresses;final byte[] kinds,values;
        LiveSnapshot(long[] a,byte[] k,byte[] v){addresses=a;kinds=k;values=v;}
        long size(){return addresses.length;}long address(long i){return addresses[Math.toIntExact(i)];}byte kind(long i){return kinds[Math.toIntExact(i)];}
        byte[] padded(long i,boolean ignored){return Arrays.copyOfRange(values,Math.toIntExact(i)*8,Math.toIntExact(i)*8+8);}
        byte[] value(long i){return Arrays.copyOf(padded(i,false),LiveValue.WIDTHS[kind(i)]);}
    }
    private static LiveSnapshot decodeSnapshot(byte[] bytes)throws IOException{
        ByteArrayInputStream in=new ByteArrayInputStream(bytes);if(little(in,4)!=0x31575344L)throw new IOException("Invalid live response");little(in,8);little(in,8);long count=little(in,4);
        if(count>4096||in.available()!=count*17)throw new IOException("Invalid live refresh size");int n=(int)count;long[] a=new long[n];byte[] k=new byte[n],v=new byte[n*8];
        for(int i=0;i<n;i++){a[i]=little(in,8);int kind=in.read();if(kind<0||kind>=7)throw new IOException("Invalid live type");k[i]=(byte)kind;if(in.read(v,i*8,8)!=8)throw new EOFException();}
        return new LiveSnapshot(a,k,v);
    }

    private static final class Edit {
        final long address;
        final int kind;
        final byte[] before, after;
        final int byteOrder;final String xorKey;
        Edit(long address,int kind,byte[] before,byte[] after){this(address,kind,before,after,LiveValue.LITTLE,"");}
        Edit(long address, int kind, byte[] before, byte[] after,int byteOrder,String xorKey) {
            this.byteOrder=byteOrder;this.xorKey=xorKey;
            this.address = address; this.kind = kind;
            this.before = before.clone(); this.after = after.clone();
        }
        Edit reverse() { return new Edit(address, kind, after, before,byteOrder,xorKey); }
    }
    static { System.loadLibrary("retroshark"); }
    private static native String disassembleLivePage(byte[] bytes,int architecture,long address);
    private static native byte[] assembleLiveInstruction(int architecture,long address,String text);
    private static native String dissectLiveCode(byte[] bytes,int architecture,long address);
    private static native String scanBitfieldLive(byte[] bytes,long address,String pattern);
    private static native String dissectSymbolsLive(byte[] bytes,long address);
    private static native String inspectGraphicsLive(String maps,byte[] bytes,long address);
    private static native String compileAutoAssemblerLive(int architecture,long defaultAddr,String script);
    private interface Sender { void send(OutputStream stream) throws Exception; }
    private interface Work { Runnable run(int request) throws Exception; }

    LiveWorkspace(LiveOverlayService service, Intent target) { super(service, target); }
    void openChooseTarget(){chooseTarget();}
    boolean sameTarget(Intent intent) {return Objects.equals(pid,intent.getStringExtra("pid"))&&Objects.equals(token,intent.getStringExtra("token"))&&getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0)==intent.getIntExtra(LiveOverlayService.DISPLAY_ID,0);}
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        pid = getIntent().getStringExtra("pid");
        token = getIntent().getStringExtra("token");
        appName = getIntent().getStringExtra("name");
        baseAppName = appName;
        try { helper = HelperInstaller.install(this).getAbsolutePath(); }
        catch (IOException error) { Toast.makeText(this, error.getMessage(), Toast.LENGTH_LONG).show(); finish(); return; }
        UiStyle.applyTheme(this);
        android.content.SharedPreferences settings = getSharedPreferences("live-workspace", MODE_PRIVATE);
        liveUpdates=settings.getBoolean("liveUpdates",true);
        showTargetArch=settings.getBoolean("showTargetArch",true);
        showTargetPid=settings.getBoolean("showTargetPid",true);
        showTargetSize=settings.getBoolean("showTargetSize",true);showTargetRegion=settings.getBoolean("showTargetRegion",true);
        aligned = settings.getBoolean("aligned", true);
        writableData = settings.getBoolean("writableData", true);
        gameData = settings.getBoolean("gameData", true);regionMask=settings.getInt("regionMask",0);
        signed = settings.getBoolean("signed", false);
        memoryFormat=Math.max(0,Math.min(MemoryView.FORMAT_NAMES.length-1,settings.getInt("memoryFormat",MemoryView.BYTES)));
        memoryKind=MemoryView.FORMAT_KIND[memoryFormat]>=0?MemoryView.FORMAT_KIND[memoryFormat]:MemoryView.code(memoryFormat)?(MemoryView.FORMAT_WIDTHS[memoryFormat]==2?1:2):memoryKind;
        autoPause = settings.getBoolean("autoPause", false);
        autoPauseScan = settings.getBoolean("autoPauseScan", false);
        yaraRules=getSharedPreferences("live-analysis",MODE_PRIVATE).getString("yaraRules",yaraRules);
        NumericResults.directory=new File(getFilesDir(),"numeric-results");
        if (!getIntent().hasExtra("pid")) {
            targetValid = false; detached = true; pid = ""; token = ""; appName = "RetroShark"; baseAppName = "RetroShark";
            saved = new LiveSavedList(this, "", "");
            chooseTarget();
            return;
        }
        if (pid == null || token == null || !pid.matches("[0-9]+") || !token.matches("[0-9]+")) {
            finish(); return;
        }
        saved = new LiveSavedList(this, pid, token);
        try { saved.load(); } catch (Exception e) { message = e.getMessage(); }
        loadSession();
        loadAnalysisBaseline();
        buildWorkspace();checkpoint();
        worker.submit(()->{
            // Game-ID detection doubles as the liveness check; only if it fails is a plain maps read
            // used to tell a dead target from a detection error.
            lastGameIdCheckMs=android.os.SystemClock.uptimeMillis();
            try{refreshGameIdNow();}
            catch(Exception detection){
                try{execute("maps","0","0",null,generation);}
                catch(Exception e){runOnUiThread(()->{if(!isDestroyed()){expireTarget();}});}
            }
        });
        handler.postDelayed(freezeTick, 500);
        handler.postDelayed(liveTick, 750);
    }

    void detachOnClose(){detached=true;setResults(null);checked.clear();memoryBytes=null;closeRootSession();}
    @Override void checkpoint() { persistSession(); }
    static Intent restoreTarget(android.content.Context context) {
        if(context.getSharedPreferences("live-workspace",0).getBoolean("stopped",false))return null;
        try {
            org.json.JSONObject data = new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(new File(context.getFilesDir(),"live-session.json").toPath()),StandardCharsets.UTF_8));
            return new Intent(context,LiveOverlayService.class).putExtra("pid",data.getString("pid")).putExtra("token",data.getString("token"))
                .putExtra("name",data.getString("name")).putExtra("package",data.optString("package","")).putExtra("architecture",data.optString("architecture","unknown"))
                .putExtra("rss",data.optLong("rss",0)).putExtra(LiveOverlayService.DISPLAY_ID,data.optInt("display",0));
        } catch(Exception ignored) { return null; }
    }
    private Results persistedResults;
    private void persistSession() {
        if(detached||pid==null||token==null||getSharedPreferences("live-workspace",MODE_PRIVATE).getBoolean("stopped",false))return;
        try {
            org.json.JSONObject data=new org.json.JSONObject();
            data.put("pid",pid).put("token",token).put("name",appName).put("package",getIntent().getStringExtra("package"))
                .put("architecture",getIntent().getStringExtra("architecture")).put("rss",getIntent().getLongExtra("rss",0))
                .put("display",getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0)).put("query",queryText).put("type",typeIndex).put("page",page).put("selected",selected)
                .put("encryptedSeed",encryptedSeed).put("completedQuery",completedQuery).put("comparison",comparison).put("bigEndian",byteOrder==LiveValue.BIG).put("byteOrder",byteOrder).put("encrypted",encrypted).put("xorKey",xorKey).put("limit",firstLimit).put("limited",partialSession)
                .put("from",Long.toUnsignedString(searchFrom)).put("to",Long.toUnsignedString(searchTo)).put("module",moduleScopeName).put("elapsed",lastScanMillis);
            File binary=new File(getFilesDir(),"live-session.dsw");
            if(results!=null&&results!=persistedResults){
                // The dataset is already committed and indexed on disk; checkpoint only its identity.
                data.put("store",results.file.getName());
                persistedResults=results;
            }
            if(results!=null){data.put("results",true).put("store",results.file.getName());}else{persistedResults=null;data.put("results",false);java.nio.file.Files.deleteIfExists(binary.toPath());}
            File tmp=new File(getFilesDir(),"live-session.json.tmp");java.nio.file.Files.write(tmp.toPath(),data.toString().getBytes(StandardCharsets.UTF_8));
            java.nio.file.Files.move(tmp.toPath(),new File(getFilesDir(),"live-session.json").toPath(),java.nio.file.StandardCopyOption.ATOMIC_MOVE,java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            retireCheckpointedResults();
        }catch(Exception e){android.util.Log.w("RetroShark","Could not checkpoint session",e);}
    }
    private void loadSession() {
        try {
            File meta=new File(getFilesDir(),"live-session.json");
            org.json.JSONObject data=new org.json.JSONObject(new String(java.nio.file.Files.readAllBytes(meta.toPath()),StandardCharsets.UTF_8));
            if(!pid.equals(data.getString("pid"))||!token.equals(data.getString("token")))return;
            queryText=data.optString("query","");typeIndex=Math.max(0,Math.min(14,data.optInt("type",0)));page=Math.max(0,data.optLong("page",0));
            comparison=Math.max(0,Math.min(14,data.optInt("comparison",0)));byteOrder=data.has("byteOrder")?LiveValue.order(data.optInt("byteOrder",0)):data.optBoolean("bigEndian",false)?LiveValue.BIG:LiveValue.LITTLE;encrypted=data.optBoolean("encrypted",false);xorKey=data.optString("xorKey","");encryptedSeed=data.optString("encryptedSeed","");completedQuery=data.optString("completedQuery",queryText);
            firstLimit=data.optLong("limit",0);partialSession=data.optBoolean("limited",false);searchFrom=Long.parseUnsignedLong(data.optString("from","0"));searchTo=Long.parseUnsignedLong(data.optString("to","0"));moduleScopeName=data.optString("module","");lastScanMillis=data.optLong("elapsed",0);
            File binary=new File(getFilesDir(),"live-session.dsw");
            if(data.optBoolean("results",false)) {
                String store=data.optString("store","");
                if(!store.isEmpty())setResults(new Results(NumericResults.open(new File(NumericResults.directory,store))));
                else try(InputStream input=new FileInputStream(binary)){setResults(new Results(NumericResults.decode(input)));}
                page=Math.min(page,Math.max(0,(results.size()-1)/PAGE));selected=results.size()==0?-1:Math.max(0,Math.min(results.size()-1,data.optLong("selected",page*PAGE)));
            }
        }catch(Exception ignored){}
    }
    private String analysisSnapshotPrefix(){return "analysis-snapshot-"+pid+"-"+token+"-";}
    private File analysisBaselineFile(){return new File(getFilesDir(),"analysis-baseline-"+pid+"-"+token+".bin");}
    private void saveAnalysisBaseline(String name,byte[] bytes,long base){
        if(name==null||name.trim().isEmpty()||name.matches(".*[\\p{Cntrl}].*"))throw new IllegalArgumentException("Snapshot names must be 1–48 printable characters.");byte[] label=name.getBytes(StandardCharsets.UTF_8);if(label.length>MAX_ANALYSIS_SNAPSHOT_NAME)throw new IllegalArgumentException("Snapshot names must be 1–48 UTF-8 bytes.");
        if(bytes==null||bytes.length<1||bytes.length>MAX_ANALYSIS_RANGE)throw new IllegalArgumentException("Snapshot range must be 1–1048576 bytes.");
        if(!analysisSnapshots.containsKey(name)&&analysisSnapshots.size()>=MAX_ANALYSIS_SNAPSHOTS)throw new IllegalStateException("At most 10 named snapshots are kept per process instance.");
        final String key;
        try{key=AnalysisSnapshotStore.saveAtomic(getFilesDir(),analysisSnapshotPrefix(),name,base,bytes,MAX_ANALYSIS_RANGE,MAX_ANALYSIS_SNAPSHOT_NAME);}
        catch(IOException error){throw new IllegalStateException("Could not save analysis snapshot atomically: "+error.getMessage(),error);}
        AnalysisSnapshot prior=analysisSnapshots.put(name,new AnalysisSnapshot(name,key,base,bytes.clone()));if(prior!=null){if(prior.key.equals("legacy"))analysisBaselineFile().delete();else new File(getFilesDir(),prior.key).delete();}
        selectedAnalysisSnapshot=name;analysisBaseline=bytes.clone();analysisBaselineBase=base;analysisBaselineLength=bytes.length;
    }
    private void loadAnalysisBaseline(){
        List<AnalysisSnapshotStore.Entry> loaded=AnalysisSnapshotStore.load(getFilesDir(),analysisSnapshotPrefix(),analysisBaselineFile(),MAX_ANALYSIS_SNAPSHOTS,MAX_ANALYSIS_RANGE,MAX_ANALYSIS_SNAPSHOT_NAME);
        for(AnalysisSnapshotStore.Entry entry:loaded)analysisSnapshots.put(entry.name,new AnalysisSnapshot(entry.name,entry.key,entry.base,entry.bytes));
        if(!analysisSnapshots.isEmpty()){AnalysisSnapshot snapshot=new ArrayList<>(analysisSnapshots.values()).get(analysisSnapshots.size()-1);activateAnalysisSnapshot(snapshot);analysisText="Restored "+analysisSnapshots.size()+" read-only named snapshot(s) for this PID/start token. Selected: "+snapshot.name+". Choose Compare Baseline to reread memory.";}
    }
    private void activateAnalysisSnapshot(AnalysisSnapshot snapshot){selectedAnalysisSnapshot=snapshot.name;analysisBaseline=snapshot.bytes.clone();analysisBaselineBase=snapshot.base;analysisBaselineLength=snapshot.bytes.length;analysisBase=snapshot.base;analysisLength=snapshot.bytes.length;}
    private LinearLayout column() {
        LinearLayout view = new LinearLayout(this); view.setOrientation(LinearLayout.VERTICAL); return view;
    }
    private LinearLayout line() {
        LinearLayout view = new LinearLayout(this); view.setGravity(Gravity.CENTER_VERTICAL); return view;
    }
    private int dp(float value) { return UiStyle.dp(this, value); }
    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, toolbarButtonSize(), 1);
        p.setMargins(dp(3), dp(3), dp(3), dp(3)); return p;
    }
    private TextView text(String value, int size) {
        TextView view = new TextView(this); view.setText(value); view.setTextSize(size);
        view.setTextColor(UiStyle.WHITE);view.setGravity(Gravity.CENTER_VERTICAL); return view;
    }
    private Button button(String label, Runnable action) {
        Button view = new Button(this); view.setText(label); UiStyle.styleButton(this, view);
        int h = toolbarButtonSize();
        view.setMinHeight(h); view.setMinimumHeight(h);
        view.setMaxLines(1);
        view.setAutoSizeTextTypeUniformWithConfiguration(10, 16, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
        view.setOnClickListener(v -> action.run()); controls.add(view); return view;
    }
    private Button iconButton(String mark,String label,Runnable action){
        Button b=UiIcons.button(this,mark,label,action);controls.add(b);return b;
    }
    private LinearLayout.LayoutParams footerCell(int width){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(dp(width),toolbarButtonSize());p.setMargins(dp(3),0,dp(3),0);return p;}
    private LinearLayout.LayoutParams square(){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(dp(46),toolbarButtonSize());p.setMargins(dp(3),0,dp(3),0);return p;}
    private boolean horizontalToolbars;
    private static final boolean THOR_TOOLBAR_LAYOUT="AYN Thor".equalsIgnoreCase(android.os.Build.MODEL);
    private boolean isPortraitDisplay(){return screenHeight()>screenWidth();}
    private boolean toolbarPreferencePortrait(){return !THOR_TOOLBAR_LAYOUT&&isPortraitDisplay();}
    private boolean isBottomDisplay(){return getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0)!=0;}
    private String toolbarLayoutKey(boolean bottom,boolean portrait){
        return "horizontal-toolbars-"+(bottom?"bottom":"top")+(portrait?"-portrait":"-landscape");
    }
    private boolean horizontalToolbarsFor(boolean bottom,boolean portrait){
        return getSharedPreferences("live-workspace",0).getBoolean(toolbarLayoutKey(bottom,portrait),portrait);
    }
    private LinearLayout.LayoutParams toolbarCell(){
        int height=horizontalToolbars?dp(42):toolbarButtonSize();
        int width=horizontalToolbars?Math.min(height,Math.max(1,(screenWidth()-2*dp(2))/8-2*dp(4))):height;
        LinearLayout.LayoutParams cell=new LinearLayout.LayoutParams(width,height);
        if(horizontalToolbars)cell.setMargins(dp(4),0,dp(4),0);
        else cell.setMargins(0,dp(3),0,dp(3));
        return cell;
    }
    /** Space the controls evenly across each horizontal row. */
    private void spreadToolbarRow(LinearLayout bar){
        if(!horizontalToolbars||bar==null)return;
        ArrayList<View> items=new ArrayList<>();for(int i=0;i<bar.getChildCount();i++)items.add(bar.getChildAt(i));bar.removeAllViews();
        for(int i=0;i<items.size();i++){bar.addView(items.get(i),toolbarCell());if(i+1<items.size()){View gap=new View(this);gap.setFocusable(false);bar.addView(gap,new LinearLayout.LayoutParams(0,1,1));}}
    }
    /** Toolbar strip width: 150 px on the Thor top screen (density 2.306), the width of RetroArch's 3:2 black side bars, so the strips sit centred in the bars. */
    static int STRIP_DP_PX(android.content.Context c){return UiStyle.dp(c,65);}
    private boolean inToolbar(View view){return inside(view,leftToolbar)||inside(view,rightToolbar);}
    private float panelOpacity(){return getSharedPreferences("live-workspace",0).getInt("opacity",94)/100f;}
    @Override protected float surfaceAlpha(){return tab==0?1f:super.surfaceAlpha();}
    /** See-through toolbars: the whole overlay shares Window Opacity. Solid toolbars: only the centre panel is translucent. Settings is always 100% opaque. */
    private void applyChrome(LinearLayout surface,View[] bars,View panel){
        boolean seeThrough=seeThroughToolbars(this);
        int barFill=seeThrough?0x00000000:UiStyle.WINDOW;
        if(seeThrough){surface.setTag(null);surface.setBackgroundColor(UiStyle.WINDOW);panel.setBackground(null);panel.setAlpha(1f);}
        else{surface.setTag(SOLID_TOOLBARS);surface.setBackground(null);panel.setBackgroundColor(UiStyle.WINDOW);panel.setAlpha(tab==0?1f:panelOpacity());}
        if(horizontalToolbars){
            if(bars.length>0)bars[0].setBackground(UiStyle.edgeBar(this,barFill,UiStyle.DIVIDER,false,false,false,true));
            if(bars.length>1)bars[1].setBackground(UiStyle.edgeBar(this,barFill,UiStyle.DIVIDER,false,true,false,false));
        }else{
            if(bars.length>0)bars[0].setBackground(UiStyle.edgeBar(this,barFill,UiStyle.DIVIDER,false,false,true,false));
            if(bars.length>1)bars[1].setBackground(UiStyle.edgeBar(this,barFill,UiStyle.DIVIDER,true,false,false,false));
        }
    }
    private View toolbarCounterpart(LinearLayout bar,int index,View fallback){
        if(bar==null||bar.getChildCount()==0)return fallback;
        int clamped=Math.max(0,Math.min(bar.getChildCount()-1,index));
        for(int d=0;d<bar.getChildCount();d++){
            for(int s:new int[]{clamped+d,clamped-d}){
                if(s>=0&&s<bar.getChildCount()){
                    View c=bar.getChildAt(s);
                    if(c.isFocusable()&&c.isEnabled()&&c.getVisibility()==View.VISIBLE)return c;
                }
            }
        }
        return fallback;
    }
    private View rightToolbarAligned(View from){
        if(rightToolbar==null||from==null)return tabs[MEMORY]!=null?tabs[MEMORY]:rightToolbar;
        int[] fLoc=new int[2];from.getLocationOnScreen(fLoc);
        int fy=fLoc[1]+from.getHeight()/2;
        View best=null;int bestDist=Integer.MAX_VALUE;
        for(int i=0;i<rightToolbar.getChildCount();i++){
            View c=rightToolbar.getChildAt(i);
            if(!c.isFocusable()||!c.isEnabled()||c.getVisibility()!=View.VISIBLE)continue;
            int[] cLoc=new int[2];c.getLocationOnScreen(cLoc);
            int dist=Math.abs((cLoc[1]+c.getHeight()/2)-fy);
            if(dist<bestDist){bestDist=dist;best=c;}
        }
        return best!=null?best:(tabs[MEMORY]!=null?tabs[MEMORY]:rightToolbar);
    }
    private View focusedMemoryCell(){
        if(memoryList==null||memoryAdapter==null)return null;
        int pos=memoryAdapter.positionOf(memoryBase+memorySelected);
        int first=memoryList.getFirstVisiblePosition();
        View row=memoryList.getChildAt(pos-first);
        if(row instanceof LinearLayout&&((LinearLayout)row).getChildCount()==2){
            View cell=((LinearLayout)row).getChildAt(1);
            if(cell.isFocusable()&&cell.isShown())return cell;
        }
        return null;
    }
    private LinearLayout toolbarColumn(){
        LinearLayout strip=new LinearLayout(this){
            @Override public View focusSearch(View focused,int direction){
                boolean horizontal=horizontalToolbars;
                if((horizontal&&(direction==View.FOCUS_LEFT||direction==View.FOCUS_RIGHT))||(!horizontal&&(direction==View.FOCUS_UP||direction==View.FOCUS_DOWN))){
                    int step=(horizontal?direction==View.FOCUS_RIGHT:direction==View.FOCUS_DOWN)?1:-1;
                    int index=indexOfChild(focused);
                    if(index>=0){
                        for(int i=index+step;i>=0&&i<getChildCount();i+=step){
                            View candidate=getChildAt(i);
                            if(candidate.isFocusable()&&candidate.isEnabled()&&candidate.getVisibility()==View.VISIBLE)return candidate;
                        }
                        return focused;
                    }
                }
                if(!horizontal&&direction==View.FOCUS_RIGHT&&this==rightToolbar)return toolbarCounterpart(leftToolbar,indexOfChild(focused),focused);
                if(!horizontal&&direction==View.FOCUS_LEFT&&this==leftToolbar)return toolbarCounterpart(rightToolbar,indexOfChild(focused),focused);
                if(direction==(horizontal?View.FOCUS_UP:View.FOCUS_LEFT)&&this==rightToolbar&&tab==MEMORY&&memoryList!=null){
                    View cell=focusedMemoryCell();
                    if(cell!=null)return cell;
                }
                return super.focusSearch(focused,direction);
            }
        };
        strip.setOrientation(horizontalToolbars?LinearLayout.HORIZONTAL:LinearLayout.VERTICAL);strip.setGravity(Gravity.CENTER);if(horizontalToolbars)strip.setPadding(dp(2),dp(2),dp(2),dp(2));else strip.setPadding(0,dp(6),0,dp(6));return strip;
    }
    private ImageButton targetLogoButton(String description,Runnable action){
        ImageButton target=new ImageButton(this);target.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));target.setPadding(dp(6),dp(6),dp(6),dp(6));
        target.setScaleType(ImageView.ScaleType.FIT_CENTER);target.setAdjustViewBounds(true);target.setImageDrawable(getPackageManager().getDefaultActivityIcon());
        try {String name=getIntent().getStringExtra("package");if(name!=null&&!name.isEmpty())target.setImageDrawable(getPackageManager().getApplicationIcon(name));}catch(Exception ignored){}
        target.setDefaultFocusHighlightEnabled(false);target.setOnFocusChangeListener((v,on)->target.setBackground(UiStyle.rounded(this,on?UiStyle.SELECTED:UiStyle.TOOLBAR)));
        target.setContentDescription(description);target.setTooltipText(description);target.setOnClickListener(v->action.run());return target;
    }
    private boolean hasBottomDisplay(){
        for(android.view.Display display:getSystemService(android.hardware.display.DisplayManager.class).getDisplays())
            if(display.getDisplayId()!=0&&(display.getFlags()&android.view.Display.FLAG_PRESENTATION)!=0)return true;
        return false;
    }
    private void addScreenToggle(LinearLayout bar){
        if(hasBottomDisplay()){Button screen=iconButton(UiIcons.SCREEN_TOP,"Overlay screen",()->service.switchScreen());ProcessPicker.styleScreenButton(screen,!isBottomDisplay());bar.addView(screen,toolbarCell());}
        else if(!horizontalToolbars)bar.addView(new View(this),toolbarCell());
    }
    private boolean pickerShowing;private int pickerEpoch;
    private void buildWorkspace() {
        horizontalToolbars=horizontalToolbarsFor(isBottomDisplay(),toolbarPreferencePortrait());
        controls.clear();pickerShowing=false;pickerEpoch++;
        root=overlayRoot();
        root.setPadding(0,0,0,0);
        LinearLayout frame=line();frame.setGravity(Gravity.TOP);
        LinearLayout left=toolbarColumn();leftToolbar=left;LinearLayout right=toolbarColumn();rightToolbar=right;topToolbar=right;
        ImageButton target=targetLogoButton("Process Window",this::chooseTarget);targetButton=target;controls.add(target);
        left.addView(target,toolbarCell());
        undoButton=button("↶",this::revertLast);undoButton.setContentDescription("Undo verified write");left.addView(undoButton,toolbarCell());
        redoButton=button("↷",this::redoLast);redoButton.setContentDescription("Redo verified write");left.addView(redoButton,toolbarCell());
        Button clear=button("Clear",this::clearActiveTab);clear.setPadding(dp(2),0,dp(2),0);left.addView(clear,toolbarCell());
        Button previous=button("‹",()->pageStep(-1)),next=button("›",()->pageStep(1));previous.setContentDescription("Previous page");next.setContentDescription("Next page");left.addView(previous,toolbarCell());left.addView(next,toolbarCell());
        addScreenToggle(left);
        peekButton=createPeekButton();
        left.addView(peekButton,toolbarCell());
        ImageButton brand=brandButton();footerBrand=brand;right.addView(brand,toolbarCell());
        String[] marks={UiIcons.SETTINGS,UiIcons.SEARCH,UiIcons.SAVE,UiIcons.MEMORY,UiIcons.CHEATS,UiIcons.TARGET,UiIcons.SPEED};
        String[] names={"Settings","Search value","Save","Memory Browser","Cheat","Range","Fast-forward"};
        for(int destination:new int[]{SEARCH,MEMORY,SAVED,CHEATS,ANALYSIS,SPEED}){
            tabs[destination]=iconButton(marks[destination],names[destination],()->{if(destination==SEARCH){if(tab!=SEARCH)showTab(SEARCH);else searchDialog();}else showTab(destination);});
            singleTap(tabs[destination]);right.addView(tabs[destination],toolbarCell());
            if(!targetValid){tabs[destination].setEnabled(false);tabs[destination].setAlpha(0.35f);}
        }
        tabs[0]=iconButton(UiIcons.SETTINGS,"Settings",()->showTab(0));singleTap(tabs[0]);right.addView(tabs[0],toolbarCell());
        if(horizontalToolbars){spreadToolbarRow(left);spreadToolbarRow(right);}
        LinearLayout panel=column();centerPanel=panel;
        LinearLayout information=column();infoBar=information;information.setGravity(Gravity.CENTER_VERTICAL);information.setPadding(dp(8),dp(9),dp(8),dp(3));
        information.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,false,false,true));
        LinearLayout infoTop=line();
        status=text("",11);status.setMaxLines(1);status.setIncludeFontPadding(false);status.setAutoSizeTextTypeUniformWithConfiguration(8,11,1,android.util.TypedValue.COMPLEX_UNIT_SP);status.setGravity(Gravity.RIGHT|Gravity.CENTER_VERTICAL);
        targetStatus=text("",11);targetStatus.setIncludeFontPadding(false);targetStatus.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);targetStatus.setMaxLines(1);targetStatus.setEllipsize(android.text.TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams statusLp=new LinearLayout.LayoutParams(-2,-1);statusLp.leftMargin=dp(8);
        infoTop.addView(targetStatus,new LinearLayout.LayoutParams(0,-1,1));infoTop.addView(status,statusLp);
        LinearLayout infoBottom=line();statusSubRow=infoBottom;
        gameStatus=text("",11);gameStatus.setIncludeFontPadding(false);gameStatus.setTextColor(0xffbdbdbd);gameStatus.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);gameStatus.setMaxLines(1);gameStatus.setEllipsize(android.text.TextUtils.TruncateAt.END);
        statusDetail=text("",11);statusDetail.setIncludeFontPadding(false);statusDetail.setMaxLines(1);statusDetail.setAutoSizeTextTypeUniformWithConfiguration(8,11,1,android.util.TypedValue.COMPLEX_UNIT_SP);statusDetail.setGravity(Gravity.RIGHT|Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams detailLp=new LinearLayout.LayoutParams(-2,-1);detailLp.leftMargin=dp(8);
        infoBottom.addView(gameStatus,new LinearLayout.LayoutParams(0,-1,1));infoBottom.addView(statusDetail,detailLp);
        information.addView(infoTop,new LinearLayout.LayoutParams(-1,0,1));information.addView(infoBottom,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout.LayoutParams infoLp=new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12));infoLp.setMargins(0,0,0,0);panel.addView(information,infoLp);
        updateTargetStatus();
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setIndeterminate(true);progress.setVisibility(View.GONE);panel.addView(progress,new LinearLayout.LayoutParams(-1,dp(3)));
        content=column();content.setPadding(0,0,0,0);content.setClipChildren(true);content.setClipToPadding(true);panel.addView(content,new LinearLayout.LayoutParams(-1,0,1));
        Arrays.fill(tabCaches,null);Arrays.fill(tabDirty,false);
        panel.setPadding(0,0,0,0);
        if(horizontalToolbars){
            frame.setOrientation(LinearLayout.VERTICAL);
            frame.addView(left,new LinearLayout.LayoutParams(-1,dp(48)));
            toolbarNavHost=line();
            frame.addView(toolbarNavHost,new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12)));
            frame.addView(panel,new LinearLayout.LayoutParams(-1,0,1));
            frame.addView(right,new LinearLayout.LayoutParams(-1,dp(48)));
            toolbarNavHost.setVisibility(View.GONE);
            root.addView(frame,new LinearLayout.LayoutParams(-1,screenHeight()));
        }else{
            toolbarNavHost=null;
            frame.addView(left,new LinearLayout.LayoutParams(STRIP_DP_PX(this),-1));
            frame.addView(panel,new LinearLayout.LayoutParams(0,-1,1));
            frame.addView(right,new LinearLayout.LayoutParams(STRIP_DP_PX(this),-1));
            root.addView(frame,new LinearLayout.LayoutParams(-1,0,1));
        }
        applyChrome(root,new View[]{left,right},panel);
        setContentView(root);buildContent();updateInformation();
        if(tabs[tab]!=null){tabs[tab].setFocusableInTouchMode(true);tabs[tab].requestFocus();}
    }
    private Button createPeekButton(){
        Button peek=iconButton(UiIcons.EYE,"Hold to peek at the game",()->{});
        peek.setFocusableInTouchMode(true);
        peek.setOnKeyListener((v,code,event)->{if(code==android.view.KeyEvent.KEYCODE_BUTTON_A||code==android.view.KeyEvent.KEYCODE_DPAD_CENTER||code==android.view.KeyEvent.KEYCODE_ENTER){setWindowAlpha(event.getAction()==android.view.KeyEvent.ACTION_DOWN?0.02f:1f);return true;}return false;});
        peek.setOnFocusChangeListener((v,on)->{UiStyle.select(peek,false);if(!on)setWindowAlpha(1f);});
        peek.setOnTouchListener((v,e)->{
            if(e.getActionMasked()==MotionEvent.ACTION_DOWN){v.requestFocus();setWindowAlpha(0.02f);return true;}
            if(e.getActionMasked()==MotionEvent.ACTION_UP||e.getActionMasked()==MotionEvent.ACTION_CANCEL){setWindowAlpha(1f);v.performClick();return true;}
            return true;
        });
        return peek;
    }
    private ImageButton brandButton(){
        ImageButton brand=new ImageButton(this);brand.setImageResource(getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName()));
        brand.setScaleType(ImageView.ScaleType.FIT_CENTER);brand.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));
        brand.setPadding(dp(4),dp(4),dp(4),dp(4));brand.setContentDescription("Minimize RetroShark");brand.setTooltipText("Minimize RetroShark");brand.setOnClickListener(v->hide());
        brand.setDefaultFocusHighlightEnabled(false);brand.setOnFocusChangeListener((v,on)->brand.setBackground(UiStyle.rounded(this,on?UiStyle.SELECTED:UiStyle.TOOLBAR)));
        return brand;
    }
    @Override protected boolean onControllerScrollEdge(View viewport,int direction){
        if(busy||viewport!=resultScroll)return false;boolean next=tab==SEARCH&&results!=null&&(direction>0?(page+1)*PAGE<groups().count:page>0)||tab==SAVED&&(direction>0?(savedPage+1)*PAGE<saved.entries.size():savedPage>0)||tab==MEMORY&&memoryBytes!=null&&(direction>0||memoryBase>=512);if(!next)return false;pageStep(direction);return true;
    }
    private void pageStep(int step){
        if(tab==SEARCH&&results!=null){page=Math.max(0,Math.min(page+step,Math.max(0,(groups().count-1)/PAGE)));selected=groups().count==0?-1:groups().first(page*PAGE);renderSearch();}
        else if(tab==SAVED){savedPage=Math.max(0,Math.min(savedPage+step,Math.max(0,(saved.entries.size()-1)/PAGE)));renderSaved();}
        else if(tab==MEMORY)stepMemory(step);
        else if(tab==CHEATS&&resultScroll!=null)resultScroll.smoothScrollBy(0,step*resultScroll.getHeight());
        else if(tab==ANALYSIS&&analysisBase>=0){long delta=(long)step*analysisLength,next=analysisBase+delta;if((step>0&&Long.compareUnsigned(next,analysisBase)<=0)||(step<0&&Long.compareUnsigned(next,analysisBase)>=0)){setMessage("Analysis range reached the address limit.");return;}analysisBase=next;if(analysisBaselineBase!=analysisBase){analysisBaseline=null;analysisBaselineBase=-1;analysisBaselineLength=0;}analysisText="Analysis range moved to "+address(analysisBase)+". Choose an analysis action to reread it.";refreshAnalysisOutput();}
    }
    private void updateInformation(){
        if(status==null)return;
        String summary=results==null?"0 results":(results.read/1024)+" KiB · "+String.format(Locale.ROOT,"%.2fs",lastScanMillis/1000.0);
        String detail="";
        if(tab==SEARCH&&results!=null){
            long sel=groupSelectedCount();
            detail=(sel>1?sel+" selected · ":"")+groups().count+" results · "+(page+1)+"/"+Math.max(1,(groups().count+PAGE-1)/PAGE)+(partialSession?" (first-N limited)":"");
        }else if(tab==SPEED)summary=speedClient==null?"Speed inactive":String.format(Locale.ROOT,"%.2fx",speedClient.state().rate)+(speedClient.state().pending?" - Applying":speedClient.state().active?" - Connected":" - Inactive");
        else if(tab==MEMORY){summary=results==null?"":(results.read/1024)+" KiB";detail=memorySummary();}
        else if(tab==SAVED)summary=saved.entries.size()+" saved · "+checkedSaved.cardinality()+" selected · "+(savedPage+1)+"/"+Math.max(1,(saved.entries.size()+PAGE-1)/PAGE);
        else if(tab==CHEATS){
            summary=cheatBankStatus;
            long active=cheatHeld.keySet().stream().filter(this::cheatActive).count();
            detail=(cheatEntries.size()>CHEAT_LIMIT?CHEAT_LIMIT+" of ":"")+cheatEntries.size()+" cheats · "+active+" active";
        }
        else if(tab==ANALYSIS)summary=analysisBase<0?"Read a memory page to analyze":"Read-only tools · "+address(analysisBase)+" · "+analysisLength+" bytes";
        else if(tab==0)summary="Settings";
        // Recent messages replace the summary briefly: toasts can be suppressed for this overlay app.
        if(message!=null&&!message.isEmpty()&&android.os.SystemClock.uptimeMillis()-messageAt<MESSAGE_MS)summary=message;
        String nextSummary=summary+(busy?" · working":"");
        if(!nextSummary.contentEquals(status.getText()))status.setText(nextSummary);
        if(statusDetail!=null){if(!detail.contentEquals(statusDetail.getText()))statusDetail.setText(detail);updateInfoBottomVisibility();}
    }
    private void updateInfoBottomVisibility(){
        if(statusSubRow==null)return;
        boolean hasGame=gameStatus!=null&&gameStatus.getText().length()>0;
        boolean hasDetail=statusDetail!=null&&statusDetail.getText().length()>0;
        statusSubRow.setVisibility(hasGame||hasDetail?View.VISIBLE:View.GONE);
    }
    /** GG 102 "Skip memory areas" (per app, default Empty; Zygote): pages never populated or still shared with zygote. */
    static final String[] SKIP_MEMORY={"No","Empty","Empty; Zygote"},SKIP_MEMORY_CHOICES={"No (slow)","Empty","Empty; Zygote (default)"};
    private String skipMemoryKey(){String pkg=getIntent().getStringExtra("package");return "skipMemory:"+(pkg==null?"":pkg);}
    private int searchSkip=2;
    private int skipMemory(){return Math.max(0,Math.min(2,getSharedPreferences("live-workspace",0).getInt(skipMemoryKey(),2)));}
    private static final long MESSAGE_MS=4000;private long messageAt;private final Runnable clearMessage=this::updateInformation;
    private String memorySummary(){
        if(memoryBytes==null)return "";
        int kind=memoryFormat==MemoryView.BYTES?0:memoryKind;
        int width=LiveValue.WIDTHS[kind];long at=memoryBase+memorySelected;String value=!MemoryView.allValid(memoryValid,memorySelected,Math.min(width,memoryBytes.length-memorySelected))?"unreadable":memorySelected+width<=memoryBytes.length?LiveValue.display(Arrays.copyOfRange(memoryBytes,memorySelected,memorySelected+width),kind,at,signed,byteOrder):"crosses page";
        return address(at)+" \u00b7 "+value;
    }
    private boolean inside(View child, View parent) {
        if(child==null||parent==null)return false;android.view.ViewParent p = child.getParent();
        while (p instanceof View) {
            if (p == parent) return true; p = p.getParent();
        }
        return false;
    }
    private void rememberQuery() {
        if (query != null) queryText = query.getText().toString();
        if (type != null) typeIndex = type.getSelectedItemPosition();
    }
    private static final class TabCache {
        final LinearLayout container;
        LinearLayout rows;
        ScrollView resultScroll;
        ListView memoryList;
        MemoryRegionAdapter memoryAdapter;
        EditText query;
        Spinner type;
        Button first,next,editButton,cancelButton,pauseButton;
        final ArrayList<View> tabControls=new ArrayList<>();
        final HashMap<Long,Button> tabLiveButtons=new HashMap<>();
        TabCache(LinearLayout c){container=c;}
    }
    private final TabCache[] tabCaches=new TabCache[8];
    private final boolean[] tabDirty=new boolean[8];
    private void showTab(int destination) {
        if (busy) return;
        rememberQuery();if(tab!=0&&tab!=SPEED)lastDataTab=tab;if(destination!=0)activeHelpTopic=null;
        saveTabState(tab);
        tab = destination; setWindowAlpha(1f);
        TabCache cached=tab>=0&&tab<tabCaches.length?tabCaches[tab]:null;
        if(cached!=null&&!tabDirty[tab]&&cached.container.getParent()==content){
            if(speedClient!=null&&speedPanel==null)speedClient.listen(null);
            if(toolbarNavHost!=null)toolbarNavHost.setVisibility(tab==0?View.VISIBLE:View.GONE);
            if(infoBar!=null)infoBar.setVisibility(tab==0?View.GONE:View.VISIBLE);
            if(centerPanel!=null&&!seeThroughToolbars(this))centerPanel.setAlpha(tab==0?1f:panelOpacity());
            setWindowAlpha(1f);
            for(TabCache tc:tabCaches)if(tc!=null)tc.container.setVisibility(tc==cached?View.VISIBLE:View.GONE);
            restoreTabState(cached);
            for(int i=0;i<tabs.length;i++)if(tabs[i]!=null)UiStyle.selectTab(tabs[i],i==tab);
            updateButtons();updateInformation();
        }else{
            buildContent();
        }
        if(tabs[destination]!=null){tabs[destination].setFocusableInTouchMode(true);tabs[destination].requestFocus();}
        if ((tab == MEMORY || tab == ANALYSIS) && memoryBytes == null) {
            if (results != null && selected >= 0) readMemory(results.address(selected));
            else if (memoryBase != 0) readMemory(memoryBase);
        }
    }
    private void saveTabState(int which){
        if(which<0||which>=tabCaches.length||tabCaches[which]==null)return;
        TabCache c=tabCaches[which];c.rows=rows;c.resultScroll=resultScroll;c.memoryList=memoryList;c.memoryAdapter=memoryAdapter;c.query=query;c.type=type;
        c.first=first;c.next=next;c.editButton=editButton;c.cancelButton=cancelButton;c.pauseButton=pauseButton;
        c.tabControls.clear();for(View v:controls)if(inside(v,c.container))c.tabControls.add(v);
        c.tabLiveButtons.clear();c.tabLiveButtons.putAll(liveButtons);
    }
    private void restoreTabState(TabCache c){
        controls.removeIf(v->inside(v,content));controls.addAll(c.tabControls);
        liveButtons.clear();liveButtons.putAll(c.tabLiveButtons);
        rows=c.rows;resultScroll=c.resultScroll;memoryList=c.memoryList;memoryAdapter=c.memoryAdapter;query=c.query;type=c.type;
        first=c.first;next=c.next;editButton=c.editButton;cancelButton=c.cancelButton;pauseButton=c.pauseButton;
    }
    private void buildContent() {
        if(speedClient!=null&&speedPanel==null)speedClient.listen(null);
        if(toolbarNavHost!=null){
            if(tab==0){
                controls.removeIf(v->inside(v,toolbarNavHost));
                toolbarNavHost.removeAllViews();
            }
            toolbarNavHost.setVisibility(tab==0?View.VISIBLE:View.GONE);
        }
        LinearLayout host=content;
        if(tab>=0&&tab<tabCaches.length){
            if(tabCaches[tab]==null||tabCaches[tab].container.getParent()!=content){
                LinearLayout box=column();content.addView(box,new LinearLayout.LayoutParams(-1,-1));
                tabCaches[tab]=new TabCache(box);
            }
            host=tabCaches[tab].container;
            for(TabCache tc:tabCaches)if(tc!=null)tc.container.setVisibility(tc==tabCaches[tab]?View.VISIBLE:View.GONE);
            tabDirty[tab]=false;
        }
        controls.removeIf(v -> inside(v, content));
        liveButtons.clear();
        host.removeAllViews(); query = null; type = null;
        first = null; next = null; editButton = null; cancelButton = null;pauseButton=null;rows = null;resultScroll=null;
        LinearLayout savedContent=content;content=host;
        try{
            if(infoBar!=null)infoBar.setVisibility(tab==0?View.GONE:View.VISIBLE);
            if(centerPanel!=null&&!seeThroughToolbars(this))centerPanel.setAlpha(tab==0?1f:panelOpacity());
            setWindowAlpha(1f);
            if (tab == SEARCH) buildSearch();
            else if (tab == SAVED) buildSaved();
            else if (tab == MEMORY) buildMemory();
            else if(tab==CHEATS)buildCheats();
            else if(tab==ANALYSIS)buildAnalysis();
            else if(tab==SPEED)buildSpeed();
            else buildSettings();
        }finally{content=savedContent;}
        saveTabState(tab);
        for (int i = 0; i < tabs.length; i++) if(tabs[i]!=null) UiStyle.selectTab(tabs[i],i==tab);
        updateButtons();updateInformation();
    }
    /**
     * Gives a tab's bottom action row the Settings bottom toolbar look: toolbar fill with a top divider, 5/6 dp insets,
     * toolbar-height buttons with 3 dp gaps and single-line auto-sized labels. The row is then added to the content.
     */
    private void attachBottomBar(LinearLayout bar){styleBottomBar(bar);content.addView(bar,new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12)));}
    private void styleBottomBar(LinearLayout bar){
        bar.setGravity(Gravity.CENTER_VERTICAL);bar.setPadding(dp(5),dp(6),dp(5),dp(6));
        bar.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,true,false,false));
        for(int i=0;i<bar.getChildCount();i++){
            View child=bar.getChildAt(i);
            if(child instanceof TextView&&!(child instanceof EditText)&&child.isClickable()){TextView b=(TextView)child;b.setMaxLines(1);b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(0);b.setMinimumHeight(0);b.setPadding(dp(2),0,dp(2),0);b.setAutoSizeTextTypeUniformWithConfiguration(8,16,1,android.util.TypedValue.COMPLEX_UNIT_SP);}
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,toolbarButtonSize(),1);lp.setMargins(dp(3),0,dp(3),0);child.setLayoutParams(lp);
        }
    }
    private void actionRow(LinearLayout parent, String[] labels, Runnable[] actions) {
        LinearLayout row = line();
        for (int i = 0; i < labels.length; i++) row.addView(button(labels[i], actions[i]), weight());
        parent.addView(row);
    }
    private void listArea() {
        ScrollView scroll = new ScrollView(this);
        scroll.setClipChildren(true);scroll.setClipToPadding(true);scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);scroll.setFillViewport(true);scroll.setPadding(0,0,0,dp(4));resultScroll=scroll; rows = column(); scroll.addView(rows);
        content.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
    }
    private EditText field(String hint,String value){
        EditText f=new EditText(this){@Override public boolean onKeyPreIme(int code,android.view.KeyEvent event){Object keys=getTag(PRE_IME_KEYS);if(keys instanceof View.OnKeyListener&&((View.OnKeyListener)keys).onKey(this,code,event))return true;return super.onKeyPreIme(code,event);}};f.setTextColor(UiStyle.WHITE);f.setHintTextColor(0xffaaaaaa);f.setHint(hint);f.setSingleLine(true);
        android.graphics.drawable.StateListDrawable box=new android.graphics.drawable.StateListDrawable();box.addState(new int[]{android.R.attr.state_focused},UiStyle.rounded(this,UiStyle.SELECTED));box.addState(new int[0],UiStyle.rounded(this,UiStyle.TOOLBAR));f.setBackgroundTintList(null);f.setBackground(box);f.setTextColor(new android.content.res.ColorStateList(new int[][]{new int[]{android.R.attr.state_focused},new int[0]},new int[]{UiStyle.BLACK,UiStyle.WHITE}));f.setPadding(dp(8),dp(4),dp(8),dp(4));f.setMinimumHeight(dp(44));f.setDefaultFocusHighlightEnabled(false);f.setText(value);f.setSelectAllOnFocus(false);f.setShowSoftInputOnFocus(false);f.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(256)});return f;
    }
    private UiToggleButton check(String title){return new UiToggleButton(this,title+" · Off",title+" · On",false);}
    private ScrollView toggleList(String[] labels,boolean[] values,UiToggleButton[] buttons){
        LinearLayout list=column();
        for(int i=0;i<labels.length;i++){
            final int index=i;
            UiToggleButton toggle=new UiToggleButton(this,labels[i]+" · Off",labels[i]+" · On",values[i]);
            toggle.setOnCheckedChangeListener((v,on)->values[index]=on);
            buttons[i]=toggle;
            list.addView(toggle);
        }
        ScrollView scroll=new ScrollView(this);
        scroll.addView(list);
        return scroll;
    }
    private void singleTap(View view){view.setOnTouchListener((v,e)->{if(e.getActionMasked()==MotionEvent.ACTION_DOWN){v.requestFocus();v.setPressed(true);return true;}if(e.getActionMasked()==MotionEvent.ACTION_UP){boolean inside=e.getX()>=0&&e.getX()<=v.getWidth()&&e.getY()>=0&&e.getY()<=v.getHeight();v.setPressed(false);if(inside)v.performClick();return true;}if(e.getActionMasked()==MotionEvent.ACTION_CANCEL){v.setPressed(false);return true;}return true;});}
    private LinearLayout valueLine(EditText input,Button operation){LinearLayout row=line();row.addView(text("Value",14),new LinearLayout.LayoutParams(dp(44),dp(44)));operation.setMinWidth(0);operation.setMinimumWidth(0);operation.setPadding(dp(4),0,dp(4),0);LinearLayout.LayoutParams op=new LinearLayout.LayoutParams(dp(44),dp(44));op.rightMargin=dp(6);row.addView(operation,op);row.addView(input,new LinearLayout.LayoutParams(0,dp(44),1));return row;}
    private LinearLayout titleLine(String title,Runnable history){LinearLayout row=line();row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(16),dp(12),dp(16),dp(8));TextView label=text(title,20);label.setMaxLines(2);row.addView(label,new LinearLayout.LayoutParams(0,-2,1));if(history!=null){LinearLayout.LayoutParams helpSize=new LinearLayout.LayoutParams(dp(62),dp(44));helpSize.rightMargin=dp(8);row.addView(button("Help",this::integerHelp),helpSize);row.addView(button("History",history),new LinearLayout.LayoutParams(dp(86),dp(44)));}return row;}
    private TextView limitCell(String value,boolean numeric){TextView cell=text(value,numeric?12:13);cell.setPadding(dp(8),dp(8),dp(8),dp(8));cell.setGravity(Gravity.CENTER_VERTICAL);if(numeric)cell.setTypeface(android.graphics.Typeface.MONOSPACE);return cell;}
    private void integerHelp(){
        LinearLayout body=column();body.setPadding(0,dp(4),0,dp(8));
        LinearLayout header=line();TextView heading=text("Type / Maximum",11);heading.setGravity(Gravity.CENTER);LinearLayout.LayoutParams labelSize=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),dp(27));labelSize.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);header.addView(heading,labelSize);header.addView(new MemoryRowButton.Header(this),new LinearLayout.LayoutParams(0,dp(27),1));body.addView(header);
        LinearLayout table=column();
        for(String[] entry:IntegerLimits.rows())for(boolean signedMax:new boolean[]{true,false}){LinearLayout row=line();TextView label=text(entry[0]+" · "+(signedMax?"Signed":"Unsigned")+"\n"+entry[signedMax?2:4],11);label.setGravity(Gravity.CENTER);label.setMaxLines(2);label.setAutoSizeTextTypeUniformWithConfiguration(8,11,1,android.util.TypedValue.COMPLEX_UNIT_SP);label.setPadding(dp(2),dp(2),dp(2),dp(2));label.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));LinearLayout.LayoutParams left=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),dp(34));left.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);row.addView(label,left);
            byte[] bytes=IntegerLimits.memoryBytes(entry,signedMax);MemoryRowButton data=new MemoryRowButton(this,bytes,0,false,false,-1,index->{});data.setFocusable(false);data.setFocusableInTouchMode(false);data.setClickable(false);data.setContentDescription(entry[0]+" "+(signedMax?"signed":"unsigned")+" maximum "+entry[signedMax?2:4]+", "+entry[signedMax?3:5]+", little-endian bytes");row.addView(data,new LinearLayout.LayoutParams(0,dp(34),1));LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);size.topMargin=dp(4);table.addView(row,size);}
        table.addView(limitCell("Little-endian bytes are shown, just like the memory editor. Blank columns are outside that field. Word 500 is F4 01.\n\nAll-one bits mean the unsigned maximum or signed -1. Games may treat -1 specially and impose lower limits. A wider write also changes neighboring bytes.",false));
        ScrollView scroll=new ScrollView(this);scroll.setClipToPadding(true);scroll.addView(table);body.addView(scroll,new LinearLayout.LayoutParams(-1,Math.min((dp(34)+dp(4))*8,screenHeight()-dp(165))));
        AlertDialog help=new AlertDialog.Builder(this).setCustomTitle(titleLine("Integer Limits · Little Endian",null)).setView(body).setPositiveButton("Close",null).create();showDialog(help);help.getWindow().setLayout(screenWidth()-2*dp(MemoryRowButton.SIDE_INSET_DP),android.view.ViewGroup.LayoutParams.WRAP_CONTENT);
    }
    private LinearLayout.LayoutParams formCell(float weight){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,dp(44),weight);p.setMargins(0,dp(3),dp(6),dp(3));return p;}
    private Spinner spinner(String[] labels,int selection){
        Spinner s=new Spinner(this){@Override public boolean performClick(){choices("Choose Option",labels,index->setSelection(index));return true;}};s.setDefaultFocusHighlightEnabled(false);s.setOnFocusChangeListener((v,on)->{android.graphics.drawable.GradientDrawable background=UiStyle.rounded(this,UiStyle.TOOLBAR);if(on)background.setStroke(dp(2),UiStyle.SELECTED);s.setBackground(background);});s.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));s.setSelection(selection);return s;
    }
    private LinearLayout keyboardForm(LinearLayout form,EditText value,EditText[] fields){
        LinearLayout split=column();split.setPadding(dp(12),0,dp(12),dp(12));form.setGravity(Gravity.TOP);
        for(int i=0;i<form.getChildCount();i++){View child=form.getChildAt(i);android.view.ViewGroup.LayoutParams raw=child.getLayoutParams();LinearLayout.LayoutParams lp=raw instanceof LinearLayout.LayoutParams?(LinearLayout.LayoutParams)raw:new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(2);lp.bottomMargin=dp(2);child.setLayoutParams(lp);}
        int height=Math.max(dp(230),Math.min(dp(380),screenHeight()-dp(110)));ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.addView(form);
        if(ValueKeyboard.system(this)){modalKeyboard=null;for(EditText f:fields){f.setShowSoftInputOnFocus(true);f.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_DONE|android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI);}split.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));return split;}
        split.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        ValueKeyboard keyboard=new ValueKeyboard(this,value,()->history(value));for(EditText f:fields)keyboard.track(f);modalKeyboard=keyboard;split.addView(keyboard.view,new LinearLayout.LayoutParams(-1,Math.round(height*.55f)));return split;
    }
    private void fitBetweenToolbars(AlertDialog dialog){
        if(dialog==null||dialog.getWindow()==null)return;
        android.view.Window window=dialog.getWindow();
        int width=valueDialogWidth(),height=valueDialogHeight();
        android.view.WindowManager.LayoutParams lp=window.getAttributes();
        lp.layoutInDisplayCutoutMode=android.view.WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS;
        lp.setFitInsetsTypes(0);
        lp.gravity=Gravity.TOP|Gravity.CENTER_HORIZONTAL;
        lp.y=valueDialogTop();
        lp.width=width;
        lp.height=height;
        if(ValueKeyboard.system(this)){
            window.setDecorFitsSystemWindows(false);
            lp.flags&=~android.view.WindowManager.LayoutParams.FLAG_FULLSCREEN;
            lp.softInputMode=android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE
                |android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE;
        }
        window.setAttributes(lp);
        window.setLayout(width,height);
    }
    /** Value dialogs open directly beneath the game information bar. */
    private int valueDialogTop(){
        int fallback=horizontalToolbars?dp(48):dp(9);
        if(infoBar==null||!infoBar.isShown()||infoBar.getHeight()==0)return fallback;
        int[] at=new int[2];infoBar.getLocationOnScreen(at);
        return Math.max(fallback,Math.min(screenHeight()-dp(200),at[1]+infoBar.getHeight()));
    }
    private int valueDialogHeight(){
        // Vertical toolbars: run to the bottom edge so no results show beneath the window. Horizontal: stop at the bottom toolbar.
        int bottom=horizontalToolbars?dp(48):0;
        return Math.max(1,screenHeight()-valueDialogTop()-bottom);
    }
    private int valueDialogWidth(){return Math.max(1,screenWidth()-(horizontalToolbars?0:2*STRIP_DP_PX(this)));}
    private LinearLayout valueTitle(String title,Runnable history){LinearLayout row=line();row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(5),dp(6),dp(5),dp(6));row.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,true,false,false));TextView label=text(title,17);label.setIncludeFontPadding(false);label.setPadding(dp(2),0,dp(2),0);label.setMaxLines(2);label.setAutoSizeTextTypeUniformWithConfiguration(10,17,1,android.util.TypedValue.COMPLEX_UNIT_SP);LinearLayout.LayoutParams lab=new LinearLayout.LayoutParams(0,toolbarButtonSize(),1);lab.setMargins(dp(3),0,dp(3),0);row.addView(label,lab);if(history!=null){LinearLayout.LayoutParams help=new LinearLayout.LayoutParams(dp(54),toolbarButtonSize());help.setMargins(dp(3),0,dp(3),0);row.addView(titleAction("Help",this::integerHelp),help);LinearLayout.LayoutParams hp=new LinearLayout.LayoutParams(dp(64),toolbarButtonSize());hp.setMargins(dp(3),0,dp(3),0);row.addView(titleAction("History",history),hp);}return row;}
    private LinearLayout valueDialogBody(LinearLayout form,EditText value,EditText[] fields,LinearLayout footer){
        LinearLayout body=column();
        body.setMinimumHeight(valueDialogHeight());
        body.addView(keyboardForm(form,value,fields),new LinearLayout.LayoutParams(-1,0,1));
        body.addView(footer,new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12)));
        if(ValueKeyboard.system(this))body.setOnApplyWindowInsetsListener((v,insets)->{
            int keyboard=insets.getInsets(android.view.WindowInsets.Type.ime()).bottom;
            if(v.getPaddingBottom()!=keyboard)v.setPadding(0,0,0,keyboard);
            return insets;
        });
        return body;
    }
    private Button titleAction(String label,Runnable action){Button b=new Button(this);UiStyle.styleButton(this,b);b.setText(label);b.setOnClickListener(v->action.run());b.setMinWidth(0);b.setMinimumWidth(0);b.setPadding(0,0,0,0);b.setMaxLines(1);b.setAutoSizeTextTypeUniformWithConfiguration(8,16,1,android.util.TypedValue.COMPLEX_UNIT_SP);return b;}
    private Button appendValueAction(LinearLayout footer,String label,int width,int count){
        Button action=titleAction(label,()->{});
        int maxWidth=Math.max(dp(26),(valueDialogWidth()-dp(154))/count);
        LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(Math.min(maxWidth,dp(width+24)),toolbarButtonSize());
        size.setMargins(dp(3),0,dp(3),0);
        footer.addView(action,size);
        return action;
    }
    private ValueKeyboard modalKeyboard;
    /** View tag holding a value dialog's controller keys, seen by its fields before the system keyboard (Gboard can consume gamepad Start). */
    private static final int PRE_IME_KEYS=0x7f0b0103;
    private static void collectEditTexts(View view,ArrayList<EditText> out){if(view instanceof EditText)out.add((EditText)view);else if(view instanceof android.view.ViewGroup){android.view.ViewGroup group=(android.view.ViewGroup)view;for(int i=0;i<group.getChildCount();i++)collectEditTexts(group.getChildAt(i),out);}}
    private void modalKeys(AlertDialog dialog,Runnable submit){final int symbolKey=getSharedPreferences("controller-map",0).getInt("key23",104);View.OnKeyListener startKey=(v,code,event)->{if(code!=android.view.KeyEvent.KEYCODE_BUTTON_START)return false;if(!dialog.isShowing())return false;if(event.getAction()==android.view.KeyEvent.ACTION_DOWN&&event.getRepeatCount()==0)submit.run();return true;};if(dialog.getWindow()!=null){ArrayList<EditText> own=new ArrayList<>();collectEditTexts(dialog.getWindow().getDecorView(),own);for(EditText f:own)f.setTag(PRE_IME_KEYS,startKey);}if(modalKeyboard!=null)modalKeyboard.setActions(submit,dialog::cancel);else if(dialog.getWindow()!=null){ArrayList<EditText> fields=new ArrayList<>();collectEditTexts(dialog.getWindow().getDecorView(),fields);for(EditText f:fields)f.setOnEditorActionListener((v,action,event)->{if(action==android.view.inputmethod.EditorInfo.IME_ACTION_DONE||event!=null&&event.getKeyCode()==android.view.KeyEvent.KEYCODE_ENTER&&event.getAction()==android.view.KeyEvent.ACTION_DOWN){submit.run();return true;}return false;});}dialog.setOnKeyListener((d,code,event)->{if(code==symbolKey){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN&&event.getRepeatCount()==0&&modalKeyboard!=null)modalKeyboard.toggleSymbols();return true;}if(service.handleControllerKey(event))return true;if(dispatchMappedDialogKey(dialog,event))return true;if(code==android.view.KeyEvent.KEYCODE_BUTTON_START){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN&&event.getRepeatCount()==0)submit.run();return true;}if(code==android.view.KeyEvent.KEYCODE_BUTTON_X){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN&&modalKeyboard!=null)modalKeyboard.backspace();return true;}if((code==android.view.KeyEvent.KEYCODE_BUTTON_B||code==android.view.KeyEvent.KEYCODE_BACK)&&event.getAction()==android.view.KeyEvent.ACTION_UP){dialog.cancel();return true;}return false;});}

    private Button squareTypeButton(String label,int color,Runnable action){
        Button b=button(label,action);b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(0);b.setMinimumHeight(0);b.setPadding(0,0,0,0);b.setTextColor(color);
        return b;
    }
    private LinearLayout.LayoutParams squareTypeCell(){
        int size=Math.min(dp(34),Math.max(dp(18),(valueDialogWidth()-dp(90))/9-2*dp(2)));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(size,size);lp.setMargins(dp(2),dp(2),dp(2),dp(2));return lp;
    }
    private LinearLayout dataTypeRow(){
        LinearLayout row=line();
        TextView label=text("Data type",13);
        label.setGravity(Gravity.CENTER_VERTICAL);
        label.setPadding(0,0,dp(4),0);
        label.setMaxLines(1);
        // Same width as the "Value" label plus the comparison button, so the type buttons start under the input box.
        row.addView(label,new LinearLayout.LayoutParams(dp(44)+dp(44)+dp(6),dp(36)));
        return row;
    }
    private int fastAlignStride = 0;
    private String fastLastDigits = "";
    private String protFlags = "";
    private final ArrayList<PointerScanner.Chain> lastPointerChains = new ArrayList<>();

    private void searchDialog(){
        if(busy)return;
        LinearLayout form=column();
        TextView searchInfo=text("",12);searchInfo.setMaxLines(2);searchInfo.setPadding(dp(2),0,dp(2),dp(2));form.addView(searchInfo);
        // Byte order comes from the detected game (GameCube/Wii are big endian); every New Search uses it.
        final int gameOrder=detectedByteOrder();
        EditText value=field("",queryText);value.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(65536)});
        final int[] operation={comparison};String[] operators={"=","\u2265","\u2264","\u2260","Up","Down","Diff","Same","?","~","~~","Delta","Delta ≠","Delta >","Delta <"};String[] descriptions={"Equal","Greater or equal","Less or equal","Not equal","Increased","Decreased","Changed","Unchanged","Unknown initial value","Between (lower~upper)","Outside (lower~~upper)","Exact Change / Change Range","Not This Change / Change Range","Change Greater Than","Change Less Than"};
        Button compare=button(operators[operation[0]],()->{});compare.setContentDescription(descriptions[operation[0]]);compare.setOnClickListener(v->choices("Search Comparison",descriptions,which->{operation[0]=which;compare.setText(operators[which]);compare.setContentDescription(descriptions[which]);}));
        final int[] selectedType={Math.min(typeIndex,LiveValue.TYPES.length-1)};
        final int[] selectedMask={typeIndex>=1&&typeIndex<=7?(1<<(typeIndex-1)):typeMask};
        form.addView(valueLine(value,compare));
        LinearLayout typeRow=dataTypeRow();
        final Button[] typeButtons=new Button[8];
        final Button textType=squareTypeButton("T",UiStyle.WHITE,()->{});
        Runnable syncSearchType=()->{
            int sel=selectedType[0];int mask=selectedMask[0];
            boolean multi=sel==0&&mask>0&&mask<127;
            for(int j=0;j<8;j++){
                int c=j==0?UiStyle.WHITE:TYPE_COLORS[j-1];
                boolean on=j==0?(sel==0&&!multi):(sel==j||(sel==0&&(mask&(1<<(j-1)))!=0));
                UiStyle.select(typeButtons[j],on);
                typeButtons[j].setTextColor(on&&j==0?UiStyle.BLACK:c);
            }
            boolean isText=sel>=9;
            UiStyle.select(textType,isText);
            textType.setText(sel==10?"T16":"T");
            textType.setTextColor(isText?UiStyle.BLACK:UiStyle.WHITE);
            if(multi){
                StringBuilder sb=new StringBuilder("Types: ");
                for(int k=0;k<7;k++)if((mask&(1<<k))!=0){if(sb.length()>7)sb.append(", ");sb.append(LiveValue.TYPES[k+1]);}
                searchInfo.setText(sb.toString());
            }else if(sel==0){
                int fit=NumericFields.fittingKind(value.getText().toString());
                searchInfo.setText(fit>=0?"Auto · Fits "+LiveValue.TYPES[fit+1]+" ("+NumericFields.editRange(fit)+")":"Auto · Matches integer or decimal types");
            }else if(sel<=7){
                int k=sel-1;
                searchInfo.setText(LiveValue.TYPES[sel]+" · "+LiveValue.WIDTHS[k]+" byte"+(LiveValue.WIDTHS[k]==1?"":"s")+" · "+NumericFields.editRange(k));
            }else if(sel==8){
                searchInfo.setText(LiveValue.TYPES[sel]+" · Hex byte sequence");
            }else{
                searchInfo.setText(LiveValue.TYPES[sel]+" · Text sequence");
            }
            if(sel<8)searchInfo.append(" · "+LiveValue.ORDER_NAMES[gameOrder]);
        };
        for(int t=0;t<8;t++){
            final int ti=t;String lbl=t==0?"A":TYPE_INITIALS[t-1];int col=t==0?UiStyle.WHITE:TYPE_COLORS[t-1];
            Button tb=squareTypeButton(lbl,col,()->{
                if(ti==0){selectedType[0]=0;selectedMask[0]=0;}
                else{
                    int bit=1<<(ti-1);
                    int next=(selectedType[0]>=8||selectedType[0]==0&&selectedMask[0]==0)?bit:(selectedMask[0]^bit);
                    if(next==0||next==127){selectedType[0]=0;selectedMask[0]=0;}
                    else if(Integer.bitCount(next)==1){selectedType[0]=Integer.numberOfTrailingZeros(next)+1;selectedMask[0]=next;}
                    else{selectedType[0]=0;selectedMask[0]=next;}
                }
                syncSearchType.run();
            });
            tb.setOnFocusChangeListener((v,on)->{int sel=selectedType[0],mask=selectedMask[0];boolean multi=sel==0&&mask>0&&mask<127;boolean active=ti==0?(sel==0&&!multi):(sel==ti||(sel==0&&(mask&(1<<(ti-1)))!=0));tb.setBackground(UiStyle.rounded(this,on||active?UiStyle.SELECTED:UiStyle.TOOLBAR));tb.setTextColor((on||active)&&ti==0?UiStyle.BLACK:col);});
            typeButtons[t]=tb;typeRow.addView(tb,squareTypeCell());
        }
        textType.setContentDescription("Text UTF-8 or UTF-16LE");
        textType.setOnClickListener(v->{selectedMask[0]=0;selectedType[0]=selectedType[0]==9?10:9;syncSearchType.run();});
        textType.setOnFocusChangeListener((v,on)->{boolean isText=selectedType[0]>=9;textType.setBackground(UiStyle.rounded(this,on||isText?UiStyle.SELECTED:UiStyle.TOOLBAR));textType.setTextColor(on||isText?UiStyle.BLACK:UiStyle.WHITE);});
        typeRow.addView(textType,squareTypeCell());
        form.addView(typeRow);
        value.addTextChangedListener(new android.text.TextWatcher(){public void beforeTextChanged(CharSequence t,int a,int b,int c){}public void onTextChanged(CharSequence t,int a,int b,int c){}public void afterTextChanged(android.text.Editable t){if(selectedType[0]==0)syncSearchType.run();}});
        syncSearchType.run();
        // Byte order follows the detected emulator profile; there is no manual toggle.
        if(results==null||results.size()==0)byteOrder=gameOrder;
        final int[] endian={byteOrder};LinearLayout encodingRow=line();UiToggleButton encoded=new UiToggleButton(this,"Not Encrypted","Encrypted",encrypted);encodingRow.addView(encoded,formCell(1));form.addView(encodingRow);
        EditText key=field("Optional Known XOR Key; Blank = Infer Changes",xorKey);form.addView(key);key.setVisibility(encoded.isChecked()?View.VISIBLE:View.GONE);encoded.setOnCheckedChangeListener((v,on)->key.setVisibility(on?View.VISIBLE:View.GONE));
        LinearLayout limitRow=line();TextView limitLabel=text("Only The First N Results:",13);limitLabel.setGravity(Gravity.CENTER);limitRow.addView(limitLabel,new LinearLayout.LayoutParams(dp(176),dp(44)));
        EditText maximum=field("All",firstLimit==0?"":Long.toString(firstLimit));maximum.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);maximum.setShowSoftInputOnFocus(false);limitRow.addView(maximum,new LinearLayout.LayoutParams(0,dp(44),1));form.addView(limitRow);
        Button scope=button("In All Memory",()->{});form.addView(scope,new LinearLayout.LayoutParams(-1,dp(44)));
        LinearLayout fastRow=line();
        final int[] fastAlignment={fastAlignStride};final String[] fastDigits={fastLastDigits},protection={protFlags};
        Button fastBtn=button(fastScanLabel(fastAlignment[0],fastDigits[0]),()->{});
        Button protBtn=button(protectionLabel(protection[0]),()->{});
        fastBtn.setOnClickListener(v->choices("Fast Scan Mode",new String[]{"No fast scan","Align by 1 byte","Align by 2 bytes","Align by 4 bytes","Align by 8 bytes","Align by 16 bytes","Custom alignment…","Match last hex digits…"},w->{int[] vals={0,1,2,4,8,16};if(w<6){fastAlignment[0]=vals[w];fastDigits[0]="";fastBtn.setText(fastScanLabel(fastAlignment[0],fastDigits[0]));}else if(w==6)editFastAlignment(fastBtn,fastAlignment,fastDigits);else editFastLastDigits(fastBtn,fastAlignment,fastDigits);}));
        protBtn.setOnClickListener(v->{String[] states={"Any","Required","Excluded"},values={"","w","W"},exec={"","x","X"},cow={"","c","C"};ArrayList<String> labels=new ArrayList<>(),codes=new ArrayList<>();for(int a=0;a<3;a++)for(int b=0;b<3;b++)for(int c=0;c<3;c++){labels.add("Writable: "+states[a]+" · Executable: "+states[b]+" · Copy-on-write: "+states[c]);codes.add(values[a]+exec[b]+cow[c]);}choices("Memory Protection Flags",labels.toArray(new String[0]),i->{protection[0]=codes.get(i);protBtn.setText(protectionLabel(protection[0]));});});
        fastRow.addView(fastBtn,formCell(1));fastRow.addView(protBtn,formCell(1));form.addView(fastRow);
        final boolean[] chosen={writableData,gameData};final long[] bounds={searchFrom,searchTo};final int[] regions={regionMask};final String[] moduleChoice={moduleScopeName};
        scope.setText(ModuleScanScope.label(moduleScopeName,bounds,regionMask!=0?"Regions: "+MemoryRegions.labels(regionMask):writableData?"Writable Memory":"In All Memory"));
        scope.setOnClickListener(v->choices("Memory scope",new String[]{"Game data","All writable memory","All readable memory","Address range","Emulator RAM candidates","Memory Regions","Module mappings"},which->{
            if(which<3){moduleChoice[0]="";regions[0]=which==0?MemoryRegions.GAME:0;chosen[0]=which==1;chosen[1]=false;bounds[0]=bounds[1]=0;scope.setText(which==0?"Regions: "+MemoryRegions.labels(regions[0]):which==1?"Writable Memory":"In All Memory");}
            else if(which==3){rangeDialog(bounds,scope,moduleChoice);}
            else if(which==4){moduleChoice[0]="";emulatorDialog((start,end)->{bounds[0]=start;bounds[1]=end;scope.setText("Selected RAM candidate");});}
            else if(which==5){moduleChoice[0]="";regionDialog(regions[0],mask->{regions[0]=mask;chosen[0]=chosen[1]=false;scope.setText("Regions: "+MemoryRegions.labels(mask));});}
            else selectModuleScope(scope,chosen,bounds,regions,moduleChoice);
        }));
        LinearLayout title=valueTitle("Enter Search Value",()->history(value));
        Button newSearch=appendValueAction(title,"New Search",72,3);
        Button cancelSearch=appendValueAction(title,"Cancel",48,3);
        Button refineSearch=appendValueAction(title,"Refine",48,3);
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert)
            .setView(valueDialogBody(form,value,new EditText[]{value,key,maximum},title)).create();
        showDialog(dialog);fitBetweenToolbars(dialog);
        java.util.function.Consumer<Boolean> submit=refine->{
            try {
                String input=value.getText().toString();int type=selectedType[0];int mask=type==0?selectedMask[0]:0;
                if(!SearchSyntax.text(input)&&type<8&&!input.contains(";")){int suffix=NumericFields.typeSuffix(input);if(suffix>=0){type=suffix;mask=0;input=input.substring(0,input.length()-1).trim();}}
                boolean textBaseline=type>=8&&(SearchSyntax.text(input)||input.trim().equals("?"));
                input=operation[0]>=4&&operation[0]<=8&&!textBaseline?"0":SearchSyntax.normalize(input,type);
                String rawKey=key.getText().toString().trim();
                if(encoded.isChecked()&&!rawKey.isEmpty()){java.math.BigInteger k=new java.math.BigInteger(rawKey);if(k.signum()<0||k.bitLength()>64)throw new IllegalArgumentException("Enter an unsigned64-bit known XOR key.");}
                long limit=maximum.getText().toString().trim().isEmpty()?0:Long.parseLong(maximum.getText().toString().trim());
                if(limit<0)throw new IllegalArgumentException("N must be positive, or blank for all results.");
                if(!refine&&(operation[0]>=4&&operation[0]<=7||operation[0]>=11))throw new IllegalArgumentException("Start with Unknown or an exact search, then refine.");
                if(refine&&operation[0]==8)throw new IllegalArgumentException("Unknown starts a new baseline. Choose a refinement comparison.");
                // A New Search always takes the detected game's byte order, even when older results used another one.
                if(!refine)endian[0]=gameOrder;
                boolean changed=regionMask!=regions[0]||!Objects.equals(moduleScopeName,moduleChoice[0])||fastAlignment[0]!=fastAlignStride||!Objects.equals(fastDigits[0],fastLastDigits)||!Objects.equals(protection[0],protFlags)||byteOrder!=endian[0]||encrypted!=encoded.isChecked()||!Objects.equals(xorKey,rawKey)||searchFrom!=bounds[0]||searchTo!=bounds[1]||writableData!=chosen[0]||gameData!=chosen[1]||typeIndex!=type||typeMask!=mask;
                if(refine&&(results==null||changed))throw new IllegalArgumentException("Use New Search after changing type, byte order, encoding or memory scope.");
                queryText=input;typeIndex=type;typeMask=mask;byteOrder=endian[0];comparison=operation[0];encrypted=encoded.isChecked();xorKey=rawKey;firstLimit=limit;
                regionMask=regions[0];getSharedPreferences("live-workspace",0).edit().putInt("regionMask",regionMask).apply();writableData=chosen[0];gameData=chosen[1];searchFrom=bounds[0];searchTo=bounds[1];moduleScopeName=moduleChoice[0];fastAlignStride=fastAlignment[0];fastLastDigits=fastDigits[0];protFlags=protection[0];
                if(changed&&!refine){setResults(null);checked.clear();selected=-1;}
                dialog.dismiss();tab=SEARCH;buildContent();scan(refine);
            }catch(Exception e){Toast.makeText(this,e.getMessage()==null?"Invalid input.":e.getMessage(),Toast.LENGTH_LONG).show();}
        };
        newSearch.setOnClickListener(v->submit.accept(false));
        cancelSearch.setOnClickListener(v->dialog.cancel());
        boolean canRefine=results!=null&&results.size()>0;
        refineSearch.setEnabled(canRefine);
        refineSearch.setOnClickListener(v->submit.accept(true));
        modalKeys(dialog,()->submit.accept(canRefine));value.requestFocus();value.selectAll();if(modalKeyboard!=null)modalKeyboard.focusKey("1");
    }
    private void regionDialog(int current,java.util.function.IntConsumer apply){task("Reading process regions...",false,request->{String catalog=new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8);long[] sizes=MemoryRegions.sizes(catalog);return ()->{boolean[] chosen=new boolean[15];byte[] selected=MemoryRegions.selections(current==0?MemoryRegions.GAME:current);String[] labels=new String[15];for(int i=0;i<15;i++){chosen[i]=selected[i]!=0;labels[i]=MemoryRegions.SHORT[i]+": "+MemoryRegions.NAMES[i]+" · "+String.format(Locale.ROOT,"%.2f MiB",sizes[i]/1048576.0);}
        UiToggleButton[] toggles=new UiToggleButton[chosen.length];
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Process Memory Regions").setView(toggleList(labels,chosen,toggles)).setNeutralButton("All Readable",null).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);dialog.getButton(-3).setOnClickListener(v->{for(UiToggleButton toggle:toggles)toggle.setChecked(true);});dialog.getButton(-1).setOnClickListener(v->{int mask=0;for(int i=0;i<15;i++)if(chosen[i])mask|=MemoryRegions.FLAGS[i];if(mask==0){Toast.makeText(this,"Select at least one region.",Toast.LENGTH_SHORT).show();return;}apply.accept(mask);dialog.dismiss();});};});}
    private void editFastAlignment(Button button,int[] alignment,String[] digits){EditText input=field("Address alignment divisor (1–4096)",alignment[0]>0?Integer.toString(alignment[0]):"4");LinearLayout form=column();form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Custom Fast Scan Alignment").setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);Runnable apply=()->{try{int value=Integer.parseInt(input.getText().toString().trim());if(value<1||value>4096)throw new NumberFormatException();alignment[0]=value;digits[0]="";button.setText(fastScanLabel(alignment[0],digits[0]));dialog.dismiss();}catch(NumberFormatException e){Toast.makeText(this,"Alignment must be a decimal divisor from 1 to 4096.",Toast.LENGTH_LONG).show();}};dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->apply.run());modalKeys(dialog,apply);input.requestFocus();input.selectAll();}
    private void editFastLastDigits(Button button,int[] alignment,String[] digits){EditText input=field("Hex address suffix (1–16 digits)",digits[0]);input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(16)});LinearLayout form=column();form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Fast Scan: Last Hex Digits").setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);Runnable apply=()->{String value=input.getText().toString().trim();if(!value.matches("(?i)[0-9a-f]{1,16}")){Toast.makeText(this,"Enter 1 to 16 hexadecimal suffix digits.",Toast.LENGTH_LONG).show();return;}digits[0]=value.toLowerCase(Locale.ROOT);alignment[0]=0;button.setText(fastScanLabel(alignment[0],digits[0]));dialog.dismiss();};dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->apply.run());modalKeys(dialog,apply);input.requestFocus();input.selectAll();}
    private static String fastScanLabel(int alignment,String digits){return NativeLogic.liveWorkspaceFastScanLabel(alignment,digits);}
    private static String protectionLabel(String flags){return NativeLogic.liveWorkspaceProtectionLabel(flags);}
    private void rangeDialog(long[] bounds,Button label,String[] moduleChoice){
        LinearLayout form=column();EditText from=field("Start address (hex)",bounds[0]==0?"":Long.toHexString(bounds[0])),to=field("End address, exclusive (hex)",bounds[1]==0?"":Long.toHexString(bounds[1]));
        form.addView(from);form.addView(to);
        AlertDialog d=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Address range")
            .setView(keyboardForm(form,from,new EditText[]{from,to})).setNegativeButton("Cancel",null).setPositiveButton("Use range",null).create();
        showDialog(d);d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{long a=Long.parseUnsignedLong(from.getText().toString().trim().replaceFirst("(?i)^0x",""),16),b=Long.parseUnsignedLong(to.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                if(Long.compareUnsigned(b,a)<=0)throw new IllegalArgumentException("End must follow start.");bounds[0]=a;bounds[1]=b;label.setText(ModuleScanScope.label(moduleChoice[0],bounds,"In All Memory"));d.dismiss();
            }catch(Exception e){Toast.makeText(this,"Enter a valid hex address range.",Toast.LENGTH_LONG).show();}
        });
    }
    private void selectModuleScope(Button scope,boolean[] chosen,long[] bounds,int[] regions,String[] moduleChoice){
        task("Loading mapped modules…",false,request->{String catalog=new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8);
            String[] rows=NativeLogic.moduleScanScopeReadableModules(catalog);
            if(rows.length==0)throw new IOException("No readable file-backed module mappings were found.");
            ArrayList<String> names=new ArrayList<>(rows.length/5);LinkedHashMap<String,long[]> modules=new LinkedHashMap<>(rows.length/5);
            String[] labels=new String[rows.length/5];
            for(int i=0,j=0;i+4<rows.length;i+=5,j++){String name=rows[i];long[] info=new long[]{Long.parseLong(rows[i+1]),Long.parseLong(rows[i+2]),Long.parseLong(rows[i+3]),Long.parseLong(rows[i+4])};names.add(name);modules.put(name,info);labels[j]=name+" · "+String.format(Locale.ROOT,"%.2f MiB",info[3]/1048576.0)+" · "+info[2]+" readable mapping(s)";}
            return()->choices("Module Mappings",labels,index->{long[] info=modules.get(names.get(index));ModuleScanScope.selectModule(moduleChoice,bounds,names.get(index),info[0],info[1]);regions[0]=0;chosen[0]=chosen[1]=false;scope.setText(ModuleScanScope.label(moduleChoice[0],bounds,"In All Memory"));});
        });
    }
    private interface AddressRange {void use(long start,long end);}
    private void emulatorDialog(AddressRange selectedRange){emulatorCandidates(selectedRange);}
    private void emulatorCandidates(AddressRange selectedRange){EmulatorTools.show(this,pid,token,helper,selectedRange::use);}
    private void editDialog(ArrayList<Edit> edits){editDialog(edits,null);}
    private void editDialog(ArrayList<Edit> edits,ArrayList<Edit> alternatives){editDialog(edits,alternatives,false);}
    private void editDialog(ArrayList<Edit> edits,ArrayList<Edit> alternatives,boolean fromMemory){
        final Edit firstEdit=edits.get(0);
        LinearLayout form=column();
        TextView editRange=text("",12);editRange.setMaxLines(2);editRange.setPadding(dp(2),0,dp(2),dp(2));form.addView(editRange);
        EditText value=field("",LiveValue.display(firstEdit.before,firstEdit.kind,firstEdit.address,signed,firstEdit.byteOrder,firstEdit.xorKey));Button equals=button("=",()->{});equals.setContentDescription("Replacement value");
        form.addView(valueLine(value,equals));
        LinearLayout typeRow=dataTypeRow();
        final Button[] typeButtons=new Button[7];final int[] currentKind={firstEdit.kind};final Edit[] kindChoices=new Edit[7];final boolean[] manualType={false};
        for(int kind=0;kind<7;kind++){final int k=kind;Edit candidate=null;if(alternatives!=null){for(Edit e:alternatives)if(e.kind==kind){candidate=e;break;}}else if(edits.size()==1&&firstEdit.kind==kind)candidate=firstEdit;
            final Edit choice=candidate;kindChoices[k]=candidate;Button typeButton=squareTypeButton(TYPE_INITIALS[k],TYPE_COLORS[k],()->{if(choice==null)return;manualType[0]=true;edits.clear();edits.add(choice);currentKind[0]=k;value.setText(LiveValue.display(choice.before,k,choice.address,signed,choice.byteOrder,choice.xorKey));for(int j=0;j<7;j++){UiStyle.select(typeButtons[j],j==k);typeButtons[j].setTextColor(TYPE_COLORS[j]);}});typeButtons[k]=typeButton;typeButton.setTag(choice==null?"unavailable":null);typeButton.setEnabled(choice!=null);typeButton.setAlpha(choice==null?0.25f:1f);UiStyle.select(typeButton,kind==firstEdit.kind);typeButton.setTextColor(TYPE_COLORS[k]);typeButton.setOnFocusChangeListener((v,on)->{typeButton.setBackground(UiStyle.rounded(this,on||currentKind[0]==k?UiStyle.SELECTED:UiStyle.TOOLBAR));typeButton.setTextColor(TYPE_COLORS[k]);});typeRow.addView(typeButton,squareTypeCell());
        }form.addView(typeRow);
        UiToggleButton add=new UiToggleButton(this,"Replace","Add to Value",false);form.addView(add);
        // EF-08: GG "Fill (increment)": each next selected value gets the previous one plus this step.
        EditText increment=field("Increment (blank = same value for all)","");if(edits.size()>1){form.addView(text("Increment for "+edits.size()+" values",13));form.addView(increment);}
        Runnable validateRange=()->{Edit current=edits.get(0);String range=LiveValue.TYPES[current.kind+1]+" · "+LiveValue.WIDTHS[current.kind]+" byte"+(LiveValue.WIDTHS[current.kind]==1?"":"s")+" · "+NumericFields.editRange(current.kind);try{NumericFields.edited(value.getText().toString(),add.isChecked(),current.before,current.kind,current.address,signed,current.byteOrder,current.xorKey);editRange.setText(range);editRange.setTextColor(UiStyle.WHITE);}catch(RuntimeException invalid){editRange.setText(range+" — input does not fit");editRange.setTextColor(0xfff2aaaa);}};
        value.addTextChangedListener(new android.text.TextWatcher(){public void beforeTextChanged(CharSequence s,int start,int count,int after){}public void onTextChanged(CharSequence s,int start,int before,int count){}public void afterTextChanged(android.text.Editable text){if(!manualType[0]&&!add.isChecked()){int fit=NumericFields.fittingKind(text.toString());int base=firstEdit.kind;int pick=-1;
                // Never narrow the address's own type: the value keeps the result's width, grows only while it does not fit, and returns to the original type once it fits again.
                boolean fits=base>=0&&base<=3?fit>=0&&fit<=base:(base==4||base==5)&&fit>=0&&(fit<=3||fit<=base);
                if(fits)pick=base;
                // Growing only keeps the same value at the same address in little endian; in big-endian or 16-bit swapped memory a wider
                // write puts the value in different bytes and overwrites its neighbor, so those edits stay on their type and report the misfit.
                else if(firstEdit.byteOrder==LiveValue.LITTLE&&fit>=0&&base>=0&&base<=5){int[] width={1,2,4,8,4,8};int to=fit<=3?3:5;for(int k=fit;k<=to;k++)if(kindChoices[k]!=null&&width[k]>=width[base]){pick=k;break;}}
                if(pick>=0&&kindChoices[pick]==null)pick=-1;
                if(pick>=0&&pick!=currentKind[0]){edits.clear();edits.add(kindChoices[pick]);currentKind[0]=pick;for(int j=0;j<7;j++){UiStyle.select(typeButtons[j],j==pick);typeButtons[j].setTextColor(TYPE_COLORS[j]);}}}validateRange.run();}});add.setOnCheckedChangeListener((v,on)->validateRange.run());validateRange.run();
        LinearLayout freezeRow=line();UiToggleButton freeze=check("Freeze");freeze.setTextSize(13);freeze.setMaxLines(1);freezeRow.addView(freeze,new LinearLayout.LayoutParams(-2,dp(44)));
        Spinner mode=spinner(new String[]{"Normal","May decrease","May increase","Range"},0);mode.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));LinearLayout.LayoutParams modeLp=new LinearLayout.LayoutParams(0,dp(44),1);modeLp.setMargins(dp(4),0,dp(4),0);freezeRow.addView(mode,modeLp);
        TextView minLabel=text("Min:",12),maxLabel=text("Max:",12);minLabel.setPadding(dp(4),0,dp(2),0);maxLabel.setPadding(dp(4),0,dp(2),0);
        EditText low=field("Min",value.getText().toString()),high=field("Max",value.getText().toString());
        LinearLayout.LayoutParams boundLp=new LinearLayout.LayoutParams(0,dp(44),1);
        freezeRow.addView(minLabel);freezeRow.addView(low,boundLp);
        freezeRow.addView(maxLabel);freezeRow.addView(high,new LinearLayout.LayoutParams(0,dp(44),1));
        for(View v:new View[]{minLabel,low,maxLabel,high})v.setVisibility(View.GONE);
        form.addView(freezeRow);
        mode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int position,long id){int vis=position==3?View.VISIBLE:View.GONE;for(View b:new View[]{minLabel,low,maxLabel,high})b.setVisibility(vis);}
            public void onNothingSelected(AdapterView<?> p){}
        });
        LinearLayout saveRow=line();UiToggleButton save=new UiToggleButton(this,"Save As: Off","Save As: On",false);LinearLayout.LayoutParams saveLabel=new LinearLayout.LayoutParams(dp(120),dp(44));saveLabel.rightMargin=dp(8);saveRow.addView(save,saveLabel);EditText name=field("Saved name","Var #"+Long.toHexString(firstEdit.address).toUpperCase(Locale.ROOT));name.setPadding(dp(10),dp(4),dp(10),dp(4));saveRow.addView(name,new LinearLayout.LayoutParams(0,dp(44),1));form.addView(saveRow);
        LinearLayout title=valueTitle("Edit "+address(firstEdit.address),()->history(value));
        int actions=fromMemory?4:3;
        Button goTo=appendValueAction(title,"Go To Address",72,actions);
        Button openResult=fromMemory?appendValueAction(title,"Open Result",82,actions):null;
        Button cancelEdit=appendValueAction(title,"Cancel",48,actions);
        Button saveEdit=appendValueAction(title,"Save",48,actions);
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert)
            .setView(valueDialogBody(form,value,edits.size()>1?new EditText[]{value,increment,low,high,name}:new EditText[]{value,low,high,name},title))
            .create();
        showDialog(dialog);fitBetweenToolbars(dialog);
        cancelEdit.setOnClickListener(v->dialog.cancel());
        if(openResult!=null)openResult.setOnClickListener(v->{Edit current=edits.get(0);dialog.dismiss();memoryAsResult(current.address,current.kind);});
        goTo.setOnClickListener(v->{dialog.dismiss();openMemoryAt(firstEdit.address,edits.get(0).kind);});
        final boolean[] startSubmit={false};
        saveEdit.setOnClickListener(v->{
            if(busy)return;
            try{
                final String input=value.getText().toString(),savedName=name.getText().toString().trim(),minText=low.getText().toString(),maxText=high.getText().toString();
                final String step=edits.size()>1?increment.getText().toString().trim():"";if(!step.isEmpty())FreezeRules.fill(input,step,1);final boolean adding=add.isChecked(),saving=save.isChecked(),freezing=freeze.isChecked();final int freezeMode=mode.getSelectedItemPosition();final boolean autoTypes=startSubmit[0];
                if((saving||freezing)&&(savedName.isEmpty()||savedName.length()>64))throw new IllegalArgumentException("Use a saved name of 1–64 characters.");
                final ArrayList<Edit> selectedEdits=new ArrayList<>(edits);
                final HashMap<Long,ArrayList<Edit>> candidates=new HashMap<>();
                ArrayList<ArrayList<Edit>> options=new ArrayList<>();
                EditTypeHistory.Choices requests=new EditTypeHistory.Choices();
                for(Edit selected:selectedEdits){
                    ArrayList<Edit> list=new ArrayList<>();
                    list.add(selected);
                    if(autoTypes&&alternatives!=null)for(Edit other:alternatives)
                        if(other.address==selected.address&&other.kind!=selected.kind)list.add(other);
                    int[] available=new int[list.size()];
                    for(int i=0;i<available.length;i++)available[i]=list.get(i).kind;
                    requests.add(selected.address,available,selected.kind);
                    options.add(list);
                }
                long[] preferences=editTypeHistory().chooseAll(requests);
                for(int n=0;n<options.size();n++){
                    ArrayList<Edit> list=options.get(n);
                    for(int i=0;i<list.size();i++)if(list.get(i).kind==preferences[n]){
                        Edit choice=list.remove(i);list.add(0,choice);break;
                    }
                    candidates.put(selectedEdits.get(n).address,list);
                }
                // Refresh the live value before encoding the replacement. The root session has a
                // deadline, and sequencepatch verifies the same original again before committing.
                task("Preparing Value…",false,request->{ArrayList<Edit> prepared=new ArrayList<>();ArrayList<byte[]> lows=new ArrayList<>(),highs=new ArrayList<>();HashSet<Long> used=new HashSet<>();
                    for(Edit selected:selectedEdits){if(!used.add(selected.address))continue;Edit e=null;byte[] before=null,after=null;RuntimeException rejected=null;
                        final String valueText=FreezeRules.fill(input,step,prepared.size());
                        for(Edit option:candidates.get(selected.address)){byte[] current=execute("read",Long.toUnsignedString(option.address),Integer.toString(option.before.length),null,request);if(current.length!=option.before.length)throw new IOException("Incomplete current value.");try{byte[] encoded=NumericFields.edited(valueText,adding,current,option.kind,option.address,signed,option.byteOrder,option.xorKey);if(freezing&&freezeMode==3){byte[] lower=LiveValue.encode(NumericFields.evaluate(minText),option.kind,option.address,option.byteOrder,option.xorKey),upper=LiveValue.encode(NumericFields.evaluate(maxText),option.kind,option.address,option.byteOrder,option.xorKey);if(compareFreeze(lower,upper,option.kind,option.address,option.byteOrder,option.xorKey)>0)throw new IllegalArgumentException("Freeze minimum exceeds maximum.");}e=option;before=current;after=encoded;break;}catch(IllegalArgumentException|ArithmeticException invalid){rejected=invalid;if(!autoTypes)throw invalid;}}
                        if(e==null)throw new IllegalArgumentException("Value is not accepted by the available data types. "+(rejected==null?"":rejected.getMessage()));
                        prepared.add(new Edit(e.address,e.kind,before,after,e.byteOrder,e.xorKey));byte[] lo=freezing&&freezeMode==3?LiveValue.encode(NumericFields.evaluate(minText),e.kind,e.address,e.byteOrder,e.xorKey):after.clone(),hi=freezing&&freezeMode==3?LiveValue.encode(NumericFields.evaluate(maxText),e.kind,e.address,e.byteOrder,e.xorKey):after.clone();if(freezing&&freezeMode==3&&compareFreeze(lo,hi,e.kind,e.address,e.byteOrder,e.xorKey)>0)throw new IllegalArgumentException("Freeze minimum exceeds maximum.");lows.add(lo);highs.add(hi);}
                    return()->{if(saving||freezing){int additional=0;for(Edit preparedEdit:prepared){boolean exists=false;for(LiveSavedList.Entry entry:saved.entries)if(entry.address==preparedEdit.address&&entry.kind==preparedEdit.kind){exists=true;break;}if(!exists)additional++;}if(saved.entries.size()+additional>LiveSavedList.LIMIT){Toast.makeText(this,"Saved-list limit "+LiveSavedList.LIMIT+" reached.",Toast.LENGTH_LONG).show();return;}}dialog.dismiss();applyEdits(prepared,true,"Writing Selected Values…",()->{
                        rememberEditedTypes(prepared);if(autoTypes&&prepared.size()==1)Toast.makeText(this,"Saved As "+LiveValue.TYPES[prepared.get(0).kind+1],Toast.LENGTH_SHORT).show();if(saving||freezing){for(int i=0;i<prepared.size();i++){Edit e=prepared.get(i);LiveSavedList.Entry entry=null;for(LiveSavedList.Entry existing:saved.entries)if(existing.address==e.address&&existing.kind==e.kind){entry=existing;break;}if(entry==null){entry=new LiveSavedList.Entry(savedName,e.address,e.kind,e.after);System.arraycopy(e.before,0,entry.original,0,e.before.length);saved.entries.add(entry);}entry.name=prepared.size()==1?savedName:savedName.substring(0,Math.min(savedName.length(),46))+" "+Long.toHexString(e.address);entry.value=e.after.clone();entry.byteOrder=e.byteOrder;entry.xorKey=e.xorKey;entry.signed=signed;entry.freezeMode=freezeMode;entry.low=lows.get(i);entry.high=highs.get(i);if(freezing){entry.held=e.after.clone();entry.nextCheck=0;}}persistSaved();}
                    });};
                });
            }catch(Exception e){Toast.makeText(this,e.getMessage()==null?"Value does not fit the selected types.":e.getMessage(),Toast.LENGTH_LONG).show();}
        });
        modalKeys(dialog,saveEdit::performClick);value.requestFocus();value.selectAll();if(modalKeyboard!=null)modalKeyboard.focusKey("1");
    }
    private int compareFreeze(byte[] a,byte[] b,int kind,long at,int order,String key){
        String sa=LiveValue.display(a,kind,at,signed,order,key),sb=LiveValue.display(b,kind,at,signed,order,key);
        if(kind==4||kind==5)return Double.compare(Double.parseDouble(sa),Double.parseDouble(sb));
        return new java.math.BigDecimal(sa).compareTo(new java.math.BigDecimal(sb));
    }

    private void buildSearch() {resultHeadings(false);count=null;listArea();if(rows!=null)rows.setPadding(dp(8),0,dp(8),0);renderSearch();}
    private int[] resultColumns(boolean savedView){
        int available=Math.max(1,valueDialogWidth()-2*dp(8)-(savedView?3:2)*(dp(46)+dp(4)));
        return new int[]{
            savedView?Math.min(dp(ResultRowButton.SAVED_NAME_COLUMN_DP),Math.max(1,available*30/100)):0,
            Math.min(dp(savedView?ResultRowButton.SAVED_ADDRESS_COLUMN_DP:140),Math.max(1,available*(savedView?27:40)/100)),
            Math.min(dp(savedView?ResultRowButton.SAVED_TYPE_COLUMN_DP:84),Math.max(1,available*(savedView?17:26)/100))
        };
    }
    private void resultHeadings(boolean savedView){
        LinearLayout labels=line();labels.setPadding(dp(8),dp(3),dp(8),0);labels.setGravity(Gravity.CENTER_VERTICAL);
        int[] columns=resultColumns(savedView);
        if(savedView)addHeading(labels,"Pin",dp(50),0);
        addHeading(labels,"Select",dp(50),0);
        // Titles centre over their columns; ResultRowButton insets each column's text 12 dp, like a cheat name in its button.
        if(savedView)addHeading(labels,"Name",columns[0],0);
        addHeading(labels,"Address",columns[1],0);
        addHeading(labels,"Value",0,1);
        addHeading(labels,"Data type",columns[2],0);
        addHeading(labels,"Delete",dp(50),0);
        content.addView(labels);headingRows[tab]=labels;labels.setVisibility(View.GONE);
    }
    /** Column titles stay hidden until the list beneath them has rows. */
    private final View[] headingRows=new View[32];
    private void showHeadings(boolean visible){View headingRow=tab>=0&&tab<headingRows.length?headingRows[tab]:null;if(headingRow!=null)headingRow.setVisibility(visible?View.VISIBLE:View.GONE);}
    private TextView addHeading(LinearLayout row,String title,int width,float weight){
        TextView t=text(title,11);t.setGravity(Gravity.CENTER);t.setMaxLines(1);t.setAutoSizeTextTypeUniformWithConfiguration(8,11,1,android.util.TypedValue.COMPLEX_UNIT_SP);t.setPadding(0,0,0,0);
        row.addView(t,new LinearLayout.LayoutParams(width,dp(28),weight));
        return t;
    }
    private void alignHeading(TextView heading,int startDp){heading.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);heading.setPadding(dp(startDp),0,0,0);}
    private String searchCount() {
        return results == null ? "No search results" : results.size() + " results  •  " + checked.cardinality() +
                " selected  •  page " + (page + 1) + "/" + Math.max(1, (results.size() + PAGE - 1) / PAGE);
    }
    private void clearRows() {
        if (rows == null) return;
        liveButtons.clear(); controls.removeIf(v -> inside(v, rows)); rows.removeAllViews();
    }
    private Results groupedSource;private AddressGroups grouped;private ScrollView resultScroll;
    private AddressGroups groups(){if(results==null)return new AddressGroups(new long[0]);if(groupedSource!=results){groupedSource=results;grouped=new AddressGroups(results);}return grouped;}
    private long groupSelectedCount(){
        if(results==null||results.size()==0)return 0;AddressGroups g=groups();LongBitSet ids=new LongBitSet();
        for(Map.Entry<Long,Long> range:checked.intervals()){long from=range.getKey(),to=Math.min(range.getValue(),results.size());if(from<to)ids.set(g.groupOf(from),g.groupOf(to-1)+1);}
        return ids.cardinality();
    }
    private int searchRowHeightPx(){
        int avail=screenHeight()-dp(12)-toolbarButtonSize()-dp(6)-dp(28)-dp(4);
        return Math.max(dp(24),Math.min(dp(34),avail/PAGE-dp(4)));
    }
    private int memoryRowHeightPx(){
        if(horizontalToolbars){
            if(memoryList!=null&&memoryList.getHeight()>0)return memoryRowHeightPx(memoryList.getHeight());
            if(resultScroll!=null&&resultScroll.getHeight()>0)return memoryRowHeightPx(resultScroll.getHeight()-resultScroll.getPaddingBottom());
            int viewport=screenHeight()-2*dp(48)-2*toolbarButtonSize()-dp(12)-dp(27)-3*dp(3)-dp(6)-dp(4);
            return memoryRowHeightPx(viewport);
        }
        int avail=(memoryList!=null&&memoryList.getHeight()>0)?memoryList.getHeight():(screenHeight()-toolbarButtonSize()-dp(12)-dp(27)-dp(58));
        return memoryRowHeightPx(avail);
    }
    private int memoryRowHeightPx(int viewportHeight){
        if(horizontalToolbars)return Math.max(1,Math.min(dp(36),viewportHeight/8-2*dp(2)));
        if(isPortraitDisplay())return dp(36);
        return Math.max(dp(24),(viewportHeight/9)-dp(4));
    }
    private String[] groupedValues(long group){AddressGroups g=groups();String[] values=new String[g.size(group)];for(int i=0;i<values.length;i++)values[i]=resultLabel(g.member(group,i));return values;}
    private void updateGroupedRows(){if(results==null)return;AddressGroups g=groups();for(java.util.Map.Entry<Long,Button> cell:liveButtons.entrySet())if(cell.getValue() instanceof ResultRowButton){long group=g.groupOf(cell.getKey());((ResultRowButton)cell.getValue()).updateValues(groupedValues(group));}}
    @Override protected View preferredControllerFocus(){
        if(tab==SEARCH&&results!=null){
            Button b=selected>=0?liveButtons.get(selected):null;
            if(b==null&&!liveButtons.isEmpty())b=liveButtons.values().iterator().next();
            if(b!=null&&b.isShown()&&b.isEnabled())return b;
        }else if(tab==SAVED&&saved!=null){
            Button b=selectedSaved>=0?liveButtons.get((long)selectedSaved):null;
            if(b==null&&!liveButtons.isEmpty())b=liveButtons.values().iterator().next();
            if(b!=null&&b.isShown()&&b.isEnabled())return b;
        }
        return null;
    }
    private void editAddressGroup(long index){
        if(results==null||index<0||index>=results.size())return;
        selected=index;
        AddressGroups g=groups();long group=g.groupOf(index);LongBitSet keep=new LongBitSet();
        for(int j=0;j<g.size(group);j++)keep.set(g.member(group,j));
        Results selection=results.subset(keep);ArrayList<Edit> choices=new ArrayList<>();
        try{
            for(long i=0;i<selection.size();i++){
                byte[] current=selection.value(i);
                choices.add(new Edit(selection.address(i),selection.kind(i),current,current,byteOrder,encrypted?xorKey:""));
            }
        }finally{selection.discard();}
        if(choices.isEmpty()){setMessage("Selected result is no longer available.");return;}
        int[] available=new int[choices.size()];for(int j=0;j<available.length;j++)available[j]=choices.get(j).kind;
        Edit chosen=choices.get(0);int preferred=editTypeHistory().choose(chosen.address,available,chosen.kind);
        for(Edit option:choices)if(option.kind==preferred){chosen=option;break;}
        ArrayList<Edit> editing=new ArrayList<>();editing.add(chosen);editDialog(editing,choices);
    }
    private void alignResultViewport(){
        if((tab!=SEARCH&&tab!=MEMORY&&tab!=SAVED)||resultScroll==null)return;
        if(resultScroll.getPaddingBottom()!=dp(4))resultScroll.setPadding(0,0,0,dp(4));
    }
    /** Large icon buttons shown in an empty list, side by side and centred on the screen (not just the list area). */
    private Button[] emptyActions(String[] labels,String[] icons,Runnable[] actions){
        LinearLayout box=line();box.setGravity(Gravity.CENTER);
        Button[] made=new Button[labels.length];
        for(int i=0;i<labels.length;i++){
            final String icon=icons[i];final Runnable action=actions[i];
            Button b=new Button(this){
                private final UiIcons mark=new UiIcons(icon);
                @Override protected void onDraw(android.graphics.Canvas canvas){
                    super.onDraw(canvas);
                    int size=dp(88),cx=getWidth()/2,top=dp(18);
                    mark.setState(getDrawableState());
                    mark.setBounds(cx-size/2,top,cx+size/2,top+size);
                    mark.draw(canvas);
                }
            };
            UiStyle.styleButton(this,b);b.setText(labels[i]);b.setTextSize(18);b.setMaxLines(1);
            b.setGravity(Gravity.BOTTOM|Gravity.CENTER_HORIZONTAL);
            b.setPadding(dp(24),dp(118),dp(24),dp(20));b.setMinWidth(dp(220));
            b.setOnClickListener(v->action.run());
            controls.add(b);made[i]=b;
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);
            if(i>0)lp.leftMargin=dp(16);
            box.addView(b,lp);
        }
        LinearLayout.LayoutParams bp=new LinearLayout.LayoutParams(-1,-2);
        bp.topMargin=Math.max(0,screenHeight()/2-(toolbarButtonSize()+dp(12)+dp(31))-dp(78));
        rows.addView(box,bp);
        // Measure once laid out and move the box so its centre sits on the screen's vertical centre.
        box.getViewTreeObserver().addOnGlobalLayoutListener(new android.view.ViewTreeObserver.OnGlobalLayoutListener(){
            @Override public void onGlobalLayout(){
                if(!box.isAttachedToWindow()||box.getHeight()==0)return;
                box.getViewTreeObserver().removeOnGlobalLayoutListener(this);
                int[] at=new int[2];box.getLocationOnScreen(at);
                int shift=screenHeight()/2-(at[1]+box.getHeight()/2);
                int margin=Math.max(0,bp.topMargin+shift);
                if(margin!=bp.topMargin){bp.topMargin=margin;box.setLayoutParams(bp);}
            }
        });
        return made;
    }
    /** Set when a search or refine completes: that rendered result list takes focus on its first row. */
    private boolean focusFirstResult;
    private void renderSearch() {
        if(tab!=SEARCH||rows==null)return;
        boolean restoreRow=focusFirstResult||rows.findFocus()!=null||root!=null&&root.findFocus()==null;
        clearRows();updateInformation();
        showHeadings(results!=null&&results.size()>0);
        if(results==null||results.size()==0){
            emptyActions(new String[]{"Start New Search"},new String[]{UiIcons.SEARCH},new Runnable[]{this::searchDialog});
            updateInformation();updateButtons();
            return;
        }
        AddressGroups g=groups();page=Math.min(page,Math.max(0,(g.count-1)/PAGE));
        int[] columns=resultColumns(false);
        Button focusTarget=null;
        EditTypeHistory.Choices requests=new EditTypeHistory.Choices();
        ArrayList<int[]> windowKinds=new ArrayList<>();
        for(long group=page*PAGE;group<Math.min(g.count,page*PAGE+64);group++){
            int[] kinds=new int[g.size(group)];
            for(int j=0;j<kinds.length;j++)kinds[j]=results.kind(g.member(group,j));
            windowKinds.add(kinds);
            requests.add(results.address(g.first(group)),kinds,kinds[0]);
        }
        long[] preferredKinds=editTypeHistory().chooseAll(requests);
        for(long group=page*PAGE;group<Math.min(g.count,page*PAGE+64);group++){
            final long groupIndex=group,index=g.first(group);final int height=searchRowHeightPx();
            LinearLayout row=line();boolean groupChecked=false,groupSelected=false;int rowIndex=(int)(group-page*PAGE);int[] kinds=windowKinds.get(rowIndex);
            for(int j=0;j<kinds.length;j++){long member=g.member(group,j);groupChecked|=checked.get(member);groupSelected|=selected==member;}
            UiToggleButton check=selectBox(groupChecked,"Select "+address(results.address(index)));
            check.setOnCheckedChangeListener((v,on)->{for(int j=0;j<g.size(groupIndex);j++)checked.set(g.member(groupIndex,j),on);updateInformation();Button linked=liveButtons.get((long)(index));if(linked!=null)UiStyle.select(linked,on);});
            check.setOnFocusChangeListener((v,on)->{if(on)selected=index;check.paintFocus();});
            LinearLayout.LayoutParams cp=new LinearLayout.LayoutParams(dp(46),height);cp.setMargins(0,0,dp(4),0);row.addView(check,cp);
            ResultRowButton data=new ResultRowButton(this,address(results.address(index)),groupedValues(group),kinds);data.preferKind((int)preferredKinds[rowIndex]);
            data.setTextSize(13);
            data.setColumns(columns[0],columns[1],columns[2]);
            // Tapping one of several checked rows edits every checked value; otherwise only this row.
            data.setOnClickListener(v->{if(checked.get(index)&&checked.cardinality()>1)editSelection();else editAddressGroup(index);});controls.add(data);liveButtons.put((long)(index),data);UiStyle.select(data,groupChecked);
            if((groupSelected&&!focusFirstResult)||focusTarget==null)focusTarget=data;
            View.OnFocusChangeListener oldFocus=data.getOnFocusChangeListener();data.setOnFocusChangeListener((v,on)->{if(on)selected=index;if(oldFocus!=null)oldFocus.onFocusChange(v,on);});
            data.setOnLongClickListener(v->{selected=index;rowMenu();return true;});row.addView(data,new LinearLayout.LayoutParams(0,height,1));
            Button remove=iconButton(UiIcons.DELETE,"Delete "+address(results.address(index)),()->{
                LongBitSet keep=new LongBitSet();keep.set(0,results.size());for(int j=0;j<g.size(groupIndex);j++)keep.clear(g.member(groupIndex,j));retainResults(results,keep,"Removed the address from search results.");
            });LinearLayout.LayoutParams dpSize=new LinearLayout.LayoutParams(dp(46),height);dpSize.setMargins(dp(4),0,0,0);row.addView(remove,dpSize);
            LinearLayout.LayoutParams rp=new LinearLayout.LayoutParams(-1,-2);rp.topMargin=dp(4);rows.addView(row,rp);
        }
        focusFirstResult=false;
        rows.post(this::alignResultViewport);if(restoreRow&&focusTarget!=null){final Button target=focusTarget;rows.post(()->{if(tab==SEARCH&&target.isAttachedToWindow()){target.setFocusableInTouchMode(true);target.requestFocus();}});}updateInformation();updateButtons();
    }
    private String resultLabel(long index) {
        return results.unavailable.get(index)?"Unavailable":LiveValue.display(results.value(index),results.kind(index),results.address(index),signed,byteOrder,encrypted?xorKey:"");
    }
    private static String address(long value) { return String.format(Locale.ROOT, "0x%X", value); }
    private ArrayList<Long> selectedResults() {
        ArrayList<Long> indices = new ArrayList<>();
        if (results == null) return indices;
        if (checked.isEmpty()) { if (selected >= 0) indices.add(selected); }
        else {
        if (groupSelectedCount() > 4096) { setMessage("Choose up to 4096 values for this action."); return null; }
        LongBitSet seen=new LongBitSet();AddressGroups g=groups();for(long i=checked.nextSetBit(0);i>=0;i=checked.nextSetBit(i+1)){long group=g.groupOf(i);if(!seen.get(group)){seen.set(group);indices.add(i);}}
        }
        for (long i : indices) if (results.unavailable.get(i)) { setMessage("Selected memory is unavailable. Refresh or start a new search."); return null; }
        return indices;
    }

    private void buildSaved(){resultHeadings(true);count=null;listArea();if(rows!=null)rows.setPadding(dp(8),0,dp(8),0);LinearLayout actions=line();String[] labels={"Save Profile","Load Profile","Convert to Cheat","Convert to File"};Runnable[] calls={this::createSaveProfile,()->chooseSaveProfile(false),this::convertSavedToCheat,()->chooseSaveProfile(true)};for(int i=0;i<labels.length;i++){Button action=button(labels[i],calls[i]);actions.addView(action,weight());}attachBottomBar(actions);renderSaved();}
    private String savedValue(LiveSavedList.Entry entry){
        if(!entry.available)return "Unavailable";
        String raw=LiveValue.display(entry.value,entry.kind,entry.address,entry.signed,entry.byteOrder,entry.xorKey);
        if(!entry.displayValueAsItem||entry.dropdownSpec.isEmpty())return raw;
        for(SavedDropdownOption option:savedDropdownOptions(entry))try{byte[] value=LiveValue.encode(option.value,entry.kind,entry.address,entry.byteOrder,entry.xorKey);if(Arrays.equals(value,entry.value))return option.label;}catch(RuntimeException ignored){}
        return raw;
    }
    private static final class SavedDropdownOption {final String value,label;SavedDropdownOption(String v,String l){value=v;label=l;}}
    private ArrayList<SavedDropdownOption> savedDropdownOptions(LiveSavedList.Entry entry){
        ArrayList<SavedDropdownOption> out=new ArrayList<>();
        for(String raw:entry.dropdownSpec.split("[;\\r\\n]+")){String option=raw.trim();if(option.isEmpty())continue;int sep=option.indexOf(':');String value,label;if(sep<0){value=option;label=option;}else if(entry.dropdownDescriptionOnly){label=option.substring(0,sep).trim();value=option.substring(sep+1).trim();}else{value=option.substring(0,sep).trim();label=option.substring(sep+1).trim();}if(!value.isEmpty())out.add(new SavedDropdownOption(value,label.isEmpty()?value:label));}
        return out;
    }
    private void renderSaved(){
        if(tab!=SAVED||rows==null)return;clearRows();updateInformation();showHeadings(!saved.entries.isEmpty());
        if(saved.entries.isEmpty()){emptyActions(new String[]{"New Profile","Load Profile"},new String[]{UiIcons.NEW_FILE,UiIcons.FOLDER},new Runnable[]{this::createSaveProfile,()->chooseSaveProfile(false)});updateButtons();return;}
        savedPage=Math.min(savedPage,Math.max(0,(saved.entries.size()-1)/PAGE));
        ArrayList<Integer> order=new ArrayList<>(saved.entries.size());
        int[] columns=resultColumns(true);
        for(int i=0;i<saved.entries.size();i++)if(saved.entries.get(i).pinned)order.add(i);
        for(int i=0;i<saved.entries.size();i++)if(!saved.entries.get(i).pinned)order.add(i);
        for(int position=savedPage*PAGE;position<Math.min(order.size(),(savedPage+1)*PAGE);position++){
            int i=order.get(position);
            final int index=i;LiveSavedList.Entry entry=saved.entries.get(i);int height=dp(44);LinearLayout row=line();
            UiToggleButton pin=pinToggle(entry.pinned,"Pin saved value "+entry.name);
            pin.setOnCheckedChangeListener((v,on)->{
                entry.pinned=on;
                savedPage=0;
                persistSaved();
                if(resultScroll!=null)resultScroll.scrollTo(0,0);
                renderSaved();
            });
            LinearLayout.LayoutParams pinSize=new LinearLayout.LayoutParams(dp(46),height);pinSize.rightMargin=dp(4);
            row.addView(pin,pinSize);
            UiToggleButton check=selectBox(checkedSaved.get(i),"Select saved value "+entry.name);
            check.setOnCheckedChangeListener((v,on)->{checkedSaved.set(index,on);Button linked=liveButtons.get((long)(index));if(linked!=null)UiStyle.select(linked,on);updateInformation();});
            check.setOnFocusChangeListener((v,on)->{if(on)selectedSaved=index;check.paintFocus();});
            LinearLayout.LayoutParams cp=new LinearLayout.LayoutParams(dp(46),height);cp.setMargins(0,0,dp(4),0);row.addView(check,cp);
            ResultRowButton data=new ResultRowButton(this,address(entry.address),new String[]{savedValue(entry)},new int[]{entry.kind});data.setSeparateNameAddress(true);data.setName((entry.held==null?"":"Frozen · ")+entry.name);data.setContentDescription(savedLabel(entry));controls.add(data);liveButtons.put((long)(i),data);UiStyle.select(data,checkedSaved.get(i));
            data.setTextSize(13);
            data.setColumns(columns[0],columns[1],columns[2]);
            data.setOnClickListener(v->{selectedSaved=index;if(entry.dropdownReadOnly){chooseSavedDropdown(entry);return;}ArrayList<Edit> edits=new ArrayList<>();edits.add(new Edit(entry.address,entry.kind,entry.value,entry.value,entry.byteOrder,entry.xorKey));task("Reading saved value…",false,request->{long at=resolveEntryAddress(entry,request);byte[] bytes=execute("read",Long.toUnsignedString(at),Integer.toString(entry.value.length),null,request);if(bytes.length!=entry.value.length)throw new IOException("Incomplete saved value.");byte[] full8=null;try{full8=execute("read",Long.toUnsignedString(at),"8",null,request);}catch(Exception ignored){}final byte[] read8=full8;return()->{edits.clear();edits.add(new Edit(at,entry.kind,bytes,bytes,entry.byteOrder,entry.xorKey));ArrayList<Edit> alts=new ArrayList<>();alts.add(edits.get(0));if(read8!=null){for(int k=0;k<LiveValue.WIDTHS.length;k++)if(k!=entry.kind&&LiveValue.WIDTHS[k]<=read8.length){byte[] sub=Arrays.copyOf(read8,LiveValue.WIDTHS[k]);alts.add(new Edit(at,k,sub,sub,entry.byteOrder,entry.xorKey));}}editDialog(edits,alts);};});});
            View.OnFocusChangeListener previous=data.getOnFocusChangeListener();data.setOnFocusChangeListener((v,on)->{if(on)selectedSaved=index;if(previous!=null)previous.onFocusChange(v,on);});data.setOnLongClickListener(v->{selectedSaved=index;rowMenu();return true;});row.addView(data,new LinearLayout.LayoutParams(0,height,1));
            if(!entry.dropdownSpec.isEmpty()){Button dropdown=button("▼",()->chooseSavedDropdown(entry));dropdown.setContentDescription("Choose preset for "+entry.name);LinearLayout.LayoutParams presetSize=new LinearLayout.LayoutParams(dp(46),height);presetSize.setMargins(dp(4),0,0,0);row.addView(dropdown,presetSize);}
            Button remove=iconButton(UiIcons.DELETE,"Delete saved value "+entry.name,()->{entry.held=null;saved.entries.remove(entry);checkedSaved.clear();selectedSaved=-1;savedFocusAfterRender=Math.max(0,Math.min(index,saved.entries.size()-1));persistSaved();renderSaved();});LinearLayout.LayoutParams dp=new LinearLayout.LayoutParams(dp(46),height);dp.setMargins(dp(4),0,0,0);row.addView(remove,dp);
            LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);size.topMargin=dp(4);rows.addView(row,size);
        }rows.post(this::alignResultViewport);if(savedFocusAfterRender>=0){final int focusPosition=order.indexOf(savedFocusAfterRender);savedFocusAfterRender=-1;rows.post(()->{if(tab!=SAVED)return;View row=focusPosition<0?null:rows.getChildAt(focusPosition-savedPage*PAGE);if(row instanceof LinearLayout){View delete=((LinearLayout)row).getChildAt(3);delete.setFocusableInTouchMode(true);delete.requestFocus();}else if(tabs[SAVED]!=null){tabs[SAVED].requestFocus();}});}updateButtons();
    }
    private String savedLabel(LiveSavedList.Entry entry) {
        String title = entry.name.equals(LiveValue.TYPES[entry.kind + 1] + " " + address(entry.address)) ? "" : entry.name;
        String label = title + "   " + address(entry.address) + "   " +
                savedValue(entry) + "   " + LiveValue.TYPES[entry.kind + 1] +
                (entry.held == null ? "" : "   Frozen " + entry.interval + " ms");
        return label;
    }
    private void chooseSavedDropdown(LiveSavedList.Entry entry){
        ArrayList<SavedDropdownOption> options=savedDropdownOptions(entry);if(options.isEmpty()){setMessage("No usable dropdown values.");return;}String[] labels=new String[options.size()];for(int i=0;i<options.size();i++)labels[i]=options.get(i).label;
        choices("Choose "+entry.name,labels,which->applySavedDropdown(entry,options.get(which).value,options.get(which).label));
    }
    private void applySavedDropdown(LiveSavedList.Entry entry,String value,String label){
        task("Applying saved preset…",false,request->{long at=resolveEntryAddress(entry,request);byte[] old=execute("read",Long.toUnsignedString(at),Integer.toString(entry.value.length),null,request);if(old.length!=entry.value.length)throw new IOException("Incomplete saved-value read.");byte[] next=LiveValue.encode(value,entry.kind,at,entry.byteOrder,entry.xorKey);execute("patch",Long.toUnsignedString(at),Integer.toString(next.length),out->{out.write(old);out.write(next);},request);byte[] check=execute("read",Long.toUnsignedString(at),Integer.toString(next.length),null,request);if(!Arrays.equals(next,check))throw new IOException("Preset write verification failed.");return()->{entry.value=next.clone();if(entry.held!=null)entry.held=next.clone();entry.available=true;persistSaved();if(tab==SAVED)renderSaved();setMessage("Set "+entry.name+" to "+label+".");};});
    }
    private ArrayList<LiveSavedList.Entry> selectedSaved() {
        ArrayList<LiveSavedList.Entry> entries = new ArrayList<>();
        if (checkedSaved.isEmpty()) {
            if (selectedSaved >= 0 && selectedSaved < saved.entries.size()) entries.add(saved.entries.get(selectedSaved));
        } else {
            for (int i = checkedSaved.nextSetBit(0); i >= 0 && i < saved.entries.size(); i = checkedSaved.nextSetBit(i + 1)) entries.add(saved.entries.get(i));
        }
        return entries;
    }
    private static final class MemoryPage {
        final byte[] bytes; final boolean[] valid; byte[] pointers; boolean[] hits;
        MemoryPage(byte[] b,boolean[] v,byte[] p,boolean[] h){bytes=b;valid=v;pointers=p;hits=h;}
    }
    private ListView memoryList;
    private MemoryRegionAdapter memoryAdapter;
    private int memoryColumnOffset;
    private boolean draggingMemoryColumns;
    private float memoryDragX=Float.NaN;
    private final LinkedHashMap<Long,MemoryPage> memoryPageCache=new LinkedHashMap<Long,MemoryPage>(64,0.75f,true){
        @Override protected boolean removeEldestEntry(Map.Entry<Long,MemoryPage> eldest){return size()>64;}
    };
    private static final byte[] EMPTY_BYTES_512=new byte[512];
    private static final boolean[] EMPTY_VALID_512=new boolean[512];
    private static boolean anyValidRange(boolean[] v,int start,int len){
        if(v==null)return false;
        int end=Math.min(v.length,start+len);
        for(int i=start;i<end;i++)if(v[i])return true;
        return false;
    }
    private void stepMemoryRow(int delta){
        if(memoryAdapter==null)return;
        long selectedAddress=memoryBase+memorySelected;
        long row=memoryAdapter.addressAt(memoryAdapter.positionOf(selectedAddress));
        moveMemoryCursor(delta,(int)((selectedAddress-row)&15),false);
    }
    private void moveMemoryCursor(int delta,int column,boolean wrap){
        if(tab!=MEMORY||memoryList==null||memoryAdapter==null)return;
        int curPos=memoryAdapter.positionOf(memoryBase+memorySelected);
        int nextPos=Math.max(0,Math.min(memoryAdapter.getCount()-1,curPos+delta));
        if(nextPos==curPos&&!wrap)return;
        int first=memoryList.getFirstVisiblePosition();
        View oldRow=memoryList.getChildAt(curPos-first);
        if(oldRow instanceof LinearLayout&&((LinearLayout)oldRow).getChildCount()==2)((LinearLayout)oldRow).getChildAt(1).invalidate();
        long nextAddr=memoryAdapter.addressAt(nextPos)+column;
        long nextPageBase=nextAddr&~511L;
        int nextSel=(int)(nextAddr-nextPageBase);
        MemoryPage mp=memoryPageCache.get(nextPageBase);
        selectMemoryPage(nextPageBase,mp,nextSel);
        int last=memoryList.getLastVisiblePosition();
        View nextRow=nextPos>=first&&nextPos<=last?memoryList.getChildAt(nextPos-first):null;
        if(nextRow instanceof LinearLayout&&((LinearLayout)nextRow).getChildCount()==2
                &&nextRow.getTop()>=memoryList.getPaddingTop()
                &&nextRow.getBottom()<=memoryList.getHeight()-memoryList.getPaddingBottom()){
            MemoryRowButton cell=(MemoryRowButton)((LinearLayout)nextRow).getChildAt(1);
            cell.setAddressCursor(nextAddr);
            cell.setFocusableInTouchMode(true);
            cell.requestFocus();
            return;
        }
        // Next row is just past an edge: scroll exactly that far (like the address column does) and keep the byte column,
        // instead of re-selecting the row a third of the way down, which jumped the view and briefly focused the address.
        int limitTop=memoryList.getPaddingTop(),limitBottom=memoryList.getHeight()-memoryList.getPaddingBottom();
        View edge=delta>0?memoryList.getChildAt(last-first):memoryList.getChildAt(0);
        if(Math.abs(nextPos-curPos)==1&&edge!=null&&edge.getHeight()>0&&nextPos>=first-1&&nextPos<=last+1){
            int dy;
            if(nextRow!=null)dy=delta>0?nextRow.getBottom()-limitBottom:nextRow.getTop()-limitTop;
            else dy=delta>0?edge.getBottom()+edge.getHeight()-limitBottom:edge.getTop()-edge.getHeight()-limitTop;
            if(dy!=0)memoryList.scrollListBy(dy);
            final long focusAddress=nextAddr;
            memoryList.post(()->{
                if(tab!=MEMORY||memoryList==null)return;
                View row=memoryList.getChildAt(nextPos-memoryList.getFirstVisiblePosition());
                if(row instanceof LinearLayout&&((LinearLayout)row).getChildCount()==2){
                    MemoryRowButton cell=(MemoryRowButton)((LinearLayout)row).getChildAt(1);
                    cell.setAddressCursor(focusAddress);cell.setFocusableInTouchMode(true);cell.requestFocus();updateInformation();
                }else focusMemoryRow(nextPos,nextSel,4);
            });
            return;
        }
        focusMemoryRow(nextPos,nextSel,4);
    }
    private final HashSet<Long> fetchingPages=new HashSet<>();
    private int memoryRowOffset(){return memoryFormat==MemoryView.BYTES?memoryColumnOffset:0;}
    private long alignedMemoryRow(long address){
        int shift=memoryRowOffset();
        if(Long.compareUnsigned(address,shift)<0)return 0;
        return ((address-shift)&~15L)+shift;
    }
    private void shiftMemoryColumns(int delta){
        if(memoryList==null||memoryAdapter==null||memoryBytes==null||memoryFormat!=MemoryView.BYTES||delta==0)return;
        long selected=memoryBase+memorySelected;
        int oldPosition=memoryAdapter.positionOf(selected);
        View row=memoryList.getChildAt(oldPosition-memoryList.getFirstVisiblePosition());
        int top=row==null?-1:Math.max(0,row.getTop());
        memoryColumnOffset=Math.floorMod(memoryColumnOffset-delta,16);
        memoryAdapter.setRegions(memoryMap,memoryBase,memoryBase+memoryBytes.length);
        focusMemoryAddress(memoryAdapter.positionOf(selected),selected,6,top);
    }
    private boolean dragMemoryColumns(View view,MotionEvent event){
        if(!draggingMemoryColumns)return false;
        int action=event.getActionMasked();
        if(action==MotionEvent.ACTION_DOWN){
            memoryDragX=event.getRawX();
            view.getParent().requestDisallowInterceptTouchEvent(true);
        }else if(action==MotionEvent.ACTION_MOVE&&!Float.isNaN(memoryDragX)){
            float cell=Math.max(1f,view.getWidth()/17.8f);
            int delta=(int)((event.getRawX()-memoryDragX)/cell);
            if(delta!=0){memoryDragX+=delta*cell;shiftMemoryColumns(delta);}
        }else if(action==MotionEvent.ACTION_UP||action==MotionEvent.ACTION_CANCEL){
            memoryDragX=Float.NaN;
            view.getParent().requestDisallowInterceptTouchEvent(false);
        }
        return true;
    }
    private final class MemoryRegionAdapter extends BaseAdapter {
        private long[] rStarts=new long[]{0},rEnds=new long[]{16},rOffsets=new long[]{0};
        private long totalRows=1;
        void setRegions(MemoryView.Map map,long fallbackStart,long fallbackEnd){
            ArrayList<Long> starts=new ArrayList<>(),ends=new ArrayList<>(),offsets=new ArrayList<>();
            long acc=0;
            if(map!=null&&map.regions!=null){
                for(MemoryView.Region r:map.regions){
                    if(!r.readable())continue;
                    long s=alignedMemoryRow(r.start),e=alignedMemoryRow(r.end);
                    if(e!=r.end)e+=16;
                    if(!starts.isEmpty()){
                        int last=starts.size()-1;
                        if(Long.compareUnsigned(s,ends.get(last))<=0){
                            if(Long.compareUnsigned(e,ends.get(last))>0){
                                acc+=(e-ends.get(last))/16;
                                ends.set(last,e);
                            }
                            continue;
                        }
                    }
                    starts.add(s);ends.add(e);offsets.add(acc);
                    acc+=(e-s)/16;
                }
            }
            if(starts.isEmpty()){
                long s=alignedMemoryRow(fallbackStart),e=alignedMemoryRow(fallbackEnd);
                if(e!=fallbackEnd)e+=16;
                e=Math.max(s+16,e);
                rStarts=new long[]{s};rEnds=new long[]{e};rOffsets=new long[]{0};totalRows=Math.max(1L,(e-s)/16);
            }else{
                rStarts=new long[starts.size()];rEnds=new long[ends.size()];rOffsets=new long[offsets.size()];
                for(int i=0;i<starts.size();i++){rStarts[i]=starts.get(i);rEnds[i]=ends.get(i);rOffsets[i]=offsets.get(i);}
                totalRows=Math.max(1L,acc);
            }
            notifyDataSetChanged();
        }
        long addressAt(int pos){
            long p=Math.max(0L,pos);
            int lo=0,hi=rOffsets.length-1,best=0;
            while(lo<=hi){int mid=(lo+hi)>>>1;if(rOffsets[mid]<=p){best=mid;lo=mid+1;}else hi=mid-1;}
            return rStarts[best]+(p-rOffsets[best])*16L;
        }
        int positionOf(long addr){
            long alignedAddr=alignedMemoryRow(addr);
            int lo=0,hi=rStarts.length-1,best=0;
            while(lo<=hi){
                int mid=(lo+hi)>>>1;
                if(Long.compareUnsigned(rStarts[mid],alignedAddr)<=0){best=mid;lo=mid+1;}else hi=mid-1;
            }
            long off=Long.compareUnsigned(alignedAddr,rEnds[best])<0?(alignedAddr-rStarts[best])/16L:0L;
            return (int)Math.min(Integer.MAX_VALUE,Math.max(0L,rOffsets[best]+off));
        }
        @Override public int getCount(){return (int)Math.min(Integer.MAX_VALUE,Math.max(1L,totalRows));}
        @Override public Object getItem(int pos){return addressAt(pos);}
        @Override public long getItemId(int pos){return pos;}
        @Override public View getView(int pos,View convertView,android.view.ViewGroup parent){
            final int listH=parent!=null&&parent.getHeight()>0?parent.getHeight():(memoryList!=null?memoryList.getHeight():0);
            final int rowH=listH>0?memoryRowHeightPx(listH):memoryRowHeightPx();
            LinearLayout row;Button at;MemoryRowButton data;
            if(convertView instanceof LinearLayout&&((LinearLayout)convertView).getChildCount()==2){
                row=(LinearLayout)convertView;at=(Button)row.getChildAt(0);data=(MemoryRowButton)row.getChildAt(1);
                if(at.getLayoutParams().height!=rowH){at.getLayoutParams().height=rowH;data.getLayoutParams().height=rowH;row.requestLayout();}
            }else{
                row=line();row.setPadding(0,dp(2),0,dp(2));
                at=button("",()->{});at.setTextSize(12);at.setSingleLine(true);at.setPadding(dp(6),0,dp(6),0);
                at.setMinHeight(0);at.setMinimumHeight(0);
                at.setAutoSizeTextTypeUniformWithConfiguration(8,12,1,android.util.TypedValue.COMPLEX_UNIT_SP);
                LinearLayout.LayoutParams ap=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),rowH);ap.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);
                row.addView(at,ap);
                data=new MemoryRowButton(LiveWorkspace.this,new byte[16],0,memoryDecimal,memoryAscii,-1,index->{});
                data.setAddressSelection(LiveWorkspace.this::selectMemoryAddress);
                data.setOnTouchListener(LiveWorkspace.this::dragMemoryColumns);
                row.addView(data,new LinearLayout.LayoutParams(0,rowH,1));
            }
            final long rowAddr=addressAt(pos);
            final long pageBase=rowAddr&~511L;
            MemoryPage page=memoryPageCache.get(pageBase);
            if(page==null)fetchMemoryPage(pageBase,true);
            else{if(memoryPageCache.get(pageBase+512)==null)fetchMemoryPage(pageBase+512,false);if(pageBase>=512&&memoryPageCache.get(pageBase-512)==null)fetchMemoryPage(pageBase-512,false);}
            String addrText=address(rowAddr);
            if(!addrText.contentEquals(at.getText()))at.setText(addrText);
            bindMemoryRow(at,data,rowAddr);
            data.setContentDescription("Memory "+MemoryView.FORMAT_NAMES[memoryFormat]+" at "+addrText);
            data.setAddressControl(at);
            data.setRightControl(tabs[MEMORY]!=null?tabs[MEMORY]:rightToolbar);
            data.setRightTarget(LiveWorkspace.this::rightToolbarAligned);
            data.setRightEdgeWrap(horizontalToolbars?()->moveMemoryCursor(1,0,true):null);
            data.setVerticalStep(LiveWorkspace.this::stepMemoryRow);
            at.setOnKeyListener((v,code,event)->{
                if(code==android.view.KeyEvent.KEYCODE_DPAD_RIGHT){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN)data.focusFirstByte();return true;}
                if(code==android.view.KeyEvent.KEYCODE_DPAD_LEFT){
                    if(event.getAction()==android.view.KeyEvent.ACTION_DOWN){
                        if(horizontalToolbars)moveMemoryCursor(-1,16-MemoryView.FORMAT_WIDTHS[memoryFormat],true);
                        else if(targetButton!=null){targetButton.setFocusableInTouchMode(true);targetButton.requestFocus();}
                    }
                    return true;
                }
                return false;
            });
            at.setOnFocusChangeListener((v,on)->{UiStyle.select(at,on);if(on)selectMemoryAddress(rowAddr);});
            at.setOnClickListener(v->{selectMemoryAddress(rowAddr);jumpMemory();});
            data.setOnClickListener(v->{selectMemoryAddress(data.selectedAddress());editMemory();});
            data.setOnLongClickListener(v->{selectMemoryAddress(data.selectedAddress());rowMenu();return true;});
            data.setOnFocusChangeListener((v,on)->{
                data.setBackground(UiStyle.rounded(LiveWorkspace.this,UiStyle.TOOLBAR));
                data.setTextColor(UiStyle.WHITE);
                if(on){long selected=data.selectedAddress();data.setAddressCursor(selected);selectMemoryAddress(selected);}
                data.invalidate();
            });
            return row;
        }
    }
    private void bindMemoryRow(Button label,MemoryRowButton cell,long rowAddr){
        long pageBase=rowAddr&~511L;
        int start=(int)(rowAddr-pageBase);
        MemoryPage first=memoryPageCache.get(pageBase);
        byte[] bytes=first==null?EMPTY_BYTES_512:first.bytes;
        boolean[] valid=first==null?EMPTY_VALID_512:first.valid;
        byte[] pointers=first==null?null:first.pointers;
        boolean[] hits=first==null?null:first.hits;
        if(start+16>512){
            int firstLength=512-start;
            MemoryPage second=memoryPageCache.get(pageBase+512);
            byte[] rowBytes=new byte[16],rowPointers=new byte[16];
            boolean[] rowValid=new boolean[16],rowHits=new boolean[16];
            copyMemoryRowPart(first,start,firstLength,0,rowBytes,rowValid,rowPointers,rowHits);
            copyMemoryRowPart(second,0,16-firstLength,firstLength,rowBytes,rowValid,rowPointers,rowHits);
            bytes=rowBytes;valid=rowValid;pointers=rowPointers;hits=rowHits;
            pageBase=rowAddr;start=0;
        }
        label.setTextColor(anyValidRange(valid,start,16)?UiStyle.WHITE:MemoryRowButton.UNREADABLE);
        long selected=memoryBase+memorySelected;
        int cursor=selected>=rowAddr&&selected<rowAddr+16?(int)(selected-pageBase):-1;
        cell.bind(bytes,start,valid,pointers,hits,memoryFormat,pageBase,memoryDecimal,memoryAscii,signed,byteOrder,cursor);
    }
    private void copyMemoryRowPart(MemoryPage page,int from,int length,int to,byte[] bytes,boolean[] valid,byte[] pointers,boolean[] hits){
        if(page==null)return;
        int count=Math.min(length,page.bytes.length-from);
        if(count<=0)return;
        System.arraycopy(page.bytes,from,bytes,to,count);
        System.arraycopy(page.valid,from,valid,to,count);
        if(page.pointers!=null)System.arraycopy(page.pointers,from,pointers,to,count);
        if(page.hits!=null)System.arraycopy(page.hits,from,hits,to,count);
    }
    private void selectMemoryAddress(long address){
        long base=address&~511L;
        selectMemoryPage(base,memoryPageCache.get(base),(int)(address-base));
    }
    private void focusMemoryRow(final int pos,final int byteIndex,final int attemptsLeft){
        focusMemoryAddress(pos,memoryBase+byteIndex,attemptsLeft,-1);
    }
    private void focusMemoryAddress(final int pos,final long address,final int attemptsLeft,int top){
        if(tab!=MEMORY||memoryList==null||memoryAdapter==null)return;
        memoryList.post(()->{
            if(tab!=MEMORY||memoryList==null||memoryAdapter==null)return;
            if(memoryList.getHeight()<=0){if(attemptsLeft>0)focusMemoryAddress(pos,address,attemptsLeft-1,top);return;}
            memoryList.setSelectionFromTop(pos,top<0?Math.max(0,memoryList.getHeight()/3):top);
            memoryList.post(()->{
                if(tab!=MEMORY||memoryList==null)return;
                int first=memoryList.getFirstVisiblePosition();
                View row=memoryList.getChildAt(pos-first);
                if(row instanceof LinearLayout&&((LinearLayout)row).getChildCount()==2){
                    MemoryRowButton cell=(MemoryRowButton)((LinearLayout)row).getChildAt(1);
                    cell.setAddressCursor(address);
                    cell.setFocusableInTouchMode(true);
                    cell.requestFocus();
                    updateInformation();
                }else if(attemptsLeft>0){
                    focusMemoryAddress(pos,address,attemptsLeft-1,top);
                }
            });
        });
    }
    private void selectMemoryPage(long pageBase,MemoryPage page,int sel){
        if(page==null&&memoryBase!=pageBase){memoryBytes=null;memoryValid=null;memoryPointers=null;}
        memoryBase=pageBase;memorySelected=sel;
        if(page!=null){memoryBytes=page.bytes;memoryValid=page.valid;memoryPointers=page.pointers;}
        updateInformation();
    }
    private void fetchMemoryPage(long pageBase,boolean prefetchNeighbors){
        synchronized(fetchingPages){if(fetchingPages.contains(pageBase))return;fetchingPages.add(pageBase);}
        if(prefetchNeighbors){
            if(memoryPageCache.get(pageBase+512)==null)fetchMemoryPage(pageBase+512,false);
            if(pageBase>=512&&memoryPageCache.get(pageBase-512)==null)fetchMemoryPage(pageBase-512,false);
        }
        final int request=generation;
        pageLoader.submit(()->{
            try{
                MemoryView.Map map=memoryMap(request,false);long[] spans=map.readableSpans(pageBase,512);
                byte[] bytes=new byte[512];boolean[] valid=new boolean[512];
                for(int i=0;i+1<spans.length;i+=2){
                    int from=(int)(spans[i]-pageBase),len=(int)(spans[i+1]-spans[i]);
                    try{byte[] part=execute("read",Long.toUnsignedString(spans[i]),Integer.toString(len),null,request);if(part.length==len){System.arraycopy(part,0,bytes,from,len);Arrays.fill(valid,from,from+len,true);}}catch(IOException ignored){}
                }
                byte[] ptrs=MemoryView.pointerClasses(map,bytes,valid,pageBase,byteOrder);
                boolean[] hits=searchHighlightsFor(pageBase,bytes.length);
                runOnUiThread(()->{
                    if(request!=generation||isDestroyed())return;
                    MemoryPage mp=new MemoryPage(bytes,valid,ptrs,hits);
                    memoryPageCache.put(pageBase,mp);
                    if(memoryBase==pageBase){memoryBytes=bytes;memoryValid=valid;memoryPointers=ptrs;updateInformation();}
                    if(memoryList!=null&&memoryAdapter!=null){
                        int first=memoryList.getFirstVisiblePosition();
                        for(int i=0;i<memoryList.getChildCount();i++){
                            long rowAddr=memoryAdapter.addressAt(first+i);
                            if((rowAddr&~511L)!=pageBase&&((rowAddr+15)&~511L)!=pageBase)continue;
                            View row=memoryList.getChildAt(i);
                            if(row instanceof LinearLayout&&((LinearLayout)row).getChildCount()==2){
                                Button atBtn=(Button)((LinearLayout)row).getChildAt(0);
                                MemoryRowButton cell=(MemoryRowButton)((LinearLayout)row).getChildAt(1);
                                bindMemoryRow(atBtn,cell,rowAddr);
                            }
                        }
                    }
                });
            }catch(Exception ignored){}
            finally{synchronized(fetchingPages){fetchingPages.remove(pageBase);}}
        });
    }
    private void buildMemory() {
        memoryFocusPending=true;
        count=null;LinearLayout headings=line();headings.setPadding(dp(8),0,dp(8),0);TextView offset=text("Address",12);offset.setGravity(Gravity.CENTER);LinearLayout.LayoutParams hp=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),dp(27));hp.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);headings.addView(offset,hp);memoryHeader=new MemoryRowButton.Header(this);memoryHeader.setAscii(memoryAscii);memoryHeader.setFormat(memoryFormat);headings.addView(memoryHeader,new LinearLayout.LayoutParams(0,dp(27),1));content.addView(headings);
        if(memoryFilter==null&&!MemoryView.code(memoryFormat)){
            memoryList=new ListView(this);memoryList.setPadding(dp(8),0,dp(8),0);memoryList.setClipToPadding(false);memoryList.setDivider(null);memoryList.setDividerHeight(0);
            memoryList.setOverScrollMode(View.OVER_SCROLL_NEVER);memoryList.setItemsCanFocus(true);
            memoryAdapter=new MemoryRegionAdapter();memoryList.setAdapter(memoryAdapter);
            if(horizontalToolbars)memoryList.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob)->{
                if(b-t==ob-ot||b<=t||v!=memoryList)return;
                v.post(()->{if(v==memoryList&&memoryAdapter!=null)memoryAdapter.notifyDataSetChanged();});
            });
            content.addView(memoryList,new LinearLayout.LayoutParams(-1,0,1));
        }else{
            memoryList=null;memoryAdapter=null;
            listArea();if(rows!=null)rows.setPadding(dp(8),0,dp(8),0);
        }
        LinearLayout tools=line();
        UiToggleButton format=new UiToggleButton(this,"Hex","Decimal",memoryDecimal);
        controls.add(format);
        format.setOnCheckedChangeListener((v,on)->{
            memoryDecimal=on;
            if(memoryAdapter!=null)memoryAdapter.notifyDataSetChanged();
            else for(Button cell:liveButtons.values())if(cell instanceof MemoryRowButton)((MemoryRowButton)cell).update(memoryBytes,memoryValid,memoryPointers,memoryDecimal,memorySelected);
        });
        tools.addView(format,weight());
        UiToggleButton ascii=new UiToggleButton(this,"ASCII: Off","ASCII: On",memoryAscii);
        controls.add(ascii);
        ascii.setOnCheckedChangeListener((v,on)->{
            memoryAscii=on;
            if(memoryHeader!=null)memoryHeader.setAscii(on);
            renderMemory();
        });
        tools.addView(ascii,weight());
        tools.addView(button(MemoryView.FORMAT_NAMES[memoryFormat].replace(" code",""),this::memoryViewMenu),weight());tools.addView(button(memoryFilter==null?"Navigate":"Filter: "+memoryFilterText,this::memoryNavigate),weight());attachBottomBar(tools);
        if(skipNextBuildMemoryRead){skipNextBuildMemoryRead=false;}
        else if(memoryBytes==null&&memoryBase!=0)readMemory(memoryBase);else renderMemory();
    }
    /** MB-07: GG "Value format" counterpart — bytes, typed cells or decoded instructions. */
    private void memoryViewMenu(){
        String[] items=new String[MemoryView.FORMAT_NAMES.length+1];for(int i=0;i<MemoryView.FORMAT_NAMES.length;i++)items[i]=(i==memoryFormat?"● ":"○ ")+MemoryView.FORMAT_NAMES[i];items[items.length-1]="Pointer Color Legend";
        choices("Memory View",items,which->{if(which==items.length-1){pointerLegend();return;}memoryFormat=which;if(MemoryView.FORMAT_KIND[which]>=0){memoryKind=MemoryView.FORMAT_KIND[which];memorySelected-=memorySelected%MemoryView.FORMAT_WIDTHS[which];}else if(MemoryView.code(which)){/* Instruction words: Dword for ARM64/ARM, Word for Thumb, matching the code-row editor. */memoryKind=MemoryView.FORMAT_WIDTHS[which]==2?1:2;memorySelected-=memorySelected%MemoryView.FORMAT_WIDTHS[which];}getSharedPreferences("live-workspace",0).edit().putInt("memoryFormat",which).apply();memoryFocusPending=true;buildContent();});
    }
    private void pointerLegend(){
        StringBuilder out=new StringBuilder("Byte and typed cells are tinted when an aligned ").append(memoryMap!=null&&!memoryMap.wide?"32-bit":"64-bit").append(" value points into a mapped, readable region:\n\n");
        String[] swatch={"","Yellow","Purple","Pink","Magenta"};for(int i=1;i<MemoryView.POINTER_NAMES.length;i++)out.append(swatch[i]).append(" — ").append(MemoryView.POINTER_NAMES[i]).append(" memory\n");
        out.append("Gray ?? — unmapped or unreadable bytes\nWhite — no pointer (also values that point at unallocated memory)\n\nARM64 top-byte-tagged heap pointers are classified by their untagged address.");
        showDialog(new AlertDialog.Builder(this).setTitle("Pointer Colors").setMessage(out.toString()).setPositiveButton("Close",null).create());
    }
    /** MB-06/MB-08 navigation: regions, gap skipping and the GG wildcard filter. */
    private void memoryNavigate(){
        choices("Navigate Memory",new String[]{"Go To Address","Memory Regions List","Previous Region","Next Region",memoryFilter==null?"Filter Rows (^ $ * ?)":"Change Filter: "+memoryFilterText,"Clear Filter"},which->{
            if(which==0)jumpMemory();else if(which==1)memoryRegionList();else if(which==2||which==3)adjacentRegion(which==3);else if(which==4)memoryFilterDialog();else{memoryFilter=null;memoryFilterText="";buildContent();}
        });
    }
    private MemoryView.Map memoryMap(int request,boolean refresh)throws Exception{
        MemoryView.Map map=memoryMap;long now=android.os.SystemClock.uptimeMillis();
        if(map==null||refresh&&now-memoryMapMillis>3000){map=MemoryView.Map.parse(new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8));memoryMap=map;memoryMapMillis=now;}
        return map;
    }
    private void memoryRegionList(){
        task("Reading process regions...",false,request->{MemoryView.Map map=memoryMap(request,true);ArrayList<MemoryView.Region> readable=new ArrayList<>();for(MemoryView.Region r:map.regions)if(r.readable())readable.add(r);
            return()->{String[] items=new String[readable.size()];long here=memoryBase+memorySelected;int current=-1;for(int i=0;i<items.length;i++){MemoryView.Region r=readable.get(i);items[i]=r.describe();if(r.contains(here))current=i;}
                AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle(readable.size()+" readable regions").setItems(items,(d,i)->{rememberAddress(readable.get(i).start);readMemory(readable.get(i).start);}).setNegativeButton("Close",null).create();showDialog(dialog);
                if(current>=0){final int at=current;dialog.getListView().post(()->dialog.getListView().setSelection(at));}};});
    }
    private void adjacentRegion(boolean forward){
        final long here=memoryBytes==null?0:memoryBase+memorySelected;
        task("Reading process regions...",false,request->{MemoryView.Map map=memoryMap(request,true);MemoryView.Region target=forward?map.nextReadable(here):map.previousReadable(here);
            if(target==null)return()->setMessage(forward?"No readable region after this address.":"No readable region before this address.");
            return()->{rememberAddress(target.start);readMemory(target.start,target.describe());};});
    }
    private void memoryFilterDialog(){
        LinearLayout form=column();EditText input=field("Filter: ^ start, $ end, * any run, ? one character",memoryFilterText);form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Filter Memory Rows",null)).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);
        Runnable submit=()->{String value=input.getText().toString();if(value.length()>256){Toast.makeText(this,"Filters are limited to 256 characters.",Toast.LENGTH_LONG).show();return;}memoryFilter=MemoryView.filter(value);memoryFilterText=memoryFilter==null?"":value.trim();dialog.dismiss();memoryFocusPending=true;buildContent();setMessage(memoryFilter==null?"Memory filter cleared.":"Showing rows that match "+memoryFilterText+". Scroll to filter more memory.");};
        dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.requestFocus();input.selectAll();
    }
    private java.util.BitSet memoryMatches(){java.util.BitSet out=new java.util.BitSet();if(memoryBytes!=null&&!MemoryView.code(memoryFormat)){boolean[] hits=memoryRowHits();for(int i=0;i<hits.length;i++)if(hits[i])out.set(i);}return out;}
    /** ONE native batch over the whole window: per-row filter matches, never one call per row. */
    private boolean[] memoryRowHits(){boolean[] hits=new boolean[(memoryBytes.length+15)/16];MemoryView.rows(memoryBytes,memoryValid,0,memoryBytes.length,memoryBase,memoryFormat,memoryDecimal,memoryAscii,signed,byteOrder,memoryFilter==null?null:memoryFilterText,hits);return hits;}
    private boolean[] searchHighlights(){return searchHighlightsFor(memoryBase,memoryBytes==null?0:memoryBytes.length);}
    private boolean[] searchHighlightsFor(long base,int len){
        if(results==null||results.size()==0||len<=0)return null;
        long end=base+len;
        long searchStart=Long.compareUnsigned(base,8)>=0?base-8:0;
        long lo=0,hi=results.size();
        while(lo<hi){long mid=(lo+hi)>>>1;if(Long.compareUnsigned(results.address(mid),searchStart)<0)lo=mid+1;else hi=mid;}
        boolean[] hits=null;
        for(long i=lo;i<results.size();i++){
            long at=results.address(i);
            if(Long.compareUnsigned(at,end)>=0)break;
            int w=LiveValue.WIDTHS[results.kind(i)];
            for(int j=0;j<w;j++){
                long b=at+j;
                if(Long.compareUnsigned(b,base)>=0&&Long.compareUnsigned(b,end)<0){
                    if(hits==null)hits=new boolean[len];
                    hits[(int)(b-base)]=true;
                }
            }
        }
        return hits;
    }
    private void renderMemory(){
        if(tab!=MEMORY)return;
        if(memoryList!=null&&memoryAdapter!=null){
            if(memoryBytes==null){memoryAdapter.setRegions(null,0,16);updateInformation();return;}
            memoryPointers=MemoryView.pointerClasses(memoryMap,memoryBytes,memoryValid,memoryBase,byteOrder);
            memoryPageCache.put(memoryBase,new MemoryPage(memoryBytes,memoryValid,memoryPointers,searchHighlights()));
            memoryAdapter.setRegions(memoryMap,memoryBase,memoryBase+memoryBytes.length);
            if(memoryFocusPending){
                memoryFocusPending=false;
                final int pos=memoryAdapter.positionOf(memoryBase+memorySelected);
                focusMemoryRow(pos,memorySelected,8);
            }
            updateInformation();updateButtons();
            return;
        }
        if(rows==null)return;clearRows();if(memoryBytes==null){rows.addView(text("Choose an address to read memory.",16));return;}
        memoryPointers=MemoryView.pointerClasses(memoryMap,memoryBytes,memoryValid,memoryBase,byteOrder);
        final boolean[] highlights=searchHighlights();
        updateInformation();
        if(MemoryView.code(memoryFormat)){renderMemoryCode();return;}
        final int rowH=memoryRowHeightPx();
        final ArrayList<MemoryRowButton> shown=new ArrayList<>();final ArrayList<Button> addresses=new ArrayList<>();
        final boolean[] rowHits=memoryFilter==null?null:memoryRowHits();
        for(int start=0;start<memoryBytes.length;start+=16){
            if(rowHits!=null&&!rowHits[start/16])continue;
            final int firstByte=start,rowIndex=shown.size();LinearLayout row=line();Button at=button(address(memoryBase+start),()->{memorySelected=firstByte;jumpMemory();});at.setTextSize(12);at.setSingleLine(true);at.setPadding(dp(6),0,dp(6),0);at.setAutoSizeTextTypeUniformWithConfiguration(8,12,1,android.util.TypedValue.COMPLEX_UNIT_SP);if(!MemoryView.allValid(memoryValid,start,16))at.setTextColor(MemoryView.any(Arrays.copyOfRange(memoryValid,start,start+16))?UiStyle.WHITE:MemoryRowButton.UNREADABLE);LinearLayout.LayoutParams ap=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),rowH);ap.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);row.addView(at,ap);
            MemoryRowButton data=new MemoryRowButton(this,memoryBytes,start,memoryDecimal,memoryAscii,memorySelected,index->{memorySelected=index;for(Button cell:liveButtons.values())if(cell instanceof MemoryRowButton)((MemoryRowButton)cell).setCursor(index);updateInformation();});data.setView(memoryFormat,memoryValid,memoryPointers,memoryBase,signed,byteOrder);data.setHighlights(highlights);data.setAddressControl(at);at.setOnKeyListener((v,code,event)->{if(code==android.view.KeyEvent.KEYCODE_DPAD_RIGHT){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN)data.focusFirstByte();return true;}if(code==android.view.KeyEvent.KEYCODE_DPAD_LEFT){if(event.getAction()==android.view.KeyEvent.ACTION_DOWN&&rowIndex>0)shown.get(rowIndex-1).focusLastByte();return true;}return false;});
            View.OnFocusChangeListener addressFocus=at.getOnFocusChangeListener();at.setOnFocusChangeListener((v,on)->{if(addressFocus!=null)addressFocus.onFocusChange(v,on);if(on){memorySelected=firstByte;for(Button cell:liveButtons.values())if(cell instanceof MemoryRowButton)((MemoryRowButton)cell).setCursor(firstByte);updateInformation();}});
            controls.add(data);liveButtons.put((long)(start),data);data.setContentDescription("Memory "+MemoryView.FORMAT_NAMES[memoryFormat]+" at "+address(memoryBase+start));if(memoryFocusPending&&memorySelected>=start&&memorySelected<start+16){memoryFocusPending=false;final LinearLayout focusRow=row;final ScrollView scroller=resultScroll;data.setFocusableInTouchMode(true);data.post(()->{if(tab!=MEMORY||!data.isAttachedToWindow()||!inside(data,rows))return;data.requestFocus();if(scroller!=null)scroller.post(()->scroller.scrollTo(0,Math.max(0,focusRow.getTop()-Math.max(0,(scroller.getHeight()-focusRow.getHeight())/2))));});}data.setOnClickListener(v->editMemory());data.setOnLongClickListener(v->{if(memorySelected<firstByte||memorySelected>=firstByte+16)memorySelected=firstByte;rowMenu();return true;});row.addView(data,new LinearLayout.LayoutParams(0,rowH,1));LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);size.topMargin=dp(4);rows.addView(row,size);
            shown.add(data);addresses.add(at);
        }
        if(shown.isEmpty())rows.addView(text("No rows on this page match "+memoryFilterText+". Scroll to keep filtering.",14));
        for(int i=0;i<shown.size();i++){
            int next=(i+1)%shown.size();
            if(horizontalToolbars)shown.get(i).setRightEdgeWrap(shown.get(next)::focusFirstByte);
            else shown.get(i).setNextAddressControl(addresses.get(next));
        }
        rows.post(this::alignResultViewport);updateButtons();
    }
    /** Instruction rows (ARM64/ARM/Thumb). Tapping edits the instruction word through the guarded typed editor. */
    private void renderMemoryCode(){
        ArrayList<MemoryView.Instruction> decoded;try{decoded=MemoryView.disassemble(memoryBytes,memoryValid,memoryBase,memoryFormat,LiveWorkspace::disassembleLivePage);}catch(RuntimeException error){rows.addView(text("Disassembly unavailable: "+error.getMessage(),14));return;}
        memoryCode=decoded;int shown=0;final int rowH=memoryRowHeightPx();
        for(MemoryView.Instruction insn:decoded){
            String line=(insn.bytes.isEmpty()?"??":insn.bytes)+"   "+insn.text;
            if(memoryFilter!=null&&!MemoryView.matches(memoryFilter,address(insn.address)+" "+line))continue;
            final int offset=insn.offset,length=insn.length;final boolean readable=!insn.bytes.isEmpty();LinearLayout row=line();
            Button at=button(address(insn.address),()->{memorySelected=offset;jumpMemory();});at.setTextSize(12);at.setSingleLine(true);at.setPadding(dp(6),0,dp(6),0);at.setAutoSizeTextTypeUniformWithConfiguration(8,12,1,android.util.TypedValue.COMPLEX_UNIT_SP);if(!readable)at.setTextColor(MemoryRowButton.UNREADABLE);LinearLayout.LayoutParams ap=new LinearLayout.LayoutParams(dp(MemoryRowButton.ADDRESS_COLUMN_DP),rowH);ap.rightMargin=dp(MemoryRowButton.COLUMN_GAP_DP);row.addView(at,ap);
            Button body=button(line,()->{if(!readable){setMessage("This instruction is in unreadable memory.");return;}memorySelected=offset;memoryKind=length==2?1:length==8?3:2;editMemory();});body.setTypeface(android.graphics.Typeface.MONOSPACE);body.setAllCaps(false);body.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);body.setPadding(dp(8),0,dp(8),0);body.setAutoSizeTextTypeUniformWithConfiguration(8,13,1,android.util.TypedValue.COMPLEX_UNIT_SP);if(!readable)body.setTextColor(MemoryRowButton.UNREADABLE);body.setContentDescription("Instruction at "+address(insn.address)+": "+insn.text);
            View.OnFocusChangeListener focus=body.getOnFocusChangeListener();body.setOnFocusChangeListener((v,on)->{if(focus!=null)focus.onFocusChange(v,on);if(on){memorySelected=offset;updateInformation();}});body.setOnLongClickListener(v->{memorySelected=offset;rowMenu();return true;});
            if(memoryFocusPending&&memorySelected>=offset&&memorySelected<offset+length){memoryFocusPending=false;final int index=shown;body.post(()->{if(tab!=MEMORY||!body.isAttachedToWindow())return;if(!inToolbar(root.findFocus()))body.requestFocus();if(resultScroll!=null)resultScroll.post(()->resultScroll.scrollTo(0,index*(rowH+dp(4))));});}
            row.addView(body,new LinearLayout.LayoutParams(0,rowH,1));LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);size.topMargin=dp(4);rows.addView(row,size);shown++;
        }
        if(shown==0)rows.addView(text(memoryFilter!=null?"No instructions on this page match "+memoryFilterText+".":"No readable instructions on this page.",14));
        rows.post(this::alignResultViewport);updateButtons();
    }
    private static final int CHEAT_LIMIT=200;
    private ArrayList<ImportedCheats.Entry> cheatEntries=new ArrayList<>();
    private final HashMap<String,ArrayList<LiveSavedList.Entry>> cheatHeld=new HashMap<>();
    private final HashMap<String,String> cheatSourceKeys=new HashMap<>();
    private String cheatBankStatus="";
    private boolean cheatBankReady;
    private int cheatLoadEpoch;
    private void buildCheats(){
        LinearLayout header=line();header.setPadding(dp(8),dp(3),dp(8),0);addHeading(header,"Pin",dp(50),0);addHeading(header,"Select",dp(50),0);alignHeading(addHeading(header,"Cheat",0,1),12);addHeading(header,"Active",dp(60),0);content.addView(header);headingRows[tab]=header;header.setVisibility(View.GONE);count=null;listArea();if(rows!=null)rows.setPadding(dp(8),0,dp(8),0);
        LinearLayout bar=line();String[] labels={"Library","Import File","Detect Game","Selected","Reload"};Runnable[] calls={()->choices("Cheat Library",new String[]{"Choose Cheat Directory","Create Blank Cheat File","Import Cheat Database (.db / .zip / text)"},which->{hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("cheatLibraryAction",new String[]{"directory","blank","database"}[which]));}),()->{hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("cheatLibraryAction","database"));},this::detectGameCheats,this::selectedCheatsMenu,this::loadCheats};for(int i=0;i<labels.length;i++)bar.addView(button(labels[i],calls[i]),weight());attachBottomBar(bar);
        if(cheatsCleared)renderCheats();else loadCheats();
    }
    /** Opens the file screen for a cheat-library action: "directory", "blank" (new cheat file) or "database" (import). */
    private void cheatLibraryAction(String action){hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("cheatLibraryAction",action));}
    private void loadCheats(){
        if(isDestroyed())return;
        cheatsCleared=false;
        final int epoch=++cheatLoadEpoch,request=generation;
        cheatBankReady=false;
        cheatBankStatus="Checking cheat RAM…";
        renderCheats();
        worker.submit(()->{CheatLibrary.removeLegacyDefaults(this);
        ArrayList<ImportedCheats.Entry> loaded=new ArrayList<>();ArrayList<File> files=new ArrayList<>();File folder=new File(getFilesDir(),"cheat-imports");File[] archives=folder.listFiles((dir,name)->name.matches("(?i).*[.](txt|cht|ini|db|pnach|xml|dat)$"));boolean cw=false,profile=false;if(archives!=null){Arrays.sort(archives,(x,y)->x.getName().compareTo(y.getName()));for(File file:archives){files.add(file);cw|=file.getName().endsWith(".txt");profile|=file.getName().endsWith(".cht");}}
        try{loaded.addAll(CheatLibrary.directory(this));}catch(Exception e){ImportedCheats.Entry issue=new ImportedCheats.Entry();issue.id="directory-error";issue.name="Cheat Directory";issue.source="Directory";issue.problem=e.getMessage();loaded.add(issue);}
        /* Local-editor staging files (cwcheat-import.txt, retroshark-profile.cht) are no longer listed: every import is archived in cheat-imports. */
        for(File file:files){if(!file.isFile())continue;try{if(file.length()>16*1024*1024)throw new IOException("File exceeds 16 MiB");String stamp=file.lastModified()+":"+file.length();ArrayList<ImportedCheats.Entry> entries=CheatLibrary.cached("file:"+file.getPath(),stamp);if(entries==null){entries=CheatLibrary.parse(new String(java.nio.file.Files.readAllBytes(file.toPath()),StandardCharsets.UTF_8),file.getName());CheatLibrary.remember("file:"+file.getPath(),stamp,entries);}if(loaded.size()+entries.size()>8192)throw new IOException("Imported list exceeds 8192 entries");loaded.addAll(entries);}catch(Exception e){ImportedCheats.Entry error=new ImportedCheats.Entry();error.id=file.getName()+":error";error.source=file.getName();error.name=file.getName();error.problem=e.getMessage();loaded.add(error);}}
        boolean verified=false;
        if(!loaded.isEmpty())try{verifiedCheatBank(request);verified=true;}catch(Exception ignored){}
        // Verify RAM automatically after a load: confirm the bank from the game-ID signature, otherwise open the check.
        boolean prompt=false;String profileId="";
        if(!loaded.isEmpty()&&!verified&&targetValid){
            EmulatorTools.GameId det=targetGame();String maps=null;
            try{if(det==null||!det.found()||det.bankStart==0){det=EmulatorTools.detectGameIdFull(helper,pid,token);maps=det.maps;}}catch(Exception ignored){}
            if(det!=null)profileId=det.profile;
            EmulatorTools.Reader reader=(address,length)->execute("read",Long.toUnsignedString(address),Integer.toString(length),null,request);
            if(EmulatorTools.autoVerify(this,helper,pid,token,det,maps,reader))try{verifiedCheatBank(request);verified=true;}catch(Exception ignored){}
            prompt=!verified;
        }
        final boolean bankReady=verified,askToVerify=prompt;final String verifyProfile=profileId;
        runOnUiThread(()->{
            if(isDestroyed()||epoch!=cheatLoadEpoch||cheatsCleared)return;
            cheatBankReady=bankReady;
            cheatBankStatus=loaded.isEmpty()?"":bankReady?"RAM verified":"RAM verification required";
            sortCheatsByDetectedGame(loaded);
            cheatSourceKeys.clear();
            loadCheatEdits(loaded);
            cheatEntries=loaded;
            renderCheats();
            if(bankReady)setMessage("Cheat RAM verified automatically.");
            String targetKey=pid+":"+token;
            if(askToVerify&&tab==CHEATS&&!busy&&!targetKey.equals(cheatVerifyPrompted)){cheatVerifyPrompted=targetKey;setMessage("Cheat RAM could not be confirmed automatically. Check a known value.");EmulatorTools.verifyFor(this,pid,token,helper,verifyProfile,this::loadCheats);}
        });
    });}
    /** The target whose cheat RAM check was already opened automatically, so a reload does not reopen it. */
    private String cheatVerifyPrompted="";
    private EmulatorMemory.Bank verifiedCheatBank(int request)throws Exception{
        EmulatorMemory.Bank bank=EmulatorTools.verifiedBank(this,pid,token);
        MemoryView.Map map=MemoryView.Map.parse(new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8));
        for(long address=bank.host;Long.compareUnsigned(address,bank.end)<0;){
            MemoryView.Region region=map.at(address);
            if(region==null||!region.readable()||region.access.length()<2||region.access.charAt(1)!='w')
                throw new IOException("The verified RAM bank is no longer readable and writable. Verify it again.");
            address=region.end;
        }
        return bank;
    }
    private void verifyCheatRam(){
        if(targetValid&&!busy)EmulatorTools.verifyFor(this,pid,token,helper,targetGame()==null?"":targetGame().profile,this::loadCheats);
    }
    private int sortCheatsByDetectedGame(ArrayList<ImportedCheats.Entry> list){
        if(targetGame()==null||!targetGame().found())return 0;
        String needle=targetGame().gameId.replaceAll("[^A-Za-z0-9]","").toUpperCase(Locale.ROOT);
        if(needle.isEmpty())return 0;
        ArrayList<ImportedCheats.Entry> matched=new ArrayList<>(),rest=new ArrayList<>();
        for(ImportedCheats.Entry e:list){
            String hay=(e.game+" "+e.source).replaceAll("[^A-Za-z0-9]","").toUpperCase(Locale.ROOT);
            if(hay.contains(needle))matched.add(e);else rest.add(e);
        }
        if(!matched.isEmpty()){list.clear();list.addAll(matched);list.addAll(rest);}
        return matched.size();
    }
    private void detectGameCheats(){
        if(busy)return;
        worker.submit(()->{
            try{
                EmulatorTools.GameId det=EmulatorTools.detectGameId(helper,pid,token);
                runOnUiThread(()->{
                    if(isDestroyed())return;
                    if(!det.found()){setMessage("No console game ID detected in open files or guest RAM.");return;}
                    String needle=det.gameId.replaceAll("[^A-Za-z0-9]","").toUpperCase(Locale.ROOT);
                    ArrayList<ImportedCheats.Entry> matched=new ArrayList<>(),rest=new ArrayList<>();
                    for(ImportedCheats.Entry e:cheatEntries){
                        String hay=(e.game+" "+e.source).replaceAll("[^A-Za-z0-9]","").toUpperCase(Locale.ROOT);
                        if(!needle.isEmpty()&&hay.contains(needle))matched.add(e);else rest.add(e);
                    }
                    if(!matched.isEmpty()){cheatEntries.clear();cheatEntries.addAll(matched);cheatEntries.addAll(rest);if(tab==CHEATS)renderCheats();}
                    setMessage(det.system+" "+det.gameId+(det.title.isEmpty()?"":" ("+det.title+")")+" via "+("fd".equals(det.source)?"open file":"RAM")+" · "+matched.size()+" matching cheats");
                });
            }catch(Exception e){runOnUiThread(()->setMessage(e.getMessage()));}
        });
    }
    private boolean cheatActive(String id){ArrayList<LiveSavedList.Entry> held=cheatHeld.get(id);if(held==null||held.isEmpty())return false;for(LiveSavedList.Entry entry:held)if(entry.held==null)return false;return true;}
    private void stopCheat(String id){ArrayList<LiveSavedList.Entry> held=cheatHeld.remove(id);if(held!=null)for(LiveSavedList.Entry entry:held)entry.held=null;}
    private android.content.SharedPreferences cheatPreferences(){return getSharedPreferences("cheat-list",0);}
    private String cheatSourceKey(ImportedCheats.Entry entry){
        return cheatSourceKeys.getOrDefault(entry.id,entry.id);
    }
    private void loadCheatEdits(ArrayList<ImportedCheats.Entry> loaded){
        ArrayList<ImportedCheats.Entry> changed=new ArrayList<>();
        ArrayList<Integer> positions=new ArrayList<>();
        ArrayList<String> changes=new ArrayList<>();
        for(int i=0;i<loaded.size();i++){
            ImportedCheats.Entry original=loaded.get(i);
            String raw=cheatEditText(original);
            if(raw.isEmpty())continue;
            try{
                org.json.JSONArray edit=new org.json.JSONArray(raw);
                String name=edit.getString(0),code=edit.getString(1);
                changed.add(original);positions.add(i);changes.add(name);changes.add(code);
            }catch(org.json.JSONException ignored){}
        }
        if(changed.isEmpty())return;
        ArrayList<ImportedCheats.Entry> edits=ImportedCheats.savedEdits(changed,changes.toArray(new String[0]));
        for(int i=0;i<edits.size();i++)loaded.set(positions.get(i),edits.get(i));
    }
    private String cheatEditText(ImportedCheats.Entry original){
        int fingerprint=Objects.hash(original.name,original.format,original.profileKind,original.bigEndian,original.offset,original.value);
        for(long[] code:original.codes)fingerprint=31*fingerprint+Arrays.hashCode(code);
        if(!original.tokens.isEmpty())fingerprint=31*fingerprint+original.tokens.hashCode();
        String key=original.id+":"+Integer.toHexString(fingerprint);
        cheatSourceKeys.put(original.id,key);
        return cheatPreferences().getString("edit:"+key,"");
    }
    private UiToggleButton rowToggle(String off,String on,boolean checked,String description){
        UiToggleButton toggle=new UiToggleButton(this,off,on,checked);
        toggle.setTextSize(11);
        toggle.setPadding(0,0,0,0);
        toggle.setMinHeight(0);
        toggle.setMinimumHeight(0);
        toggle.setContentDescription(description);
        controls.add(toggle);
        return toggle;
    }
    private UiToggleButton iconToggle(String off,String on,boolean checked,String description){
        UiToggleButton toggle=UiToggleButton.icon(this,off,on,checked,description);controls.add(toggle);return toggle;
    }
    private UiToggleButton pinToggle(boolean pinned,String description){return iconToggle(UiIcons.PIN,UiIcons.PIN_ON,pinned,description);}
    private UiToggleButton selectBox(boolean checked,String description){return iconToggle(UiIcons.CHECKBOX,UiIcons.CHECKBOX_ON,checked,description);}
    private void renderCheats(){
        if(tab!=CHEATS||rows==null)return;
        int scrollY=resultScroll==null?0:resultScroll.getScrollY();
        clearRows();
        updateInformation();
        showHeadings(!cheatEntries.isEmpty());
        if(cheatEntries.isEmpty()){emptyActions(new String[]{"Create File","Import File"},new String[]{UiIcons.NEW_FILE,UiIcons.IMPORT},new Runnable[]{()->cheatLibraryAction("blank"),()->cheatLibraryAction("database")});return;}
        Set<String> pins=cheatPreferences().getStringSet("pins",Collections.emptySet());
        ArrayList<ImportedCheats.Entry> ordered=new ArrayList<>(cheatEntries);
        ordered.sort(Comparator.comparing(entry->!pins.contains(cheatSourceKey(entry))));
        for(int i=0;i<Math.min(CHEAT_LIMIT,ordered.size());i++){
            ImportedCheats.Entry entry=ordered.get(i);
            int height=searchRowHeightPx();
            LinearLayout row=line();
            UiToggleButton pin=pinToggle(pins.contains(cheatSourceKey(entry)),"Pin "+entry.name);
            pin.setOnCheckedChangeListener((v,on)->{
                Set<String> next=new HashSet<>(cheatPreferences().getStringSet("pins",Collections.emptySet()));
                if(on)next.add(cheatSourceKey(entry));else next.remove(cheatSourceKey(entry));
                cheatPreferences().edit().putStringSet("pins",next).apply();
                if(resultScroll!=null)resultScroll.scrollTo(0,0);
                renderCheats();
            });
            LinearLayout.LayoutParams pinSize=new LinearLayout.LayoutParams(dp(46),height);pinSize.rightMargin=dp(4);
            row.addView(pin,pinSize);
            UiToggleButton check=selectBox(checkedCheats.contains(entry.id),"Select "+entry.name);
            check.setOnCheckedChangeListener((v,on)->{if(on)checkedCheats.add(entry.id);else checkedCheats.remove(entry.id);updateInformation();});
            LinearLayout.LayoutParams checkSize=new LinearLayout.LayoutParams(dp(46),height);checkSize.rightMargin=dp(4);
            row.addView(check,checkSize);
            Button detail=button(entry.name,()->editCheat(entry));
            detail.setTextSize(13);
            detail.setEllipsize(android.text.TextUtils.TruncateAt.END);
            detail.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);
            detail.setContentDescription(entry.name+(entry.game.isEmpty()?"":" · "+entry.game));
            row.addView(detail,new LinearLayout.LayoutParams(0,height,1));
            UiToggleButton active=rowToggle("Off","On",cheatActive(entry.id),"Active: "+entry.name);
            if(entry.problem!=null||!cheatBankReady&&!cheatActive(entry.id)){
                active.setTag("unavailable");
                active.setEnabled(false);
                active.setAlpha(.45f);
            }
            active.setOnClickListener(v->{
                boolean wasActive=cheatActive(entry.id);
                active.setChecked(wasActive);
                if(wasActive){stopCheat(entry.id);active.setChecked(false);updateInformation();}
                else activateCheat(entry);
            });
            LinearLayout.LayoutParams activeSize=new LinearLayout.LayoutParams(dp(56),height);activeSize.leftMargin=dp(4);
            row.addView(active,activeSize);
            LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);
            size.topMargin=dp(4);
            rows.addView(row,size);
        }
        ScrollView scroller=resultScroll;
        if(scrollY>0&&scroller!=null)scroller.post(()->scroller.scrollTo(0,scrollY));
    }
    private void editCheat(ImportedCheats.Entry entry){
        LinearLayout form=column();
        EditText name=field("Cheat name",entry.name);
        form.addView(name);
        // Same single-line box as the name: plain hexadecimal (as written in the cheat file), codes separated by "; ".
        EditText codes=field(entry.profile?"RAM offset and value (hex)":"Code: address value (hex)",ImportedCheats.editableCodes(entry).replace("\n","; "));
        codes.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS|android.text.InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        codes.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(8192),new android.text.InputFilter.AllCaps()});
        if(entry.problem!=null)codes.setEnabled(false);
        form.addView(codes);
        String details=entry.source+(entry.game.isEmpty()?"":" · "+entry.game);
        if(entry.problem!=null)details+="\n"+entry.problem;
        else if(!cheatBankReady)details+="\nVerify RAM before opening or activating this cheat.";
        TextView note=text(details+"\nCodes are hexadecimal: address then value, e.g. 18A51790 0000012C. Separate codes with a semicolon. Changes are saved locally.",12);
        note.setPadding(dp(4),dp(6),dp(4),0);
        form.addView(note);
        // Same window as value edits: fitted between the toolbars, with the title and actions in the footer.
        // Selecting a cheat opens this window directly; Open in RAM (or Verify RAM) lives here.
        LinearLayout title=valueTitle("Edit Cheat",null);
        int actions=entry.problem==null?3:2;
        Button cancelEdit=appendValueAction(title,"Cancel",48,actions);
        Button ramAction=null;
        if(entry.problem==null)ramAction=appendValueAction(title,cheatBankReady?"Open in RAM":"Verify RAM",64,actions);
        Button saveEdit=appendValueAction(title,"Save",48,actions);
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert)
            .setView(valueDialogBody(form,name,new EditText[]{name,codes},title)).create();
        // Boxes sit centred in the window with clear space above, not flush with its top edge.
        form.setGravity(Gravity.CENTER_VERTICAL);form.setPadding(0,dp(16),0,dp(16));
        showDialog(dialog);fitBetweenToolbars(dialog);
        cancelEdit.setOnClickListener(v->dialog.cancel());
        if(ramAction!=null)ramAction.setOnClickListener(v->{dialog.dismiss();if(cheatBankReady)openCheatInMemory(entry);else verifyCheatRam();});
        Runnable submit=()->{
            try{
                String label=name.getText().toString().trim(),source=ImportedCheats.normalizeCodes(codes.getText().toString());
                if(label.isEmpty()||label.length()>64)throw new IllegalArgumentException("Use a cheat name of 1–64 characters.");
                ImportedCheats.Entry edit=ImportedCheats.edited(entry,label,source);
                if(cheatBankReady&&edit.problem==null)ImportedCheats.plan(edit,EmulatorTools.verifiedBank(this,pid,token));
                org.json.JSONArray savedEdit=new org.json.JSONArray().put(label).put(ImportedCheats.editableCodes(edit));
                cheatPreferences().edit().putString("edit:"+cheatSourceKey(entry),savedEdit.toString()).apply();
                stopCheat(entry.id);
                int index=cheatEntries.indexOf(entry);
                if(index>=0)cheatEntries.set(index,edit);
                dialog.dismiss();
                renderCheats();
                setMessage("Cheat saved locally.");
            }catch(Exception e){Toast.makeText(this,e.getMessage()==null?"Invalid cheat.":e.getMessage(),Toast.LENGTH_LONG).show();}
        };
        saveEdit.setOnClickListener(v->submit.run());
        modalKeys(dialog,submit);name.requestFocus();
    }
    private void openCheatInMemory(ImportedCheats.Entry entry){
        task("Resolving cheat addresses…",false,request->{
            ArrayList<ImportedCheats.Write> writes=ImportedCheats.plan(entry,verifiedCheatBank(request));
            return ()->{
                java.util.function.IntConsumer open=index->{
                    ImportedCheats.Write write=writes.get(index);
                    openMemoryAt(write.address,write.kind);
                };
                if(writes.size()==1)open.accept(0);
                else{
                    String[] addresses=new String[writes.size()];
                    for(int i=0;i<addresses.length;i++)addresses[i]=address(writes.get(i).address);
                    choices("Open in Memory Browser",addresses,open::accept);
                }
            };
        });
    }
    private void activateCheat(ImportedCheats.Entry entry){activateCheats(Collections.singletonList(entry));}
    /** Activates one or more cheats as one guarded write batch; each cheat keeps its own held values. */
    private void activateCheats(List<ImportedCheats.Entry> entries){
        if(busy||!cheatBankReady||entries.isEmpty())return;
        task(entries.size()==1?"Preparing cheat…":"Preparing "+entries.size()+" cheats…",false,request->{
            EmulatorMemory.Bank bank=verifiedCheatBank(request);
            ArrayList<Edit> edits=new ArrayList<>();
            LinkedHashMap<ImportedCheats.Entry,ArrayList<Edit>> per=new LinkedHashMap<>();
            Iterator<ArrayList<ImportedCheats.Write>> plans=ImportedCheats.plans(entries,bank).iterator();
            for(ImportedCheats.Entry entry:entries){
                ArrayList<Edit> own=new ArrayList<>();
                for(ImportedCheats.Write write:plans.next()){
                    byte[] before=execute("read",Long.toUnsignedString(write.address),Integer.toString(write.value.length),null,request);
                    if(before.length!=write.value.length)throw new IOException("Incomplete cheat value.");
                    own.add(new Edit(write.address,write.kind,before,write.value));
                }
                per.put(entry,own);edits.addAll(own);
            }
            return ()->applyEdits(edits,true,entries.size()==1?"Activating cheat…":"Activating "+entries.size()+" cheats…",()->{
                for(Map.Entry<ImportedCheats.Entry,ArrayList<Edit>> item:per.entrySet()){
                    ArrayList<LiveSavedList.Entry> held=new ArrayList<>();
                    for(Edit edit:item.getValue()){
                        LiveSavedList.Entry value=new LiveSavedList.Entry(item.getKey().name,edit.address,edit.kind,edit.after);
                        value.held=edit.after.clone();
                        value.nextCheck=0;
                        held.add(value);
                    }
                    cheatHeld.put(item.getKey().id,held);
                }
                renderCheats();
            });
        });
    }
    private final HashSet<String> checkedCheats=new HashSet<>();
    private ArrayList<ImportedCheats.Entry> checkedCheatEntries(){
        ArrayList<ImportedCheats.Entry> out=new ArrayList<>();
        for(ImportedCheats.Entry entry:cheatEntries)if(checkedCheats.contains(entry.id))out.add(entry);
        return out;
    }
    private void selectedCheatsMenu(){
        ArrayList<ImportedCheats.Entry> picked=checkedCheatEntries();
        String[] options={"Turn Selected On","Turn Selected Off","Select All Shown","Clear Selection","Verify RAM"};
        choices(picked.size()+" cheats selected",options,which->{
            if(which==0){
                if(!cheatBankReady){setMessage("Verify RAM before activating cheats.");return;}
                ArrayList<ImportedCheats.Entry> ready=new ArrayList<>();
                for(ImportedCheats.Entry entry:picked)if(entry.problem==null&&!cheatActive(entry.id))ready.add(entry);
                if(ready.isEmpty()){setMessage("No selected cheat is ready to turn on.");return;}
                activateCheats(ready);
            }else if(which==1){
                int stopped=0;for(ImportedCheats.Entry entry:picked)if(cheatActive(entry.id)){stopCheat(entry.id);stopped++;}
                renderCheats();setMessage(stopped+" cheats turned off.");
            }else if(which==2){
                for(int i=0;i<Math.min(CHEAT_LIMIT,cheatEntries.size());i++)checkedCheats.add(cheatEntries.get(i).id);
                renderCheats();
            }else if(which==3){checkedCheats.clear();renderCheats();}
            else verifyCheatRam();
        });
    }
    @Override protected void onDisplayMoved(){if(pickerShowing){chooseTarget();return;}buildWorkspace();if(resultScroll!=null)resultScroll.post(this::alignResultViewport);}
    void hotkeyChanged(){if(tab==0)buildContent();}
    /** Runs a launcher file transfer (document picker) with the overlay minimized. */
    private void localAction(String key){hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("localAction",key));}
    private void buildSettings(){
        String[] sections={"System","Controls","Tools","Storage","Diagnostics","Help","Quit"};
        LinearLayout nav=line();
        nav.setGravity(Gravity.CENTER_VERTICAL);
        // Top row mirrors the game information bar (same height, insets and bottom divider); the bottom row gets a top divider.
        if(horizontalToolbars){nav.setPadding(dp(5),dp(9),dp(5),dp(3));nav.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,false,false,true));}
        else{nav.setPadding(dp(5),dp(6),dp(5),dp(6));nav.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,true,false,false));}
        for(int i=0;i<sections.length;i++){final int destination=i;Button section=button(sections[i],()->{settingsPage=destination;activeHelpTopic=null;buildContent();});section.setMaxLines(1);section.setPadding(dp(2),0,dp(2),0);section.setAutoSizeTextTypeUniformWithConfiguration(8,16,1,android.util.TypedValue.COMPLEX_UNIT_SP);UiStyle.selectTab(section,i==settingsPage);LinearLayout.LayoutParams sp=new LinearLayout.LayoutParams(0,toolbarButtonSize(),1);sp.setMargins(dp(3),0,dp(3),0);nav.addView(section,sp);}
        if(settingsPage==5&&activeHelpTopic!=null){
            LinearLayout topicView=column();topicView.setPadding(dp(8),dp(8),dp(8),dp(4));
            TextView topicTitle=text(activeHelpTopic.title,18);topicTitle.setPadding(dp(4),0,dp(4),dp(6));topicView.addView(topicTitle);
            ScrollView topicScroll=new ScrollView(this);topicScroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
            TextView topicBody=text(activeHelpTopic.body,14);topicBody.setGravity(Gravity.TOP|Gravity.LEFT);topicBody.setTextIsSelectable(true);topicBody.setPadding(dp(4),dp(4),dp(4),dp(8));
            topicScroll.addView(topicBody);topicView.addView(topicScroll,new LinearLayout.LayoutParams(-1,0,1));
            LinearLayout footer=line();footer.setPadding(0,dp(6),0,0);footer.addView(new View(this),new LinearLayout.LayoutParams(0,1,1));
            Button close=button("Close",()->{activeHelpTopic=null;buildContent();});
            footer.addView(close,new LinearLayout.LayoutParams(dp(96),dp(42)));
            topicView.addView(footer);
            content.addView(topicView,new LinearLayout.LayoutParams(-1,0,1));
            addSettingsNav(nav);
            close.post(close::requestFocus);
            return;
        }
        ScrollView scroll=new ScrollView(this);scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);LinearLayout settings=column();settings.setPadding(dp(8),dp(8),dp(8),dp(8));scroll.addView(settings);content.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        if(settingsPage==0){
            settings.addView(button("Theme: "+UiStyle.THEME_NAMES[UiStyle.themeIndex(this)],()->choices("RetroShark Theme",UiStyle.THEME_NAMES,which->{UiStyle.setTheme(this,which);buildWorkspace();showTab(0);setWindowAlpha(1f);})));
            settings.addView(button("Floating Icon: Size, Opacity and Hide Timer",this::floatingIconSettings));
            if(THOR_TOOLBAR_LAYOUT){
                addToolbarLayoutSetting(settings,false,false,"Top screen · Horizontal toolbars");
                addToolbarLayoutSetting(settings,true,false,"Bottom screen · Horizontal toolbars");
            }else{
                boolean dualScreen=hasBottomDisplay();
                addToolbarLayoutSettings(settings,false,dualScreen?"Top screen · ":"");
                if(dualScreen)addToolbarLayoutSettings(settings,true,"Bottom screen · ");
            }
            // Settings itself stays 100% opaque; the saved value applies when another tab opens.
            LinearLayout opacity=UiStyle.opacitySlider(this,getSharedPreferences("live-workspace",0).getInt("opacity",94),value->getSharedPreferences("live-workspace",0).edit().putInt("opacity",value).apply());
            LinearLayout opacityLine=(LinearLayout)opacity.getChildAt(1);for(int i=0;i<opacityLine.getChildCount();i++)controls.add(opacityLine.getChildAt(i));settings.addView(opacity);
            checkSetting(settings,"See-through toolbars",seeThroughToolbars(this),on->{getSharedPreferences("live-workspace",0).edit().putBoolean("seeThroughToolbars",on).apply();handler.post(()->{if(!isDestroyed()&&tab==0){buildWorkspace();setWindowAlpha(1f);}});});
            checkSetting(settings,"Games & emulators only in Process Window",ProcessPicker.gamesEmulatorsOnly(this),on->ProcessPicker.setGamesEmulatorsOnly(this,on));
            checkSetting(settings,"Hide system apps in Process Window",ProcessPicker.hideSystem(this),on->ProcessPicker.setHideSystem(this,on));
            settings.addView(button("Skip Memory Areas: "+SKIP_MEMORY[skipMemory()],()->choices("Skip Memory Areas · "+appName,SKIP_MEMORY_CHOICES,which->{getSharedPreferences("live-workspace",0).edit().putInt(skipMemoryKey(),which).apply();buildContent();setMessage("New searches in "+appName+" skip: "+SKIP_MEMORY[which]+".");})));
            checkSetting(settings,"Live value updates",liveUpdates,on->{liveUpdates=on;getSharedPreferences("live-workspace",0).edit().putBoolean("liveUpdates",on).apply();});
            checkSetting(settings,"Show target architecture",showTargetArch,on->{showTargetArch=on;getSharedPreferences("live-workspace",0).edit().putBoolean("showTargetArch",on).apply();updateTargetStatus();});
            checkSetting(settings,"Show target PID",showTargetPid,on->{showTargetPid=on;getSharedPreferences("live-workspace",0).edit().putBoolean("showTargetPid",on).apply();updateTargetStatus();});
            checkSetting(settings,"Show target memory size",showTargetSize,on->{showTargetSize=on;getSharedPreferences("live-workspace",0).edit().putBoolean("showTargetSize",on).apply();updateTargetStatus();});
            checkSetting(settings,"Show game region",showTargetRegion,on->{showTargetRegion=on;getSharedPreferences("live-workspace",0).edit().putBoolean("showTargetRegion",on).apply();if(targetGame()!=null&&targetGame().found())appName=targetGame().displayTitle(on);updateTargetStatus();});
            settings.addView(text("Focused controls highlight. Values refresh every 750 ms while visible and idle.",13));
        }else if(settingsPage==1){
            settings.addView(button("Keyboard Layout: "+ValueKeyboard.modeLabel(this),()->choices("Keyboard Layout",ValueKeyboard.MODE_LABELS,which->{ValueKeyboard.setMode(this,which);buildContent();})));
            for(int i=0;i<ControllerHotkey.ACTIONS.length;i++){final int action=i;settings.addView(button(ControllerHotkey.ACTIONS[i]+": "+service.hotkeyLabel(i),()->service.configureHotkey(this,action)));}
            settings.addView(text(service.hotkeyState(),12));
            settings.addView(text("Map workspace buttons below. Global combinations use physical keys. Select is reserved for global combinations. Assigning an occupied key swaps its previous action.",13));
            for(int i=0;i<ControllerMap.NAMES.length;i++){final int action=i;int key=getSharedPreferences("controller-map",0).getInt("key"+i,ControllerMap.DEFAULTS[i]);settings.addView(button(ControllerMap.NAMES[i]+": "+controllerKeyName(key),()->configureControllerAction(action)));}
            settings.addView(button("Restore Default Button Layout",()->{getSharedPreferences("controller-map",0).edit().clear().apply();buildContent();}));
        }else if(settingsPage==2){
            settings.addView(button("Verify Search Engine",()->task("Checking disposable numeric fixture…",false,request->{String report=new String(execute("selftest","0","0",null,request),StandardCharsets.UTF_8);return ()->showDialog(new AlertDialog.Builder(this).setTitle("Search Engine Verification").setMessage(report).setPositiveButton("Close",null).create());})));
            actionRow(settings,new String[]{scriptProcess==null?"Execute Script":"Stop Script","Time Jump","Unrandomizer"},new Runnable[]{this::scriptMenu,this::timeJumpDialog,this::unrandomizerDialog});
            settings.addView(button(speedSystemScope?"Speed Scope: Game + System Timers":"Speed Scope: Game Libraries",()->{boolean next=!speedSystemScope;try{speedClient().scope(next,error->{if(error==null){speedSystemScope=next;setMessage(next?"Speed, time jump and unrandomizer now include the game's system-library (Java/ART) timers.":"System-library hooks restored; game libraries only.");}else setMessage("Speed scope: "+error);buildContent();});}catch(IOException e){setMessage(e.getMessage());}}));
            pauseButton=button(paused?"Resume Target":"Pause Target",()->togglePause());settings.addView(pauseButton);
            actionRow(settings,new String[]{"Emulator RAM","Create Signature","Generate Cheat Code"},new Runnable[]{()->emulatorCandidates((a,b)->{searchFrom=a;searchTo=b;clearSearch();}),()->{showTab(lastDataTab);createSignature();},()->{showTab(lastDataTab);generateCheat();}});
            settings.addView(button(regionMask==0?"Memory Regions: Preset Scope":"Memory Regions: "+MemoryRegions.labels(regionMask),()->regionDialog(regionMask,mask->{regionMask=mask;writableData=gameData=false;getSharedPreferences("live-workspace",0).edit().putInt("regionMask",mask).putBoolean("writableData",false).putBoolean("gameData",false).apply();clearSearch();buildContent();})));
            settings.addView(button("Use Preset Memory Scope",()->{regionMask=0;getSharedPreferences("live-workspace",0).edit().putInt("regionMask",0).apply();clearSearch();buildContent();}));
            checkSetting(settings,"Search writable data only",writableData,on->{writableData=on;setResults(null);checked.clear();selected=-1;});
            checkSetting(settings,"Exclude runtime, stack and GPU mappings",gameData,on->{gameData=on;setResults(null);checked.clear();selected=-1;});
            checkSetting(settings,"Aligned values (Word 2 bytes; larger types 4 bytes)",aligned,on->aligned=on);
            checkSetting(settings,"Display signed integers",signed,on->signed=on);
            checkSetting(settings,"Pause target when reopening",autoPause,on->autoPause=on);
            checkSetting(settings,"Pause target during scan",autoPauseScan,on->autoPauseScan=on);
            settings.addView(button("Stop All Freezes",()->{for(LiveSavedList.Entry entry:saved.entries)entry.held=null;for(String id:new ArrayList<>(cheatHeld.keySet()))stopCheat(id);setMessage("All freezes stopped.");}));
        }else if(settingsPage==3){
            settings.addView(text("LOCAL FILE EDITOR",14));
            for(int i=0;i<LauncherActivity.LOCAL_ACTION_MENU;i+=2){String[] labels=i+1<LauncherActivity.LOCAL_ACTION_MENU?new String[]{LauncherActivity.LOCAL_ACTION_LABELS[i],LauncherActivity.LOCAL_ACTION_LABELS[i+1]}:new String[]{LauncherActivity.LOCAL_ACTION_LABELS[i]};Runnable[] actions=new Runnable[labels.length];for(int j=0;j<labels.length;j++){final String key=LauncherActivity.LOCAL_ACTION_KEYS[i+j];actions[j]=()->localAction(key);}actionRow(settings,labels,actions);}
            settings.addView(text("SAVE PROFILES AND CHEATS",14));
            settings.addView(button("Save Profiles: "+(getSharedPreferences(SavedProfiles.PREFS,0).getString("tree", "").isEmpty()?"App Storage":"Selected Directory"),()->choices("Save Profile Storage",new String[]{"Choose Directory","Use App Storage"},which->{if(which==0){hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("profileDirectory",true));}else{getSharedPreferences(SavedProfiles.PREFS,0).edit().remove("tree").apply();buildContent();}})));
            settings.addView(button("Choose Cheat Directory",()->{hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("cheatLibraryAction","directory"));}));
            settings.addView(text("IMPORT, EXPORT AND SESSIONS",14));
            actionRow(settings,new String[]{"Export GG Script","Load GG List"},new Runnable[]{this::exportGgScript,this::loadGgList});
            actionRow(settings,new String[]{"Import .CT","Export .CT"},new Runnable[]{this::importCheatTableXml,this::exportCheatTableXml});
            actionRow(settings,new String[]{"Generate Trainer","Start ceserver (52736)"},new Runnable[]{this::generateStandaloneTrainer,this::startCeServer});
            actionRow(settings,new String[]{"Export Session","Load Session"},new Runnable[]{this::exportSession,this::importSession});
            settings.addView(text("GG Script restores results and the saved list inside GameGuardian. Load GG List reads a GameGuardian saved-list file. Sessions keep results with their types and refinement baselines plus the saved list. Loading never writes memory or starts freezes.",12));
            actionRow(settings,new String[]{"Input History","Clear Input History"},new Runnable[]{this::history,()->{getPreferences(MODE_PRIVATE).edit().remove("history").apply();setMessage("Input history cleared.");}});
            settings.addView(text("Saved values are bound to this process instance. Imported cheat files remain on storage when the visible cheat list is cleared.",13));
        }else if(settingsPage==4){
            settings.addView(text("DIAGNOSTICS",14));
            actionRow(settings,new String[]{"Create Region Log","Export Region Log"},new Runnable[]{this::createRegionLog,()->exportStaged("retroshark-regions.log")});
            settings.addView(text("The region log uses a GameGuardian-compatible layout: date, Android release and SDK, the /proc listing, every process's memory map, the current PID, search results and the saved list. It can be several MiB.",12));
            actionRow(settings,new String[]{"Logcat Viewer","Search Statistics"},new Runnable[]{this::logcatViewer,this::statistics});
            settings.addView(text("Logcat reads the system log through root (RetroShark's own log only if root is refused). Filter by level, text and process; pause, copy or export the visible lines.",12));
        }else if(settingsPage==5){
            ArrayList<Diagnostics.Topic> found=Diagnostics.searchHelp(helpTopics(),helpQuery);
            actionRow(settings,new String[]{helpQuery.isEmpty()?"Search Help":"Search: "+helpQuery,"Show All Topics"},new Runnable[]{this::helpSearch,()->{helpQuery="";buildContent();}});
            settings.addView(text(found.size()+" of "+helpTopics().size()+" topics"+(helpQuery.isEmpty()?"":" match \""+helpQuery+"\"")+". Each topic explains how RetroShark handles it.",12));
            for(Diagnostics.Topic topic:found){Button item=button(topic.title,()->helpTopic(topic));item.setGravity(Gravity.LEFT|Gravity.CENTER_VERTICAL);item.setPadding(dp(12),0,dp(12),0);settings.addView(item);}
        }else{
            settings.addView(text("Quit stops freezes, unhooks the process and closes RetroShark. Saved lists and imported files are retained.",15));
            settings.addView(button("Quit RetroShark",()->LiveOverlayService.exit(this)));
        }
        for(int i=0;i<settings.getChildCount();i++){View child=settings.getChildAt(i);LinearLayout.LayoutParams spacing=new LinearLayout.LayoutParams(-1,-2);spacing.bottomMargin=dp(6);child.setLayoutParams(spacing);}
        addSettingsNav(nav);
    }
    private void addSettingsNav(LinearLayout nav){
        if(horizontalToolbars&&toolbarNavHost!=null){
            toolbarNavHost.removeAllViews();
            toolbarNavHost.addView(nav,new LinearLayout.LayoutParams(-1,-1));
            toolbarNavHost.setVisibility(View.VISIBLE);
        }else content.addView(nav,new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12)));
    }
    private void addToolbarLayoutSettings(LinearLayout settings,boolean bottom,String prefix){
        addToolbarLayoutSetting(settings,bottom,true,prefix+"Portrait · Use top and bottom toolbars");
        addToolbarLayoutSetting(settings,bottom,false,prefix+"Landscape · Use top and bottom toolbars");
    }
    private void addToolbarLayoutSetting(LinearLayout settings,boolean bottom,boolean portrait,String label){
        checkSetting(settings,label,horizontalToolbarsFor(bottom,portrait),enabled->{
            getSharedPreferences("live-workspace",0).edit().putBoolean(toolbarLayoutKey(bottom,portrait),enabled).apply();
            if(isBottomDisplay()==bottom&&toolbarPreferencePortrait()==portrait)handler.post(()->{
                if(!isDestroyed()&&tab==0&&!pickerShowing&&isBottomDisplay()==bottom&&toolbarPreferencePortrait()==portrait)buildWorkspace();
            });
        });
    }
    private String controllerKeyName(int key){if(key==0)return "Unassigned";return android.view.KeyEvent.keyCodeToString(key).replace("KEYCODE_BUTTON_","").replace("KEYCODE_DPAD_","D-Pad ").replace("KEYCODE_","");}
    private void configureControllerAction(int action){
        TextView hint=text("Press the physical button for "+ControllerMap.NAMES[action]+". Select is reserved for global hotkeys.",15);hint.setPadding(dp(16),dp(16),dp(16),dp(16));
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Map "+ControllerMap.NAMES[action]).setView(hint).setNeutralButton("Unassign",null).setNegativeButton("Cancel",null).create();showDialog(dialog);
        java.util.function.IntConsumer assign=physical->{try{int[] bindings=ControllerMap.DEFAULTS.clone();android.content.SharedPreferences prefs=getSharedPreferences("controller-map",0);for(int i=0;i<bindings.length;i++)bindings[i]=prefs.getInt("key"+i,bindings[i]);ControllerMap.assign(bindings,action,physical);android.content.SharedPreferences.Editor edit=prefs.edit();for(int i=0;i<bindings.length;i++)edit.putInt("key"+i,bindings[i]);edit.apply();dialog.dismiss();buildContent();}catch(IllegalArgumentException error){hint.setText(error.getMessage());}};
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v->assign.accept(0));
        dialog.setOnKeyListener((d,code,event)->{if(code==android.view.KeyEvent.KEYCODE_BACK){if(event.getAction()==android.view.KeyEvent.ACTION_UP)dialog.dismiss();return true;}if(HotkeyChord.supported(code)&&event.getAction()==android.view.KeyEvent.ACTION_UP)assign.accept(code);return HotkeyChord.supported(code);});
    }
    private interface Setting { void change(boolean on); }
    private void checkSetting(LinearLayout parent, String label, boolean selected, Setting action) {
        UiToggleButton check = new UiToggleButton(this,label+" · Off",label+" · On",selected);

        check.setOnCheckedChangeListener((v, on) -> {
            action.change(on);
            getSharedPreferences("live-workspace", MODE_PRIVATE).edit().putBoolean("aligned", aligned)
                    .putBoolean("signed", signed).putBoolean("autoPause", autoPause).putBoolean("autoPauseScan", autoPauseScan).putBoolean("writableData", writableData).putBoolean("gameData", gameData).apply();
        });
        controls.add(check); parent.addView(check);
    }
    private void setMessage(String text) {
        message=text;messageAt=android.os.SystemClock.uptimeMillis();android.util.Log.i("RetroShark",text==null?"":text);updateInformation();
        if(status!=null){status.removeCallbacks(clearMessage);status.postDelayed(clearMessage,MESSAGE_MS+50);}
        if(text!=null&&text.startsWith("Written and verified"))Toast.makeText(this,text,Toast.LENGTH_SHORT).show();
        if(text!=null&&(text.contains("failed")||text.contains("Failed")||text.contains("Enter ")||text.contains("unavailable")||text.contains("unreadable")||text.contains("No ")||text.contains("must ")||text.contains("requires")))
            Toast.makeText(this,text,Toast.LENGTH_LONG).show();
    }
    private void updateButtons() {
        for(View view:controls){boolean available=!"unavailable".equals(view.getTag());view.setEnabled(!busy&&available);view.setAlpha(!available?.25f:busy?.45f:1f);}
        if(undoButton!=null){undoButton.setEnabled(!busy&&editHistory.undo()!=null);undoButton.setAlpha(undoButton.isEnabled()?1f:.3f);}
        if(redoButton!=null){redoButton.setEnabled(!busy&&editHistory.redo()!=null);redoButton.setAlpha(redoButton.isEnabled()?1f:.3f);}
        if (pauseButton != null) {
            pauseButton.setEnabled(!busy && !pid.equals(Integer.toString(android.os.Process.myPid())));
            pauseButton.setText(paused ? "Resume target" : "Pause target");
            UiStyle.select(pauseButton, paused);
        }
        if (hideButton != null) { hideButton.setEnabled(true); hideButton.setAlpha(1f); }
        if (peekButton != null) { peekButton.setEnabled(true); peekButton.setAlpha(1f); }
        if (cancelButton != null) { cancelButton.setEnabled(busy); cancelButton.setAlpha(busy ? 1f : 0.45f); }
        if (first != null) UiStyle.select(first, results == null || results.size() == 0);
        boolean canRefine = results != null && results.size() > 0;
        if (next != null) { next.setEnabled(!busy && canRefine); next.setAlpha(next.isEnabled() ? 1f : 0.45f); UiStyle.select(next, canRefine); }
        if (progress != null) progress.setVisibility(busy ? View.VISIBLE : View.GONE);
        updateInformation();
    }
    private void task(String label, boolean mutating, Work work) {
        if (busy) return;
        final int request = ++generation; busy = true; writing = mutating; updateButtons(); setMessage(label);
        worker.submit(() -> {
            if (request != generation) return;
            try {
                Runnable update = work.run(request);
                runOnUiThread(() -> {
                    if (request != generation || isFinishing()) return;
                    busy = false; writing = false; update.run(); updateButtons();
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    if (request != generation || isFinishing()) return;
                    busy = false; writing = false;
                    if(!mutating)Toast.makeText(this,error.getMessage()==null?"Operation failed.":error.getMessage(),Toast.LENGTH_LONG).show();
                    if (mutating) {invalidateAfterWrite();showDialog(new AlertDialog.Builder(this).setTitle("Could Not Save Value").setMessage(error.getMessage()).setPositiveButton("Close",null).create());}
                    setMessage(error.getMessage() + (mutating ? " Refresh before another write." : ""));
                    updateButtons();
                });
            }
        });
    }

    private static final class RootSession {
        private static final class RejectedRequest extends IOException {RejectedRequest(String message){super(message);}}
        private static final ScheduledExecutorService DEADLINES=Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"RetroShark-root-deadline");t.setDaemon(true);return t;});
        final Process process;
        final InputStream in;
        final OutputStream out;
        RootSession(String helper,String pid,String token)throws IOException{
            process=RootBridge.helper(helper,"daemon",pid,token,"0","0");
            in=new BufferedInputStream(process.getInputStream());
            out=new BufferedOutputStream(process.getOutputStream());
            Thread err=new Thread(()->{try(InputStream s=process.getErrorStream()){byte[] b=new byte[512];while(s.read(b)>=0){}}catch(IOException ignored){}},"RetroShark-daemon-err");
            err.setDaemon(true);err.start();
        }
        synchronized byte[] call(String op,long arg1,long arg2,byte[] payload)throws IOException{
            java.util.concurrent.atomic.AtomicBoolean timedOut=new java.util.concurrent.atomic.AtomicBoolean();
            ScheduledFuture<?> deadline=DEADLINES.schedule(()->{timedOut.set(true);process.destroyForcibly();},15,TimeUnit.SECONDS);
            try{
                byte[] opBytes=op.getBytes(StandardCharsets.UTF_8);
                out.write(opBytes.length);out.write(opBytes);
                little(out,arg1,8);little(out,arg2,8);little(out,payload.length,4);
                if(payload.length>0)out.write(payload);
                out.flush();
                int status=in.read();if(status<0)throw new IOException("Root helper disconnected.");
                int len=(int)little(in,4);if(len<0||len>36*1024*1024)throw new IOException("Invalid helper response.");
                byte[] data=new byte[len];int off=0;
                while(off<len){int n=in.read(data,off,len-off);if(n<0)throw new EOFException();off+=n;}
                if(status!=0)throw new RejectedRequest(new String(data,StandardCharsets.UTF_8));
                return data;
            }catch(IOException error){if(timedOut.get())throw new java.net.SocketTimeoutException("Root memory request timed out; the workspace is available again.");throw error;}
            finally{deadline.cancel(false);}
        }
        void close(){
            try{call("dbg_break_stop_all",0,0,new byte[0]);}catch(IOException ignored){}
            try{out.close();}catch(IOException ignored){}
            process.destroyForcibly();
        }
    }
    private final Object rootSessionLock=new Object();
    private RootSession rootSession;
    private void closeRootSession(){synchronized(rootSessionLock){if(rootSession!=null){rootSession.close();rootSession=null;}}}
    private byte[] execute(String operation,String address,String length,Sender sender,int request)throws Exception{
        if(!operation.matches("[a-z_]+") || !address.matches("[a-z0-9]+") || !length.matches("[-+0-9.eE:]+"))
            throw new IOException("Invalid memory request.");
        if(operation.equals("read")||operation.equals("hold")||operation.equals("patch")||operation.equals("regions")||operation.equals("maps")||operation.equals("dbg_break_start")||operation.equals("dbg_break_stop")||operation.equals("dbg_break_status")||operation.equals("dbg_break_stop_all")){
            long a=operation.equals("regions")||operation.equals("maps")||operation.equals("dbg_break_status")||operation.equals("dbg_break_stop_all")?0:Long.parseUnsignedLong(address);
            long l=operation.equals("regions")||operation.equals("maps")||operation.startsWith("dbg_break_")?0:Long.parseUnsignedLong(length);
            byte[] payload=new byte[0];
            if(sender!=null){ByteArrayOutputStream bos=new ByteArrayOutputStream();sender.send(bos);payload=bos.toByteArray();}
            synchronized(rootSessionLock){
                if(request!=generation)throw new IOException("Canceled.");
                for(int attempt=0;attempt<2;attempt++){
                    try{
                        if(rootSession==null)rootSession=new RootSession(helper,pid,token);
                        return rootSession.call(operation,a,l,payload);
                    }catch(IOException err){
                        if(err instanceof RootSession.RejectedRequest)throw err;
                        closeRootSession();
                        String msg=err.getMessage()==null?"":err.getMessage().toLowerCase(Locale.ROOT);
                        if(attempt==1||msg.contains("restarted")||msg.contains("readback")||msg.contains("changed")||msg.contains("invalid")||msg.contains("canceled")||msg.contains("timed out")||msg.contains("timeout"))throw err;
                    }
                }
            }
        }
        Process process=RootBridge.helper(helper,operation,pid,token,address,length);
        running=process;
        if(request!=generation){process.destroyForcibly();throw new IOException("Canceled.");}
        ScheduledExecutorService timer=Executors.newSingleThreadScheduledExecutor();
        java.util.concurrent.atomic.AtomicBoolean timedOut=new java.util.concurrent.atomic.AtomicBoolean();
        long timeoutSeconds=operation.equals("batchpatch")||operation.equals("sequencepatch")?30:5*60;
        ScheduledFuture<?> deadline=timer.schedule(()->{timedOut.set(true);process.destroyForcibly();},timeoutSeconds,TimeUnit.SECONDS);
        ByteArrayOutputStream errors=new ByteArrayOutputStream();
        Thread errorReader=new Thread(()->{try{copy(process.getErrorStream(),errors,4096);}catch(IOException ignored){}});
        errorReader.start();
        try{
            try(OutputStream out=new BufferedOutputStream(process.getOutputStream())){if(sender!=null)sender.send(out);}
            ByteArrayOutputStream output=new ByteArrayOutputStream();
            copy(process.getInputStream(),output,36*1024*1024);
            int code=process.waitFor();errorReader.join();
            if(timedOut.get())throw new java.net.SocketTimeoutException("Root memory write timed out. Its outcome is unknown; refresh the target before retrying.");
            if(code!=0)throw new IOException("Scan or write failed. "+new String(errors.toByteArray(),StandardCharsets.UTF_8));
            return output.toByteArray();
        }finally{deadline.cancel(false);timer.shutdownNow();process.destroy();if(running==process)running=null;}
    }
    private Results executeNumeric(String operation,String mode,String value,Sender sender,int request)throws Exception{
        if(!operation.matches("scanstream|refinestream|advancedstream|advancedrefine")||!mode.matches("[a-zA-Z0-9]+")||!value.matches("[-+0-9.eE:~@Xhr]+"))throw new IOException("Invalid numeric request");
        Process process=RootBridge.helper(helper,operation,pid,token,mode,value);running=process;
        java.util.concurrent.atomic.AtomicReference<Exception> sendError=new java.util.concurrent.atomic.AtomicReference<>();
        ByteArrayOutputStream errors=new ByteArrayOutputStream();
        Thread errorReader=new Thread(()->{try{copy(process.getErrorStream(),errors,4096);}catch(IOException ignored){}});
        Thread writer=new Thread(()->{try(OutputStream out=new BufferedOutputStream(process.getOutputStream())){if(sender!=null)sender.send(out);}catch(Exception e){sendError.set(e);process.destroy();}});
        ScheduledExecutorService timer=Executors.newSingleThreadScheduledExecutor();ScheduledFuture<?> deadline=timer.schedule(process::destroyForcibly,30,TimeUnit.MINUTES);
        errorReader.start();writer.start();Results candidate=null;
        try{if(request!=generation)throw new IOException("Canceled");
            Exception decodeError=null;try(InputStream in=process.getInputStream()){candidate=new Results(NumericResults.decode(in));}catch(Exception e){decodeError=e;}
            int exit=process.waitFor();writer.join();errorReader.join();
            if(request!=generation)throw new IOException("Canceled");String nativeError=new String(errors.toByteArray(),StandardCharsets.UTF_8).trim();
            if(exit!=0&&!nativeError.isEmpty()&&!nativeError.toLowerCase(Locale.ROOT).contains("pipe"))throw new IOException("Search failed: "+nativeError);
            if(decodeError!=null)throw decodeError;if(sendError.get()!=null)throw sendError.get();if(exit!=0)throw new IOException("Search helper exited "+exit+". "+nativeError);return candidate;
        }catch(Exception e){if(candidate!=null)candidate.discard();process.destroy();throw e;}
        finally{deadline.cancel(false);timer.shutdownNow();process.destroy();try{process.getOutputStream().close();process.getErrorStream().close();}catch(IOException ignored){}try{writer.join(1000);errorReader.join(1000);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}if(running==process)running=null;}
    }
    private static void copy(InputStream in,OutputStream out,int limit)throws IOException{
        byte[] buffer=new byte[8192];int count,total=0;
        while((count=in.read(buffer))!=-1){total+=count;if(total>limit)throw new IOException("Result transfer limit exceeded.");out.write(buffer,0,count);}
    }

    private static void little(OutputStream out,long n,int size)throws IOException{for(int i=0;i<size;i++)out.write((int)(n >>> (8*i))&255);}
    private static long little(InputStream in,int size)throws IOException{
        long n=0;for(int i=0;i<size;i++){int b=in.read();if(b<0)throw new EOFException();n|=(long)b<<(8*i);}return n;
    }
    private static Results decode(byte[] bytes)throws IOException{return new Results(NumericResults.decode(new ByteArrayInputStream(bytes)));}
    private Results applyResultWrites(Results source,List<Edit> edits,LongBitSet selectedRows)throws IOException{
        TreeMap<Long,Edit> writes=new TreeMap<>(Long::compareUnsigned);for(Edit edit:edits)writes.put(edit.address,edit);
        try(NumericResults.Builder out=new NumericResults.Builder()){
            out.types=source.types;
            long previous=0;boolean first=true;long written=-1;LongBitSet missing=new LongBitSet(),carried=new LongBitSet();
            for(long i=0;i<source.size();i++){
                long at=source.address(i);Edit exact=writes.get(at);
                if(exact!=null&&(first||at!=previous)){written=out.count;out.add(at,exact.kind,exact.after,exact.after);}
                if(exact!=null&&selectedRows.get(i))carried.set(written);
                boolean touched=exact!=null;int width=LiveValue.WIDTHS[source.kind(i)];
                Map.Entry<Long,Edit> lo=writes.floorEntry(at),hi=writes.ceilingEntry(at);
                if(lo!=null)touched|=overlap(at,width,lo.getKey(),lo.getValue().after.length);
                if(hi!=null)touched|=overlap(at,width,hi.getKey(),hi.getValue().after.length);
                if(!touched){if(selectedRows.get(i))carried.set(out.count);if(source.unavailable.get(i))missing.set(out.count);out.add(at,source.kind(i),source.padded(i,false),source.padded(i,true));}
                previous=at;first=false;
            }
            Results found=new Results(out.finish(source.read,source.skipped));found.unavailable.or(missing);found.carriedSelection.or(carried);return found;
        }
    }
    private void sendRows(OutputStream out,Results source)throws IOException{source.send(out,comparison>=4&&comparison<=7);}

    private byte[][] signature(String input){
        String clean=input.trim().replaceAll("\\s+","");
        if(clean.isEmpty()||(clean.length()&1)!=0||clean.length()>128||!clean.matches("[0-9a-fA-F?]+"))throw new IllegalArgumentException("AoB requires1–64 hex byte pairs; ? is a wildcard nibble.");
        byte[] values=new byte[clean.length()/2],masks=new byte[values.length];boolean fixed=false;
        for(int i=0;i<clean.length();i++){
            char c=clean.charAt(i);if(c!='?'){int shift=(i&1)==0?4:0;values[i/2]|=(byte)(Character.digit(c,16)<<shift);masks[i/2]|=(byte)(15<<shift);fixed=true;}
        }
        if(!fixed)throw new IllegalArgumentException("Include at least one fixed nibble.");return new byte[][]{values,masks};
    }
    private static String numericQuery(String input){
        String literal=input.trim();
        // A decimal point/exponent changes GG Auto semantics even when it denotes an integer.
        if(literal.matches("[-+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][-+]?[0-9]+)?"))return literal;
        return NumericFields.evaluate(input);
    }
    private void scan(boolean refine) {
        rememberQuery();
        final String value;try{value=SearchSyntax.normalize(queryText,typeIndex);}catch(Exception e){setMessage(e.getMessage());return;}
        final boolean encoding=encrypted&&!SearchSyntax.text(value);final boolean inferred=encoding&&xorKey.isEmpty();
        if(encoding&&(value.contains(";")||value.contains("~"))){setMessage("Encrypted group or range searches are not supported.");return;}
        final String requestText=inferred&&refine?encryptedSeed+"@"+value:value+(encoding&&!inferred?":"+xorKey:"");
        final byte[] requestBytes=requestText.getBytes(StandardCharsets.UTF_8);if(requestBytes.length>65536){setMessage("Query exceeds 65536 UTF-8 bytes.");return;}
        final Results previous=refine?results:null;if(refine&&previous==null)return;
        String mode=(typeIndex==0||typeIndex>=8&&typeIndex<=10?"auto":Integer.toString(typeIndex>=11?typeIndex-9:typeIndex-1))+((aligned||typeIndex>=11)?"a":"")+(writableData?"d":"")+(writableData&&gameData?"g":"")+(byteOrder==LiveValue.BIG?"b":byteOrder==LiveValue.HALF?"h":"")+(inferred?"e":"");
        mode+="c"+Integer.toHexString(comparison>=13?comparison+1:comparison)+(signed?"s":"u");
        if(firstLimit>0&&!refine)mode+="l"+firstLimit;
        if(searchTo!=0)mode+="r"+Long.toHexString(searchFrom)+"x"+Long.toHexString(searchTo);
        if(regionMask!=0)mode+="m"+Integer.toHexString(regionMask);
        if(refine)mode+="t"+Integer.toHexString(previous.types);else{if(typeIndex==0&&typeMask>0&&typeMask<127)mode+="t"+Integer.toHexString(typeMask);searchSkip=skipMemory();mode+="k"+searchSkip;}
        if(!moduleScopeName.isEmpty())mode+="n"+hexOption(moduleScopeName);
        if(!fastLastDigits.isEmpty())mode+="q"+fastLastDigits;
        if(fastAlignStride>0)mode+="s"+fastAlignStride;
        if(!protFlags.isEmpty())mode+="p"+protFlags;
        final String kind=mode;final long limit=firstLimit;
        task(refine?"Refining…":"Searching…",false,request->{
            long started=android.os.SystemClock.elapsedRealtime();
            boolean pausedForScan=false;
            if(autoPauseScan&&!paused&&!pauseWanted&&pid!=null){
                try{execute("pause","1","0",null,request);pausedForScan=true;}catch(Exception ignored){}
            }
            Results found;
            try{
                Sender send=out->{little(out,requestBytes.length,4);out.write(requestBytes);if(previous!=null)previous.sendModern(out,inferred||comparison>=4&&comparison<=7||comparison>=11);};
                found=executeNumeric(refine?"advancedrefine":"advancedstream",kind,"0",send,request);
            }finally{
                if(pausedForScan){try{execute("pause","0","0",null,generation);}catch(Exception ignored){}}
            }
            final Results completed=found;long elapsed=android.os.SystemClock.elapsedRealtime()-started;
            return()->{
                if(refine&&completed.size()==0&&previous.size()>0&&!isFinishing()&&!isDestroyed()){
                    AlertDialog emptyRefine=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert)
                        .setTitle("No Matching Results")
                        .setMessage("Refining for \""+queryText+"\" matched 0 of "+previous.size()+" results.\n\nKeep the previous "+previous.size()+" results?")
                        .setNegativeButton("Clear Results",(d,w)->{
                            lastScanMillis=elapsed;completedQuery=value;if(inferred)encryptedSeed=value;setResults(completed);checked.clear();page=0;selected=-1;
                            liveFault=false;addHistory(queryText);renderSearch();setMessage(scanSummary(completed));updateButtons();checkpoint();
                        })
                        .setPositiveButton("Keep Previous",(d,w)->{
                            completed.discard();setMessage("No results for "+queryText+"; kept "+previous.size()+" previous results.");updateButtons();
                        })
                        .setOnCancelListener(d->{
                            completed.discard();setMessage("No results for "+queryText+"; kept "+previous.size()+" previous results.");updateButtons();
                        })
                        .create();
                    showDialog(emptyRefine);
                    return;
                }
                lastScanMillis=elapsed;completedQuery=value;if(inferred)encryptedSeed=value;setResults(completed);checked.clear();page=0;selected=completed.size()==0?-1:0;
                if(!refine)partialSession=limit>0&&completed.size()>=limit;
                liveFault=false;addHistory(queryText);focusFirstResult=true;renderSearch();setMessage(scanSummary(completed));checkpoint();
            };
        });
    }
    private static String hexOption(String value){return NativeLogic.liveWorkspaceHexOption(value);}
    private String scanSummary(Results found) {
        return found.size() + " typed results • " + (found.read / 1024) +
                " KiB read • " + found.skipped + " bytes unreadable or unmapped" + (lastScanMillis > 0 ? " • " + String.format(Locale.ROOT, "%.2f s", lastScanMillis / 1000.0) : "");
    }
    private void refresh() {
        if (busy) return;
        liveFault = false;
        if (tab == MEMORY) { readMemory(memoryBase); return; }
        if (tab == SAVED) { refreshSaved(); return; }
        if(tab==SEARCH){if(!liveQueued)pollVisible();setMessage("Live Result Updates Enabled");}
    }

    private void refreshSaved() {
        if (saved.entries.isEmpty()) { setMessage("The saved list is empty."); return; }
        final ArrayList<LiveSavedList.Entry> entries = new ArrayList<>(saved.entries);
        task("Refreshing saved values…", false, request -> {
            LiveSnapshot fresh = decodeSnapshot(execute("refreshall", "auto", "0", out -> {
                little(out, entries.size(), 4);
                for (LiveSavedList.Entry entry : entries) {
                    little(out, entry.address, 8); out.write(entry.kind);
                    byte[] padded = Arrays.copyOf(entry.value, 8); out.write(padded);
                }
            }, request));
            return () -> {
                for (LiveSavedList.Entry entry : entries) entry.available = false;
                for (long i = 0; i < fresh.size(); i++) {
                    for (LiveSavedList.Entry entry : entries) {
                        if (entry.address == fresh.address(i) && entry.kind == fresh.kind(i)) {
                            entry.value = fresh.value(i); entry.available = true;
                        }
                    }
                }
                for (LiveSavedList.Entry entry : entries) if (!entry.available) entry.held = null;
                persistSaved(); renderSaved(); setMessage("Refreshed "+fresh.size()+" saved values.");
            };
        });
    }
    private void readMemory(long address){readMemory(address,null);}
    /** MB-06: reads only the readable parts of a 512-byte window; holes and rejected pages stay marked unreadable. */
    private void readMemory(long address,String note) {
        final long base = address & ~511L;
        task("Reading " + address(base) + "…", false, request -> {
            MemoryView.Map map=memoryMap(request,true);long[] spans=map.readableSpans(base,512);
            byte[] bytes=new byte[512];boolean[] valid=new boolean[512];
            for(int i=0;i+1<spans.length;i+=2){int from=(int)(spans[i]-base),length=(int)(spans[i+1]-spans[i]);
                try{byte[] part=execute("read",Long.toUnsignedString(spans[i]),Integer.toString(length),null,request);if(part.length!=length)continue;System.arraycopy(part,0,bytes,from,length);Arrays.fill(valid,from,from+length,true);}
                catch(IOException rejected){if(request!=generation)throw rejected;/* Listed as readable but refused by the kernel (guard or device pages). */}
            }
            final boolean readable=MemoryView.any(valid);MemoryView.Region next=readable?null:map.nextReadable(address);
            return () -> {
                memoryBase = base; memoryBytes = bytes; memoryValid=valid;
                memorySelected = (int)(address - base);
                memoryFocusPending = true;
                if (tab == MEMORY) renderMemory();
                else if(tab==ANALYSIS){if(analysisBase<0){analysisBase=base;analysisLength=512;}analysisText="Refreshed the current memory page at "+address(memoryBase)+". Choose an analysis action.";refreshAnalysisOutput();}
                setMessage(!readable?address(address)+" is not in readable memory."+(next==null?"":" Next readable region: "+address(next.start)+" (Navigate → Next Region)."):note!=null?note:"Memory refreshed. Long-press a byte for actions.");
            };
        });
    }
    /** Pages by 512 bytes and skips unmapped gaps instead of stepping through them. */
    private void stepMemory(int step){
        long next=memoryBase+(long)step*512;
        if(step>0&&Long.compareUnsigned(next,memoryBase)<=0||step<0&&Long.compareUnsigned(memoryBase,512)<0){setMessage("Reached the address limit.");return;}
        MemoryView.Map map=memoryMap;String note=null;
        if(map!=null&&map.readableSpans(next,512).length==0){
            MemoryView.Region target=step>0?map.nextReadable(next):map.previousReadable(next+511);
            if(target==null){setMessage(step>0?"No readable memory after "+address(next)+".":"No readable memory before "+address(next)+".");return;}
            long jump=step>0?target.start&~511L:(target.end-1)&~511L;note="Skipped an unmapped gap to "+target.describe()+".";next=jump;
        }
        final long page=next;final boolean back=step<0;readMemory(back?page+511-15:page,note);
    }

    private void buildAnalysis(){
        LinearLayout panel=column();panel.setPadding(dp(8),dp(4),dp(8),dp(6));
        if(analysisBase<0&&memoryBytes!=null)analysisBase=memoryBase;
        panel.addView(text("READ-ONLY PROCESS ANALYSIS",14));
        TextView note=text("Reads one mapped range through RetroShark's existing PID/start-token checked root helper. Range limit: 4 KiB.",11);note.setMaxLines(3);panel.addView(note,new LinearLayout.LayoutParams(-1,dp(48)));
        analysisOutput=text(analysisText,12);analysisOutput.setTypeface(android.graphics.Typeface.MONOSPACE);analysisOutput.setGravity(Gravity.TOP|Gravity.LEFT);analysisOutput.setTextIsSelectable(true);analysisOutput.setPadding(dp(8),dp(8),dp(8),dp(8));analysisOutput.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));
        ScrollView scroll=new ScrollView(this);scroll.setClipToPadding(true);scroll.addView(analysisOutput);panel.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        content.addView(panel,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout analysisBar=line();actionRow(analysisBar,new String[]{"Set Range","Use Memory Page","Analysis Tools"},new Runnable[]{this::setAnalysisRange,this::useMemoryPageForAnalysis,()->choices("Analysis Tools",new String[]{"Hash + Entropy","Scan YARA Rules","Scan Readable Mappings","Capture Baseline","Select Snapshot","Compare Baseline","Delete Snapshot","Edit YARA Rules","Disassemble Code","Capture Pointer Map","Diff Pointer Map (After Restart)","Import CE Pointer Map (.scandata)","Dissect Structure","Multi-Level Pointer Scanner","Rescan .ptr Chains","Promote Pointer Chain to Saved","Dissect Code","Bitfield / Binary Scan","Symbol / IL2CPP Dissector","Symbol Database","Graphics / Render Inspector","Debugger (Regs / Step / Watch)","Auto Assembler ([ENABLE]/[DISABLE])"},which->new Runnable[]{this::analyzeMemoryPage,this::scanYaraRules,this::scanYaraReadableMappings,this::captureAnalysisBaseline,this::selectAnalysisSnapshot,this::compareAnalysisBaseline,this::deleteAnalysisSnapshot,this::editYaraRules,this::disassembleMemoryPage,this::capturePointerMap,this::comparePointerMaps,this::importCePointerMap,this::dissectStructurePage,this::multiLevelPointerScan,this::rescanPtrChains,this::promotePointerChainToSaved,this::dissectCodePage,this::scanBitfieldPage,this::dissectSymbolsPage,this::manageLiveSymbols,this::inspectGraphicsPage,this::debuggerMenu,this::autoAssemblerDialog}[which].run())});
        LinearLayout analysisRow=(LinearLayout)analysisBar.getChildAt(0);analysisBar.removeAllViews();attachBottomBar(analysisRow);
    }
    private void multiLevelPointerScan() {
        long initial = memoryBytes != null ? memoryBase + memorySelected : (analysisBase >= 0 ? analysisBase : 0);
        LinearLayout form = column();
        EditText targetField = field("Target Hex Address", initial > 0 ? Long.toHexString(initial).toUpperCase(Locale.ROOT) : "");
        EditText depthField = field("Max Depth (1-4)", "3");
        EditText offsetField = field("Max Offset (hex, e.g. 400)", "400");
        form.addView(targetField, new LinearLayout.LayoutParams(-1, dp(44)));
        form.addView(depthField, new LinearLayout.LayoutParams(-1, dp(44)));
        form.addView(offsetField, new LinearLayout.LayoutParams(-1, dp(44)));
        AlertDialog dialog = new AlertDialog.Builder(this).setCustomTitle(titleLine("Multi-Level Pointer Scanner", () -> addressHistory(targetField))).setView(keyboardForm(form, targetField, new EditText[]{targetField, depthField, offsetField})).setNegativeButton("Cancel", null).setPositiveButton("Scan", null).create();
        showDialog(dialog);
        Runnable submit = () -> {
            final long target;
            final int depth;
            final long maxOff;
            try {
                target = Long.parseUnsignedLong(targetField.getText().toString().trim().replaceFirst("(?i)^0x", ""), 16);
                depth = Math.max(1, Math.min(4, Integer.parseInt(depthField.getText().toString().trim())));
                maxOff = Math.max(4, Long.parseUnsignedLong(offsetField.getText().toString().trim().replaceFirst("(?i)^0x", ""), 16));
            } catch (Exception e) {
                Toast.makeText(this, "Enter valid hex target, depth (1-4), and hex offset.", Toast.LENGTH_LONG).show();
                return;
            }
            dialog.dismiss();
            task("Scanning multi-level pointer chains…", false, request -> {
                MemoryView.Map map = memoryMap(request, true);
                int ptrWidth = map.wide ? 8 : 4;
                ArrayList<MemoryView.Region> statics = new ArrayList<>();
                ArrayList<long[]> ranges = new ArrayList<>();
                ArrayList<byte[]> rBytes = new ArrayList<>();
                long totalRead = 0;
                for (MemoryView.Region r : map.regions) {
                    if (!r.readable() || r.end <= r.start) continue;
                    long len = r.end - r.start;
                    if (len > 4L * 1024 * 1024 || totalRead + len > 32L * 1024 * 1024) continue;
                    if (r.name != null && (r.name.endsWith(".so") || r.name.contains("[anon:.bss]"))) statics.add(r);
                    try {
                        byte[] b = execute("read", Long.toUnsignedString(r.start), Long.toString(len), null, request);
                        if (b.length == len) {
                            ranges.add(new long[]{r.start, r.end});
                            rBytes.add(b);
                            totalRead += len;
                        }
                    } catch (Exception ignored) {}
                }
                PointerScanner.Index idx = PointerScanner.Index.build(ranges, rBytes, ptrWidth, byteOrder);
                ArrayList<PointerScanner.Chain> chains = PointerScanner.scan(idx, statics, target, depth, maxOff, 100);
                savePtrChains(chains);
                StringBuilder sb = new StringBuilder("Multi-Level Pointer Scan -> ").append(address(target)).append(" (").append(chains.size()).append(" chains saved to pointer-scan.ptr)\n\n");
                for (PointerScanner.Chain c : chains) sb.append(c.formatCe()).append('\n');
                if (chains.isEmpty()) sb.append("No static pointer chains found within depth ").append(depth).append(" and offset 0x").append(Long.toHexString(maxOff)).append('.');
                final String out = sb.toString();
                return () -> {
                    lastPointerChains.clear();
                    lastPointerChains.addAll(chains);
                    analysisText = out;
                    refreshAnalysisOutput();
                };
            });
        };
        dialog.getButton(-1).setOnClickListener(v -> submit.run());
    }

    private void savePtrChains(List<PointerScanner.Chain> chains) {
        try {
            StringBuilder sb = new StringBuilder();
            for (PointerScanner.Chain c : chains) sb.append(c.serialize()).append('\n');
            java.io.File f = new java.io.File(getFilesDir(), "pointer-scan.ptr");
            java.nio.file.Files.write(f.toPath(), sb.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {}
    }

    private ArrayList<PointerScanner.Chain> loadPtrChains() {
        ArrayList<PointerScanner.Chain> out = new ArrayList<>();
        try {
            java.io.File f = new java.io.File(getFilesDir(), "pointer-scan.ptr");
            if (!f.isFile()) return out;
            out.addAll(PointerScanner.parseLines(java.nio.file.Files.readAllLines(f.toPath(), StandardCharsets.UTF_8)));
        } catch (Exception ignored) {}
        return out;
    }

    private void rescanPtrChains() {
        final ArrayList<PointerScanner.Chain> loaded = loadPtrChains();
        if (loaded.isEmpty()) { setMessage("Run Multi-Level Pointer Scanner first."); return; }
        long initial = memoryBytes != null ? memoryBase + memorySelected : (analysisBase >= 0 ? analysisBase : 0);
        LinearLayout form = column();
        EditText targetField = field("New Target Hex Address", initial > 0 ? Long.toHexString(initial).toUpperCase(Locale.ROOT) : "");
        form.addView(targetField, new LinearLayout.LayoutParams(-1, dp(44)));
        AlertDialog dialog = new AlertDialog.Builder(this).setCustomTitle(titleLine("Rescan .ptr Chains (" + loaded.size() + ")", () -> addressHistory(targetField))).setView(keyboardForm(form, targetField, new EditText[]{targetField})).setNegativeButton("Cancel", null).setPositiveButton("Rescan", null).create();
        showDialog(dialog);
        dialog.getButton(-1).setOnClickListener(v -> {
            final long target;
            try { target = Long.parseUnsignedLong(targetField.getText().toString().trim().replaceFirst("(?i)^0x", ""), 16); } catch (Exception e) { Toast.makeText(this, "Enter a hex address.", Toast.LENGTH_LONG).show(); return; }
            dialog.dismiss();
            task("Rescanning .ptr chains…", false, request -> {
                MemoryView.Map map = memoryMap(request, true);
                int ptrWidth = map.wide ? 8 : 4;
                ArrayList<MemoryView.Region> statics = new ArrayList<>();
                ArrayList<long[]> ranges = new ArrayList<>();
                ArrayList<byte[]> rBytes = new ArrayList<>();
                long totalRead = 0;
                for (MemoryView.Region r : map.regions) {
                    if (!r.readable() || r.end <= r.start) continue;
                    long len = r.end - r.start;
                    if (len > 4L * 1024 * 1024 || totalRead + len > 32L * 1024 * 1024) continue;
                    if (r.name != null && (r.name.endsWith(".so") || r.name.contains("[anon:.bss]"))) statics.add(r);
                    try {
                        byte[] b = execute("read", Long.toUnsignedString(r.start), Long.toString(len), null, request);
                        if (b.length == len) { ranges.add(new long[]{r.start, r.end}); rBytes.add(b); totalRead += len; }
                    } catch (Exception ignored) {}
                }
                PointerScanner.Index idx = PointerScanner.Index.build(ranges, rBytes, ptrWidth, byteOrder);
                ArrayList<PointerScanner.Chain> kept = PointerScanner.rescan(idx, statics, loaded, target);
                savePtrChains(kept);
                StringBuilder sb = new StringBuilder("Rescan .ptr -> ").append(address(target)).append(" (").append(kept.size()).append(" / ").append(loaded.size()).append(" survived)\n\n");
                for (PointerScanner.Chain c : kept) sb.append(c.formatCe()).append('\n');
                final String out = sb.toString();
                return () -> {
                    lastPointerChains.clear();
                    lastPointerChains.addAll(kept);
                    analysisText = out;
                    refreshAnalysisOutput();
                };
            });
        });
    }

    private void promotePointerChainToSaved() {
        ArrayList<PointerScanner.Chain> list = lastPointerChains.isEmpty() ? loadPtrChains() : lastPointerChains;
        if (list.isEmpty()) { setMessage("No pointer chains available. Run Pointer Scanner first."); return; }
        int count = Math.min(list.size(), 25);
        String[] labels = new String[count];
        for (int i = 0; i < count; i++) labels[i] = list.get(i).formatCe();
        choices("Promote Pointer Chain to Saved", labels, idx -> {
            PointerScanner.Chain c = list.get(idx);
            String base = c.baseModule + "+0x" + Long.toHexString(c.baseOffset).toUpperCase(Locale.ROOT);
            LiveSavedList.Entry entry = new LiveSavedList.Entry(c.baseModule + "+" + Long.toHexString(c.baseOffset), 0L, 2, new byte[4]);
            entry.pointerBase = base;
            entry.pointerOffsets = c.offsets;
            entry.pointerWidth = (memoryMap != null && memoryMap.wide) ? 8 : 4;
            saved.entries.add(entry);
            persistSaved();
            setMessage("Added live pointer chain to Saved list.");
            showTab(SAVED);
        });
    }

    private void dissectSymbolsPage() {
        if (analysisBase < 0) { setMessage("Read an address in Memory first."); return; }
        withFreshAnalysisPage("Dissecting symbols / IL2CPP metadata…", (bytes, base) -> {
            String res = dissectSymbolsLive(bytes, base);
            analysisText = res == null ? "Symbol dissection unavailable." : res;
            refreshAnalysisOutput();
        });
    }

    private LiveSymbols liveSymbols(){return new LiveSymbols(getSharedPreferences("live-symbols",MODE_PRIVATE),pid,token);}
    private void manageLiveSymbols(){
        LiveSymbols store=liveSymbols();java.util.LinkedHashMap<String,LiveSymbols.Entry> entries=store.entries();
        ArrayList<String> names=new ArrayList<>(entries.keySet());String[] labels=new String[names.size()];
        for(int i=0;i<names.size();i++){LiveSymbols.Entry e=entries.get(names.get(i));labels[i]=e.name+"  ·  "+address(e.address)+"  ·  "+e.type+" ("+e.size+")";}
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Symbol / Type Database · "+entries.size()).setItems(labels,(d,which)->{LiveSymbols.Entry e=entries.get(names.get(which));showDialog(new AlertDialog.Builder(this).setTitle(e.name).setMessage(address(e.address)+"\n"+e.type+" · "+e.size+" byte(s)\nUse "+e.name+" or "+e.name+"+0xOFFSET in Set Range.").setNegativeButton("Close",null).setPositiveButton("Remove",(x,w)->{store.remove(e.name);setMessage("Removed symbol "+e.name+".");}).setNeutralButton("Inspect Type",(x,w)->inspectLiveType(e)).create());}).setNegativeButton("Close",null).setPositiveButton("Add Symbol",null).setNeutralButton("Import Symbols",null).create();
        showDialog(dialog);dialog.getButton(-1).setOnClickListener(v->addLiveSymbol());dialog.getButton(-3).setOnClickListener(v->importLiveSymbols());
    }
    private void importLiveSymbols(){
        new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Load Symbols and Types").setItems(new String[]{"Import Symbol File","Load ELF Module Symbols","Import Type Schema (JSON)","Import CE Structures (.CT)"},(d,which)->{if(which==0)importLiveSymbolFile();else if(which==1)chooseElfSymbolModule();else if(which==2)importLiveTypeSchema();else importLiveCeStructures();}).setNegativeButton("Cancel",null).show();
    }
    private void importLiveSymbolFile(){
        File staged=new File(getFilesDir(),"retroshark-symbols.txt");if(!staged.isFile()){importStaged("retroshark-symbols.txt");return;}
        task("Importing symbol database…",false,request->{if(staged.length()>8L*1024*1024)throw new IOException("Symbol file exceeds 8 MiB.");String contents=new String(java.nio.file.Files.readAllBytes(staged.toPath()),StandardCharsets.UTF_8);int count=liveSymbols().importText(contents);return()->{staged.delete();analysisText="Imported "+count+" symbols for this PID/start token. Names and absolute addresses are now available to Set Range.";refreshAnalysisOutput();setMessage("Imported "+count+" symbols.");manageLiveSymbols();};});
    }
    private void importLiveTypeSchema(){
        File staged=new File(getFilesDir(),"retroshark-types.json");if(!staged.isFile()){String example="{\"types\":[{\"name\":\"Player\",\"size\":8,\"fields\":[{\"name\":\"health\",\"offset\":0,\"type\":\"float\"},{\"name\":\"flags\",\"offset\":4,\"type\":\"uint32\"}]}]}";showDialog(new AlertDialog.Builder(this).setTitle("Type Schema JSON").setMessage("Use a root types array. Each type has name, total size, and fields with name, byte offset, and type. Supported types include bool, byte/int8, word/int16, dword/int32, qword/int64, float/double, pointer32/64, bytes[N], utf8[N], and utf16[N]. Example:\n\n"+example).setNegativeButton("Cancel",null).setPositiveButton("Choose File",(d,w)->importStaged("retroshark-types.json")).create());return;}
        task("Importing type database…",false,request->{if(staged.length()>128L*1024)throw new IOException("Type schema file exceeds 128 KiB.");String contents=new String(java.nio.file.Files.readAllBytes(staged.toPath()),StandardCharsets.UTF_8);int count=new LiveTypeDatabase(getSharedPreferences("live-types",MODE_PRIVATE),pid,token).importJson(contents);return()->{staged.delete();setMessage("Imported "+count+" type definitions for this process.");manageLiveSymbols();};});
    }
    private void importLiveCeStructures(){
        File staged=new File(getFilesDir(),"retroshark-structures.ct");if(!staged.isFile()){importStaged("retroshark-structures.ct");return;}
        task("Importing Cheat Engine structures…",false,request->{if(staged.length()>4L*1024*1024)throw new IOException("CE structure file exceeds 4 MiB.");String contents=new String(java.nio.file.Files.readAllBytes(staged.toPath()),StandardCharsets.UTF_8);int count=new LiveTypeDatabase(getSharedPreferences("live-types",MODE_PRIVATE),pid,token).importCheatEngineStructures(contents);return()->{staged.delete();setMessage("Imported "+count+" CE structure definition(s) for this process.");manageLiveSymbols();};});
    }
    private void chooseElfSymbolModule(){
        task("Finding mapped ELF modules…",false,request->{String maps=new String(execute("maps","0","0",null,request),StandardCharsets.UTF_8);ArrayList<ElfSymbolLoader.Module> modules=ElfSymbolLoader.modules(maps);if(modules.size()>500)modules=new ArrayList<>(modules.subList(0,500));final ArrayList<ElfSymbolLoader.Module> choices=modules;return()->{if(choices.isEmpty()){setMessage("No readable ELF modules with file-backed headers were found.");return;}String[] labels=new String[choices.size()];for(int i=0;i<labels.length;i++)labels[i]=choices.get(i).path;showDialog(new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Load Dynamic Symbols").setItems(labels,(d,which)->loadElfSymbols(choices.get(which).path)).setNegativeButton("Cancel",null).create());};});
    }
    private void loadElfSymbols(String modulePath){
        task("Loading ELF symbols…",false,request->{String maps=new String(execute("maps","0","0",null,request),StandardCharsets.UTF_8);ArrayList<ElfSymbolLoader.Symbol> symbols=ElfSymbolLoader.load(maps,modulePath,(at,length)->{byte[] bytes=execute("read",Long.toUnsignedString(at),Integer.toString(length),null,request);if(bytes.length!=length)throw new IOException("Incomplete ELF memory read.");return bytes;});String moduleName=modulePath.substring(modulePath.lastIndexOf('/')+1).replaceAll("[^A-Za-z0-9_.$]","_");if(moduleName.isEmpty()||!Character.isLetter(moduleName.charAt(0))&&moduleName.charAt(0)!='_')moduleName="module_"+moduleName;if(moduleName.length()>40)moduleName=moduleName.substring(0,40);final String baseName=moduleName;ArrayList<LiveSymbols.Entry> imported=new ArrayList<>();for(ElfSymbolLoader.Symbol symbol:symbols){String name=baseName+"::"+symbol.name;if(name.length()<=128)imported.add(symbol.relocatable?new LiveSymbols.Entry(name,symbol.address,"ELF symbol",1,modulePath,symbol.offset,symbol.biasDelta):new LiveSymbols.Entry(name,symbol.address,"ELF symbol",1));}int count=liveSymbols().putAll(imported);return()->{analysisText="Loaded "+count+" defined dynamic symbols from "+baseName+" for this PID/start token.";refreshAnalysisOutput();setMessage("Loaded "+count+" symbols from "+baseName+".");manageLiveSymbols();};});
    }
    private void inspectLiveType(LiveSymbols.Entry symbol){
        LiveTypeDatabase database=new LiveTypeDatabase(getSharedPreferences("live-types",MODE_PRIVATE),pid,token);LiveTypeDatabase.Type type=database.get(symbol.type);if(type==null){setMessage("No imported type definition named "+symbol.type+".");return;}
        task("Reading typed structure…",false,request->{String mapsText=new String(execute("maps","0","0",null,request),StandardCharsets.UTF_8);long base=liveSymbols().resolveAddress(symbol.name,mapsText);byte[] bytes=readAnalysisRange(request,base,type.size);MemoryView.Map map=MemoryView.Map.parse(new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8));String report=database.render(type,bytes,base,byteOrder,map,(childBase,childLength)->readAnalysisRange(request,childBase,childLength));return()->{analysisText=report;showTab(ANALYSIS);setMessage("Rendered "+type.name+" at "+address(base)+".");};});
    }
    private void addLiveSymbol(){
        LinearLayout form=column();EditText name=field("Symbol name","");EditText addr=field("Address (hex)",analysisBase>=0?Long.toUnsignedString(analysisBase,16).toUpperCase(Locale.ROOT):"");EditText type=field("Type label (e.g. float, int32, Player)","byte[]");EditText size=field("Size in bytes","1");
        form.addView(name,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(addr,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(type,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(size,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Add Symbol / Type").setView(keyboardForm(form,name,new EditText[]{name,addr,type,size})).setNegativeButton("Cancel",null).setPositiveButton("Save",null).create();showDialog(dialog);
        Runnable submit=()->{try{long address=liveSymbols().resolveAddress(addr.getText().toString());int length=Integer.parseInt(size.getText().toString().trim());liveSymbols().put(name.getText().toString(),address,type.getText().toString(),length);dialog.dismiss();setMessage("Saved symbol "+name.getText().toString().trim()+".");}catch(Exception error){Toast.makeText(this,error.getMessage()==null?"Could not save symbol.":error.getMessage(),Toast.LENGTH_LONG).show();}};
        dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);name.requestFocus();
    }

    private void inspectGraphicsPage() {
        if (analysisBase < 0) { setMessage("Read an address in Memory first."); return; }
        final long base = analysisBase;
        final int length = analysisLength;
        task("Inspecting graphics APIs & shaders…", false, request -> {
            String maps = new String(execute("maps", "0", "0", null, request), StandardCharsets.UTF_8);
            byte[] bytes = readAnalysisRange(request, base, length);
            String res = inspectGraphicsLive(maps, bytes, base);
            return () -> {
                analysisText = res == null ? "Graphics inspection unavailable." : res;
                refreshAnalysisOutput();
            };
        });
    }

    private void startCeServer() {
        task("Starting ceserver on 127.0.0.1:52736…", false, request -> {
            worker.submit(() -> {
                try { execute("ceserver", "52736", "0", null, request); } catch (Exception ignored) {}
            });
            return () -> setMessage("ceserver listening on 127.0.0.1:52736 (use adb forward tcp:52736 tcp:52736)");
        });
    }

    private void debuggerMenu() {
        choices("Userspace Debugger (ptrace)", new String[]{"Read Registers, Threads & Stack", "Single Step Instruction", "Watch Address (ARM64 HW Watchpoint)", "Software Breakpoint (ARM64 · one-shot)", "Install Persistent Breakpoint (ARM64)", "Remove Persistent Breakpoint", "Persistent Breakpoint Status"}, which -> {
            if (which == 0 || which == 1) {
                final String op = which == 0 ? "dbg_regs" : "dbg_step";
                task(which == 0 ? "Reading ptrace registers…" : "Single-stepping target…", false, request -> {
                    String out = new String(execute(op, "0", "0", null, request), StandardCharsets.UTF_8);
                    return () -> { analysisText = out; refreshAnalysisOutput(); };
                });
            } else if(which==6){
                task("Reading breakpoint status…",false,request->{String out=new String(execute("dbg_break_status","0","0",null,request),StandardCharsets.UTF_8);return ()->{analysisText=out;refreshAnalysisOutput();};});
            } else {
                long initial = memoryBytes != null ? memoryBase + memorySelected : (analysisBase >= 0 ? analysisBase : 0);
                LinearLayout form = column();
                final boolean persistent=which==4||which==5;
                final boolean software=which==3||which==4;
                EditText addrField = field(software?"Breakpoint Address (hex)":"Watch Address (hex)", initial > 0 ? Long.toHexString(initial).toUpperCase(Locale.ROOT) : "");
                form.addView(addrField, new LinearLayout.LayoutParams(-1, dp(44)));
                android.widget.Spinner watchSize=null,watchAccess=null;
                if(which==2){watchSize=new android.widget.Spinner(this);watchSize.setAdapter(new android.widget.ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"1 byte","2 bytes","4 bytes","8 bytes"}));watchSize.setSelection(2);watchAccess=new android.widget.Spinner(this);watchAccess.setAdapter(new android.widget.ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"Read + write","Read","Write"}));form.addView(watchSize,new LinearLayout.LayoutParams(-1,dp(42)));form.addView(watchAccess,new LinearLayout.LayoutParams(-1,dp(42)));}
                final android.widget.Spinner selectedWatchSize=watchSize,selectedWatchAccess=watchAccess;
                AlertDialog dialog = new AlertDialog.Builder(this).setTitle(which==5?"Remove Persistent Breakpoint":persistent?"Persistent Software Breakpoint (ARM64)":software?"Software Breakpoint (ARM64 · 1500 ms)":"Hardware Watchpoint (1500 ms)").setView(form).setNegativeButton("Cancel", null).setPositiveButton(which==5?"Remove":which==4?"Install":software?"Break":"Watch", null).create();
                showDialog(dialog);
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                    final long addr;
                    try { addr = Long.parseUnsignedLong(addrField.getText().toString().trim().replaceFirst("(?i)^0x", ""), 16); } catch (Exception e) { Toast.makeText(this, "Enter hex address.", Toast.LENGTH_LONG).show(); return; }
                    String duration=persistent?"0":"1500";
                    if(which==2){int width=new int[]{1,2,4,8}[selectedWatchSize.getSelectedItemPosition()];int access=new int[]{3,1,2}[selectedWatchAccess.getSelectedItemPosition()];if(Long.remainderUnsigned(addr,width)!=0||(addr&7)+width>8){Toast.makeText(this,"Choose a naturally aligned watch range within one 8-byte block.",Toast.LENGTH_LONG).show();return;}long config=(1L<<30)|(1500L<<8)|((long)access<<4)|width;duration=Long.toString(config);}
                    final String watchDuration=duration;
                    dialog.dismiss();
                    task(software?"Waiting for software breakpoint…":"Watching address for accesses…", false, request -> {
                        String op=which==4?"dbg_break_start":which==5?"dbg_break_stop":software?"dbg_break":"dbg_watch";
                        String out = new String(execute(op, Long.toUnsignedString(addr), watchDuration, null, request), StandardCharsets.UTF_8);
                        return () -> { analysisText = out; refreshAnalysisOutput(); };
                    });
                });
            }
        });
    }

    private void autoAssemblerDialog() {
        long addr = memoryBytes != null ? memoryBase + memorySelected : (analysisBase >= 0 ? analysisBase : 0);
        LinearLayout form = column();
        EditText input = new EditText(this);
        input.setTextColor(UiStyle.WHITE);
        input.setTextSize(12);
        input.setMinLines(6);
        input.setText("[ENABLE]\n" + Long.toHexString(addr).toUpperCase(Locale.ROOT) + ":\nnop\n\n[DISABLE]\n" + Long.toHexString(addr).toUpperCase(Locale.ROOT) + ":\ndb 1F 20 03 D5\n");
        form.addView(input, new LinearLayout.LayoutParams(-1, dp(180)));
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Auto Assembler").setView(form).setNegativeButton("Cancel", null).setNeutralButton("Apply [DISABLE]", null).setPositiveButton("Apply [ENABLE]", null).create();
        showDialog(dialog);
        java.util.function.Consumer<Boolean> apply = enable -> {
            final byte[] source = input.getText().toString().getBytes(StandardCharsets.UTF_8);
            dialog.dismiss();
            final String prefix = enable ? "E\t" : "D\t";
            task(enable ? "Resolving and applying [ENABLE]…" : "Resolving and applying [DISABLE]…", false, request -> {
                String script=new String(source,StandardCharsets.UTF_8),owner=aaOwner(script);loadAaAllocations();ArrayList<AaAllocation> created=new ArrayList<>();LinkedHashMap<String,AaAllocation> compileAllocations=new LinkedHashMap<>();boolean committed=false,patchesApplied=false;final boolean[] preserveCreatedForRecovery={false};
                try {
                if(enable)for(Map.Entry<String,AaRequest> wanted:aaAllocRequests(new String(source,StandardCharsets.UTF_8),addr).entrySet()){
                    String name=wanted.getKey(),key=aaAllocationKey(owner,name);AaRequest spec=wanted.getValue();AaAllocation old=aaAllocations.get(key);
                    if(old!=null){if(!old.pid.equals(pid)||!old.token.equals(token)||old.size<spec.size)throw new IOException("Auto Assembler allocation is stale or too small: "+old.name);continue;}
                    long[] region=SpeedClient.allocateRegion(this,pid,token,spec.size,spec.near);AaAllocation allocation=new AaAllocation(name,owner,pid,token,region[0],region[1]);created.add(allocation);aaAllocations.put(key,allocation);
                }
                for(String name:aaAllocRequests(script,addr).keySet()){AaAllocation a=aaAllocations.get(aaAllocationKey(owner,name));if(a==null||!a.pid.equals(pid)||!a.token.equals(token))throw new IOException("No live Auto Assembler allocation exists for "+name);compileAllocations.put(name,a);}
                byte[] compiledBytes = execute("aacompile", "0", "0", out -> { little(out, source.length, 4); out.write(source);writeAaAllocations(out,compileAllocations.values(),pid,token); }, request);
                String compiled = new String(compiledBytes, StandardCharsets.UTF_8);
                ArrayList<Edit> edits = new ArrayList<>();
                int patchCount = 0;
                for (String line : compiled.split("\\r?\\n")) {
                    if (!line.startsWith(prefix)) continue;
                    String[] p = line.split("\t");
                    if (p.length != 3) continue;
                    long patchAddr = Long.parseUnsignedLong(p[1], 16);
                    String hex = p[2];
                    byte[] bytes = new byte[hex.length() / 2];
                    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
                    byte[] before = execute("read", Long.toUnsignedString(patchAddr), Integer.toString(bytes.length), null, request);
                    if (before.length != bytes.length) throw new IOException("Could not read the complete original patch bytes.");
                    if (edits.size() + bytes.length > 65536) throw new IOException("Auto Assembler patch exceeds the guarded write limit.");
                    for (int off = 0; off < bytes.length; off++) edits.add(new Edit(patchAddr + off, 0, new byte[]{before[off]}, new byte[]{bytes[off]}));
                    patchCount++;
                }
                if (!edits.isEmpty()) {
                    byte[] reply = execute("sequencepatch", "0", "0", out -> sendEdits(out, edits), request);
                    if (!new String(reply, StandardCharsets.US_ASCII).trim().equals("OK")) throw new IOException("Auto Assembler write was not confirmed.");
                    patchesApplied=true;
                }
                if(enable){final boolean appliedForCommit=patchesApplied;AutoAssemblerCommit.persistOrUndo(this::persistAaAllocations,()->{if(!appliedForCommit)return;try{ArrayList<Edit> undo=new ArrayList<>();for(Edit edit:edits)undo.add(edit.reverse());byte[] reply=execute("sequencepatch","0","0",out->sendEdits(out,undo),request);if(!new String(reply,StandardCharsets.US_ASCII).trim().equals("OK"))throw new IOException("Patch rollback was not confirmed.");}catch(IOException e){throw e;}catch(Exception e){throw new IOException("Patch rollback failed before confirmation.",e);}},()->{for(AaAllocation allocation:created)aaAllocations.remove(aaAllocationKey(allocation.owner,allocation.name));try{persistAaAllocations();}catch(IOException ignored){}},()->{preserveCreatedForRecovery[0]=true;try{persistAaAllocations();}catch(IOException ignored){}});}
                else for(String name:aaDeallocNames(script)){String key=aaAllocationKey(owner,name);AaAllocation allocation=aaAllocations.get(key);if(allocation==null||!allocation.pid.equals(pid)||!allocation.token.equals(token))throw new IOException("No allocation owned by this script exists for dealloc("+name+").");SpeedClient.deallocateRegion(this,pid,token,allocation.address,allocation.size);aaAllocations.remove(key);persistAaAllocations();}
                committed=true;
                final int applied = patchCount;
                final int countApplied = applied;
                return () -> {
                    setMessage("Auto Assembler applied " + countApplied + " patch(es).");
                    if (memoryBytes != null) readMemory(memoryBase);
                };
                } finally {if(!committed&&!preserveCreatedForRecovery[0])for(int i=created.size()-1;i>=0;i--){AaAllocation a=created.get(i);try{SpeedClient.deallocateRegion(this,pid,token,a.address,a.size);}catch(IOException ignored){}}}
            });
        };
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> apply.accept(true));
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> apply.accept(false));
    }

    private static LinkedHashMap<String,AaRequest> aaAllocRequests(String script,long fallbackNear)throws IOException{
        LinkedHashMap<String,AaRequest> out=new LinkedHashMap<>();java.util.regex.Pattern p=java.util.regex.Pattern.compile("(?i)^\\s*alloc\\s*\\(\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*,\\s*([^,\\)]+)(?:,\\s*([^\\)]+))?");
        for(String raw:script.split("\\r?\\n")){String line=raw.split("//",2)[0];java.util.regex.Matcher m=p.matcher(line);if(!m.find())continue;String name=m.group(1).toLowerCase(Locale.ROOT);long size=parseAaSize(m.group(2).trim());long near=0;if(m.group(3)!=null){try{near=parseAaSize(m.group(3).trim());}catch(IOException symbolic){near=fallbackNear;}}if(size<1||size>64L*1024*1024)throw new IOException("Auto Assembler allocation size must be 1 byte to 64 MiB.");if(out.put(name,new AaRequest(size,near))!=null)throw new IOException("Duplicate Auto Assembler allocation name: "+name);}
        if(out.size()>256)throw new IOException("Auto Assembler supports at most 256 allocations.");return out;
    }
    private static ArrayList<String> aaDeallocNames(String script)throws IOException{
        ArrayList<String> out=new ArrayList<>();String[] sections=script.split("(?im)^\\s*\\[DISABLE\\]\\s*$",2);if(sections.length<2)return out;
        java.util.regex.Pattern p=java.util.regex.Pattern.compile("(?i)^\\s*dealloc\\s*\\(\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*\\)");
        for(String raw:sections[1].split("\\r?\\n")){java.util.regex.Matcher m=p.matcher(raw.split("//",2)[0]);if(m.find()){String name=m.group(1).toLowerCase(Locale.ROOT);if(out.contains(name))throw new IOException("Duplicate Auto Assembler dealloc name: "+name);out.add(name);}}
        return out;
    }
    private static long parseAaSize(String raw)throws IOException{try{String s=raw.trim();if(s.startsWith("#"))return Long.parseLong(s.substring(1));if(s.endsWith("h")||s.endsWith("H"))return Long.parseUnsignedLong(s.substring(0,s.length()-1),16);if(s.startsWith("0x")||s.startsWith("0X"))return Long.parseUnsignedLong(s.substring(2),16);return Long.parseUnsignedLong(s,16);}catch(NumberFormatException e){throw new IOException("Invalid Auto Assembler allocation size/address: "+raw,e);}}
    private static void writeAaAllocations(OutputStream out,Collection<AaAllocation> allocations,String pid,String token)throws IOException{
        ArrayList<AaAllocation> live=new ArrayList<>();for(AaAllocation a:allocations)if(a.pid.equals(pid)&&a.token.equals(token))live.add(a);little(out,live.size(),4);
        for(AaAllocation a:live){byte[] name=a.name.getBytes(StandardCharsets.UTF_8);if(name.length==0||name.length>128)throw new IOException("Invalid Auto Assembler allocation name.");little(out,name.length,2);out.write(name);little(out,a.address,8);little(out,a.size,8);}
    }
    private String aaPrefsKey(){return "allocations:"+pid+":"+token;}
    private static String aaAllocationKey(String owner,String name){return owner+":"+name.toLowerCase(Locale.ROOT);}
    private static String aaOwner(String script)throws IOException{try{byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(script.getBytes(StandardCharsets.UTF_8));StringBuilder out=new StringBuilder(64);for(byte b:digest)out.append(String.format(Locale.ROOT,"%02x",b&255));return out.toString();}catch(java.security.NoSuchAlgorithmException e){throw new IOException("SHA-256 is unavailable.",e);}}
    private void loadAaAllocations()throws IOException{
        aaAllocations.clear();String raw=getSharedPreferences("ce-aa-allocations",MODE_PRIVATE).getString(aaPrefsKey(),"");if(raw.isEmpty())return;if(raw.length()>128*1024)throw new IOException("Saved Auto Assembler allocation metadata is too large.");
        try{org.json.JSONArray rows=new org.json.JSONArray(raw);if(rows.length()>256)throw new IOException("Too many saved Auto Assembler allocations.");for(int i=0;i<rows.length();i++){org.json.JSONObject row=rows.getJSONObject(i);String name=row.getString("name").toLowerCase(Locale.ROOT),owner=row.getString("owner"),savedPid=row.getString("pid"),savedToken=row.getString("token");long address=Long.parseUnsignedLong(row.getString("address"),16),size=Long.parseLong(row.getString("size"));if(!savedPid.equals(pid)||!savedToken.equals(token)||address==0||size<4096||size>64L*1024*1024)throw new IOException("Saved Auto Assembler allocation metadata failed identity or range validation.");AaAllocation allocation=new AaAllocation(name,owner,savedPid,savedToken,address,size);if(aaAllocations.put(aaAllocationKey(owner,name),allocation)!=null)throw new IOException("Duplicate saved Auto Assembler allocation metadata.");}}catch(org.json.JSONException|NumberFormatException e){throw new IOException("Saved Auto Assembler allocation metadata is invalid.",e);}
    }
    private void persistAaAllocations()throws IOException{
        org.json.JSONArray rows=new org.json.JSONArray();for(AaAllocation a:aaAllocations.values())if(a.pid.equals(pid)&&a.token.equals(token))try{rows.put(new org.json.JSONObject().put("name",a.name).put("owner",a.owner).put("pid",a.pid).put("token",a.token).put("address",Long.toUnsignedString(a.address,16)).put("size",Long.toString(a.size)));}catch(org.json.JSONException e){throw new IOException("Could not serialize Auto Assembler allocation metadata.",e);}
        if(!getSharedPreferences("ce-aa-allocations",MODE_PRIVATE).edit().putString(aaPrefsKey(),rows.toString()).commit())throw new IOException("Could not persist Auto Assembler allocation ownership.");
    }

    private void generateStandaloneTrainer() {
        if (saved.entries.isEmpty()) { setMessage("Add entries to the Saved list first."); return; }
        task("Generating Cheat Engine Lua trainer…", false, request -> {
            String lua = TrainerGenerator.generateLua(appName, new ArrayList<>(saved.entries));
            java.nio.file.Files.write(new java.io.File(getFilesDir(), "retroshark-trainer.lua").toPath(), lua.getBytes(StandardCharsets.UTF_8));
            return () -> startActivity(new Intent(this, LauncherActivity.class).putExtra("exportStaged", "retroshark-trainer.lua"));
        });
    }

    private void scanBitfieldPage() {
        if (analysisBase < 0) { setMessage("Read an address in Memory first."); return; }
        LinearLayout form = column();
        EditText pat = field("Pattern (e.g. 0b10110, 101?0, bitfield:5:u:22)", "101?0");
        form.addView(pat, new LinearLayout.LayoutParams(-1, dp(44)));
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Bitfield / Binary Scan").setView(form).setNegativeButton("Cancel", null).setPositiveButton("Scan", null).create();
        showDialog(dialog);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String spec = pat.getText().toString().trim();
            if (spec.isEmpty()) return;
            dialog.dismiss();
            withFreshAnalysisPage("Scanning bitfield pattern…", (bytes, base) -> {
                String res = scanBitfieldLive(bytes, base, spec);
                analysisText = res == null ? "Bitfield scan unavailable." : res;
                refreshAnalysisOutput();
            });
        });
    }
    private void capturePointerMap(){pointerMapAction(false);}
    private void comparePointerMaps(){pointerMapAction(true);}
    private void importCePointerMap(){
        File staged=new File(getFilesDir(),"retroshark-pointer-map.scandata");
        if(!staged.isFile()){importStaged("retroshark-pointer-map.scandata");return;}
        LinearLayout form=column();
        EditText target=field("Target Hex Address",memoryBytes!=null?Long.toHexString(memoryBase+memorySelected).toUpperCase(Locale.ROOT):"");
        EditText depth=field("Max Depth (1-32)","5");
        EditText offset=field("Max Offset (hex)","1000");
        form.addView(target,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(depth,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(offset,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Import CE Pointer Map (.scandata)",()->addressHistory(target))).setView(keyboardForm(form,target,new EditText[]{target,depth,offset})).setNegativeButton("Cancel",null).setPositiveButton("Scan",null).create();
        showDialog(dialog);
        Runnable submit=()->{
            final long wanted;final int wantedDepth;final long maxOffset;
            try{
                wanted=Long.parseUnsignedLong(target.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                wantedDepth=Integer.parseInt(depth.getText().toString().trim());
                maxOffset=Long.parseUnsignedLong(offset.getText().toString().trim().replaceFirst("(?i)^0x",""),16);
                if(wantedDepth<1||wantedDepth>32||maxOffset<0||Long.compareUnsigned(maxOffset,0x10000000L)>0)throw new IllegalArgumentException();
            }catch(Exception invalid){Toast.makeText(this,"Enter a target, depth from 1 to 32, and max offset up to 0x10000000.",Toast.LENGTH_LONG).show();return;}
            dialog.dismiss();
            task("Importing CE pointer map and scanning…",false,request->{
                if(!staged.isFile())throw new IOException("Staged .scandata file is missing; choose it again.");
                if(staged.length()<19||staged.length()>32L*1024*1024)throw new IOException("CE pointer map must be 19 bytes to 32 MiB.");
                byte[] bytes=java.nio.file.Files.readAllBytes(staged.toPath());
                PointerScanner.CePointerMap map=PointerScanner.CePointerMap.parse(bytes);
                ArrayList<PointerScanner.Chain> chains=PointerScanner.scan(map,wanted,wantedDepth,maxOffset,5000);
                File output=new File(getFilesDir(),"pointer-scan.ptr"),temp=new File(getFilesDir(),"pointer-scan.ptr.tmp");
                StringBuilder serialized=new StringBuilder();for(PointerScanner.Chain chain:chains)serialized.append(chain.serialize()).append('\n');
                try(FileOutputStream stream=new FileOutputStream(temp)){stream.write(serialized.toString().getBytes(StandardCharsets.UTF_8));stream.getFD().sync();}
                if(!temp.renameTo(output)){temp.delete();throw new IOException("Could not save imported CE chains to pointer-scan.ptr.");}
                StringBuilder report=new StringBuilder("CE .scandata v1 · ").append(map.count).append(" pointer entries · target ").append(address(wanted)).append("\nFound ").append(chains.size()).append(" chain(s); saved to pointer-scan.ptr.\n\n");
                int shown=0;for(PointerScanner.Chain chain:chains){report.append(chain.formatCe()).append('\n');if(++shown>=150){report.append("\n… ").append(chains.size()-shown).append(" additional chain(s) saved.");break;}}
                if(chains.isEmpty())report.append("No static-rooted chains matched depth ").append(wantedDepth).append(" and max offset 0x").append(Long.toHexString(maxOffset)).append('.');
                String result=report.toString();
                return()->{staged.delete();lastPointerChains.clear();lastPointerChains.addAll(chains);analysisText=result;refreshAnalysisOutput();};
            });
        };
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->submit.run());modalKeys(dialog,submit);target.requestFocus();target.selectAll();
    }
    private void pointerMapAction(final boolean diff){
        long initial=memoryBytes!=null?memoryBase+memorySelected:(analysisBase>=0?analysisBase:0);
        LinearLayout form=column();
        EditText input=field("Target Hex Address",initial>0?Long.toHexString(initial).toUpperCase(Locale.ROOT):"");
        form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine(diff?"Diff Pointer Map (After Restart)":"Capture Pointer Map",()->addressHistory(input))).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Scan",null).create();
        showDialog(dialog);
        Runnable submit=()->{
            final long target;
            try{target=Long.parseUnsignedLong(input.getText().toString().trim().replaceFirst("(?i)^0x",""),16);}catch(Exception e){Toast.makeText(this,"Enter a hexadecimal target address.",Toast.LENGTH_LONG).show();return;}
            dialog.dismiss();
            task(diff?"Diffing pointer maps…":"Capturing pointer map…",false,request->{
                MemoryView.Map map=memoryMap(request,true);
                int ptrWidth=map.wide?8:4;
                int order=byteOrder;
                long lo=Long.compareUnsigned(target,4096)>=0?target-4096:0L;
                long hi=Long.compareUnsigned(target,0xffffffffffffffffL-4096)<=0?target+4096:0xffffffffffffffffL;
                LinkedHashMap<String,Long> found=new LinkedHashMap<>();
                for(MemoryView.Region r:map.regions){
                    if(!r.readable()||r.access.length()<=1||r.access.charAt(1)!='w')continue;
                    if(r.label.startsWith("[stack")||r.label.startsWith("/dev/"))continue;
                    long pos=r.start;
                    while(Long.compareUnsigned(pos,r.end)<0&&found.size()<4096){
                        if(request!=generation)throw new IOException("Canceled.");
                        int chunk=(int)Math.min(256*1024L,r.end-pos);
                        try{
                            byte[] raw=execute("read",Long.toUnsignedString(pos),Integer.toString(chunk),null,request);
                            for(int off=0;off+ptrWidth<=raw.length;off+=ptrWidth){
                                long val=0;
                                for(int b=0;b<ptrWidth;b++)val|=(long)(raw[off+LiveValue.hostIndex(order,ptrWidth,b)]&255)<<(8*b);
                                if(ptrWidth==8&&(val>>>56)!=0&&Long.compareUnsigned(val&0x00ffffffffffffffL,1L<<48)<0)val&=0x00ffffffffffffffL;
                                if(Long.compareUnsigned(val,lo)>=0&&Long.compareUnsigned(val,hi)<=0){
                                    long delta=target-val;
                                    String label=r.label.isEmpty()?"[anon]":r.label;
                                    String key=label+"+0x"+Long.toHexString(pos+off-r.start).toUpperCase(Locale.ROOT)+" -> "+ (delta>=0?"+0x":"-0x")+Long.toHexString(Math.abs(delta)).toUpperCase(Locale.ROOT);
                                    found.put(key,pos+off);
                                    if(found.size()>=4096)break;
                                }
                            }
                        }catch(IOException ignored){}
                        pos+=chunk;
                    }
                }
                File store=new File(getFilesDir(),"pointer-map-baseline.txt");
                if(!diff){
                    try(OutputStream out=new java.io.FileOutputStream(store)){
                        for(String key:found.keySet())out.write((key+"\n").getBytes(StandardCharsets.UTF_8));
                    }
                    StringBuilder sb=new StringBuilder("Captured ").append(found.size()).append(" pointers within +/-4 KiB of ").append(address(target)).append(":\n\n");
                    int shown=0;for(Map.Entry<String,Long> e:found.entrySet()){sb.append(address(e.getValue())).append(" : ").append(e.getKey()).append('\n');if(++shown>=100){sb.append("\n... (").append(found.size()-shown).append(" more saved)");break;}}
                    final String out=sb.toString();
                    return()->{analysisText=out;refreshAnalysisOutput();};
                }else{
                    if(!store.isFile())throw new IOException("Capture a Pointer Map first before restarting the game.");
                    HashSet<String> prev=new HashSet<>();
                    try(BufferedReader br=new BufferedReader(new InputStreamReader(new java.io.FileInputStream(store),StandardCharsets.UTF_8))){
                        String line;while((line=br.readLine())!=null)if(!line.isEmpty())prev.add(line);
                    }
                    ArrayList<String> matches=new ArrayList<>();
                    for(Map.Entry<String,Long> e:found.entrySet())if(prev.contains(e.getKey()))matches.add(address(e.getValue())+" : "+e.getKey());
                    StringBuilder sb=new StringBuilder("Pointer Map Diff vs saved baseline (").append(matches.size()).append(" stable static pointers):\n\n");
                    int shown=0;for(String m:matches){sb.append(m).append('\n');if(++shown>=150){sb.append("\n... (").append(matches.size()-shown).append(" more)");break;}}
                    if(matches.isEmpty())sb.append("No identical (region+offset -> target+offset) pointers survived restart.");
                    final String out=sb.toString();
                    return()->{analysisText=out;refreshAnalysisOutput();};
                }
            });
        };
        dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.requestFocus();input.selectAll();
    }
    private void refreshAnalysisOutput(){if(analysisOutput!=null)analysisOutput.setText(analysisText);updateInformation();}
    private void useMemoryPageForAnalysis(){if(memoryBytes==null){setMessage("Read a page in Memory first.");return;}if(analysisBase!=memoryBase||analysisLength!=memoryBytes.length){analysisBaseline=null;analysisBaselineBase=-1;analysisBaselineLength=0;}analysisBase=memoryBase;analysisLength=memoryBytes.length;analysisText="Using the current Memory page at "+address(analysisBase)+". Analysis actions reread it before use.";refreshAnalysisOutput();}
    private void setAnalysisRange(){
        long initial=analysisBase>=0?analysisBase:memoryBase;
        LinearLayout form=column();EditText start=field("Address or symbol (+0x offset)",Long.toUnsignedString(initial,16).toUpperCase(Locale.ROOT));
        EditText length=field("Length in bytes (1–1048576)",Integer.toString(analysisLength));form.addView(start,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(length,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setCustomTitle(titleLine("Analyze Process Range",()->addressHistory(start))).setView(keyboardForm(form,start,new EditText[]{start,length})).setNegativeButton("Cancel",null).setPositiveButton("Use Range",null).create();showDialog(dialog);
        Runnable submit=()->{try{String expression=start.getText().toString().trim();int size=Integer.parseInt(length.getText().toString().trim());if(size<1||size>MAX_ANALYSIS_RANGE)throw new IllegalArgumentException("Choose a length from 1 to 1048576 bytes.");dialog.dismiss();task("Validating readable process range…",false,request->{String maps=new String(execute("maps","0","0",null,request),StandardCharsets.UTF_8);long base=liveSymbols().resolveAddress(expression,maps);readAnalysisRange(request,base,size);return()->{if(analysisBase!=base||analysisLength!=size){analysisBaseline=null;analysisBaselineBase=-1;analysisBaselineLength=0;}analysisBase=base;analysisLength=size;analysisText="Analysis range set to "+size+" bytes at "+address(base)+". Analysis tools always reread this range.";rememberAddress(base);refreshAnalysisOutput();};});}catch(NumberFormatException error){Toast.makeText(this,"Enter a hexadecimal address/symbol and decimal byte length.",Toast.LENGTH_LONG).show();}catch(IllegalArgumentException error){Toast.makeText(this,error.getMessage(),Toast.LENGTH_LONG).show();}};
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->submit.run());modalKeys(dialog,submit);start.requestFocus();start.selectAll();
    }
    private byte[] readAnalysisRange(int request,long base,int length)throws Exception{
        if(length<1||length>MAX_ANALYSIS_RANGE)throw new IOException("Analysis ranges must be 1–1048576 bytes.");
        long end=base+length;if(Long.compareUnsigned(end,base)<=0)throw new IOException("The address range wraps around.");
        String maps=new String(execute("maps","0","0",null,request),StandardCharsets.UTF_8);boolean mapped=false;
        for(String line:maps.split("\\r?\\n")){String[] fields=line.trim().split("\\s+");if(fields.length<2||fields[1].isEmpty()||fields[1].charAt(0)!='r')continue;String[] span=fields[0].split("-",2);if(span.length!=2)continue;
            try{long start=Long.parseUnsignedLong(span[0],16),limit=Long.parseUnsignedLong(span[1],16);if(Long.compareUnsigned(base,start)>=0&&Long.compareUnsigned(end,limit)<=0){mapped=true;break;}}catch(NumberFormatException ignored){}}
        if(!mapped)throw new IOException("Choose a range fully inside one readable process mapping.");
        byte[] bytes=execute("read",Long.toUnsignedString(base),Integer.toString(length),null,request);if(bytes.length!=length)throw new IOException("Incomplete process-memory read.");return bytes;
    }
    private void withFreshAnalysisPage(String label,java.util.function.BiConsumer<byte[],Long> action){
        if(analysisBase<0){setMessage("Read an address in Memory or set an analysis range first.");return;}
        final long base=analysisBase;final int length=analysisLength;
        task(label,false,request->{byte[] bytes=readAnalysisRange(request,base,length);return()->action.accept(bytes,base);});
    }
    private void dissectStructurePage(){
        if(analysisBase<0){setMessage("Read an address in Memory first.");return;}
        final byte[] cmp=(analysisBaseline!=null&&analysisBaselineBase==analysisBase&&analysisBaselineLength==analysisLength)?analysisBaseline:null;
        task("Dissecting structure…",false,request->{
            byte[] bytes=readAnalysisRange(request,analysisBase,analysisLength);
            MemoryView.Map map=memoryMap(request,false);
            int ptrSize=(map!=null&&map.wide)?8:4;
            String report=StructureDissector.report(bytes,analysisBase,map,byteOrder,ptrSize,cmp);
            return()->{analysisText=report;refreshAnalysisOutput();};
        });
    }
    private void analyzeMemoryPage(){withFreshAnalysisPage("Analyzing current memory page…",(bytes,base)->{analysisText=MemoryAnalysis.summarize(bytes,base);refreshAnalysisOutput();});}
    private void captureAnalysisBaseline(){
        if(analysisBase<0){setMessage("Read an address in Memory or set an analysis range first.");return;}
        EditText name=field("Snapshot name (up to 48 UTF-8 bytes)","Snapshot "+(analysisSnapshots.size()+1));LinearLayout form=column();form.addView(name,new LinearLayout.LayoutParams(-1,dp(48)));
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Capture Named Snapshot").setView(keyboardForm(form,name,new EditText[]{name})).setNegativeButton("Cancel",null).setPositiveButton("Capture",null).create();showDialog(dialog);
        Runnable submit=()->{String label=name.getText().toString().trim();if(label.isEmpty()||label.getBytes(StandardCharsets.UTF_8).length>MAX_ANALYSIS_SNAPSHOT_NAME||label.matches(".*[\\p{Cntrl}].*")){Toast.makeText(this,"Use a name with 1–48 printable UTF-8 bytes.",Toast.LENGTH_LONG).show();return;}if(!analysisSnapshots.containsKey(label)&&analysisSnapshots.size()>=MAX_ANALYSIS_SNAPSHOTS){Toast.makeText(this,"Delete a saved snapshot before capturing another.",Toast.LENGTH_LONG).show();return;}dialog.dismiss();withFreshAnalysisPage("Capturing named read-only snapshot…",(bytes,base)->{try{saveAnalysisBaseline(label,bytes,base);analysisBase=base;analysisLength=bytes.length;analysisText="Captured snapshot '"+label+"' ("+bytes.length+" bytes) for this PID/start token.";}catch(RuntimeException error){analysisText=error.getMessage();}refreshAnalysisOutput();});};
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->submit.run());modalKeys(dialog,submit);name.requestFocus();name.selectAll();
    }
    private void selectAnalysisSnapshot(){
        if(analysisSnapshots.isEmpty()){setMessage("Capture a named snapshot for this process first.");return;}ArrayList<AnalysisSnapshot> snapshots=new ArrayList<>(analysisSnapshots.values());String[] labels=new String[snapshots.size()];for(int i=0;i<labels.length;i++){AnalysisSnapshot s=snapshots.get(i);labels[i]=s.name+" · "+address(s.base)+" · "+s.bytes.length+" bytes";}
        choices("Select Snapshot",labels,index->{AnalysisSnapshot selected=snapshots.get(index);activateAnalysisSnapshot(selected);analysisText="Selected snapshot '"+selected.name+"' at "+address(selected.base)+". Choose Compare Baseline to reread memory.";refreshAnalysisOutput();});
    }
    private void deleteAnalysisSnapshot(){
        if(analysisSnapshots.isEmpty()){setMessage("There are no saved snapshots to delete.");return;}ArrayList<AnalysisSnapshot> snapshots=new ArrayList<>(analysisSnapshots.values());String[] labels=new String[snapshots.size()];for(int i=0;i<labels.length;i++)labels[i]=snapshots.get(i).name+" · "+address(snapshots.get(i).base);
        choices("Delete Snapshot",labels,index->{AnalysisSnapshot selected=snapshots.get(index);new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Delete Snapshot").setMessage("Delete '"+selected.name+"' for this process instance?").setNegativeButton("Cancel",null).setPositiveButton("Delete",(d,w)->{analysisSnapshots.remove(selected.name);if(!selected.key.equals("legacy"))new File(getFilesDir(),selected.key).delete();else analysisBaselineFile().delete();if(analysisSnapshots.isEmpty()){selectedAnalysisSnapshot=null;analysisBaseline=null;analysisBaselineBase=-1;analysisBaselineLength=0;analysisText="No named snapshots are saved for this process instance.";}else if(selected.name.equals(selectedAnalysisSnapshot)){AnalysisSnapshot fallback=new ArrayList<>(analysisSnapshots.values()).get(analysisSnapshots.size()-1);activateAnalysisSnapshot(fallback);analysisText="Deleted '"+selected.name+"'. Selected '"+fallback.name+"'.";}else analysisText="Deleted snapshot '"+selected.name+"'.";refreshAnalysisOutput();}).show();});
    }
    private void compareAnalysisBaseline(){
        if(analysisBase<0||analysisBaseline==null){setMessage("Capture a baseline for this process first.");return;}
        if(analysisBaselineBase!=analysisBase||analysisBaselineLength!=analysisLength){setMessage("The baseline is for a different range. Capture a baseline for this range first.");return;}
        final byte[] baseline=analysisBaseline.clone();final String snapshotName=selectedAnalysisSnapshot==null?"Baseline":selectedAnalysisSnapshot;
        withFreshAnalysisPage("Comparing memory snapshot…",(bytes,base)->{ArrayList<MemoryAnalysis.Diff> diffs=MemoryAnalysis.diff(baseline,bytes,64);StringBuilder out=new StringBuilder("Snapshot '").append(snapshotName).append("' comparison at ").append(address(base)).append("\n");
            if(diffs.isEmpty())out.append("No byte changes detected.");
            else{out.append(diffs.size()).append(" changed run(s):\n");for(MemoryAnalysis.Diff d:diffs){out.append(String.format(Locale.ROOT,"+%03X  %d byte(s)  ",d.offset,d.length));if(d.before.length>0)out.append(hexBytes(d.before)).append(" → ").append(hexBytes(d.after));out.append('\n');}}
            analysisText=out.toString();refreshAnalysisOutput();});
    }
    private String hexBytes(byte[] bytes){StringBuilder out=new StringBuilder();for(byte b:bytes){if(out.length()>0)out.append(' ');out.append(String.format(Locale.ROOT,"%02X",b&255));}return out.toString();}
    private void editYaraRules(){
        EditText input=new EditText(this);input.setTextColor(UiStyle.WHITE);input.setHintTextColor(0xffaaaaaa);input.setTextSize(12);input.setGravity(Gravity.TOP|Gravity.LEFT);input.setMinLines(7);input.setPadding(dp(10),dp(8),dp(10),dp(8));input.setText(yaraRules);input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);input.setShowSoftInputOnFocus(true);input.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));
        LinearLayout body=column();body.setPadding(dp(12),dp(4),dp(12),dp(4));body.addView(input,new LinearLayout.LayoutParams(-1,dp(220)));TextView help=text("Subset: up to 64 rules and 16 strings/rule; quoted ASCII/UTF-8 or masked hex, with wide, nocase and fullword. Conditions support $string at decimal/hex offset, string IDs, N-of groups, filesize comparisons and grouped and/or/not. Readable Mappings scans up to 32 MiB; filesize means selected-range or current-mapping size. This is not full YARA.",10);help.setMaxLines(4);body.addView(help,new LinearLayout.LayoutParams(-1,dp(54)));
        AlertDialog dialog=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("YARA-style Rules").setView(body).setNegativeButton("Cancel",null).setPositiveButton("Save Rules",null).create();showDialog(dialog);dialog.getButton(-1).setOnClickListener(v->{String value=input.getText().toString();if(value.length()>8192){Toast.makeText(this,"Rule text is limited to 8 KiB.",Toast.LENGTH_LONG).show();return;}yaraRules=value;getSharedPreferences("live-analysis",MODE_PRIVATE).edit().putString("yaraRules",value).apply();dialog.dismiss();analysisText="Rules saved. Scan Current Page to evaluate them against the selected process range.";refreshAnalysisOutput();});input.requestFocus();
    }
    private void scanYaraRules(){
        if(analysisBase<0){setMessage("Read an address in Memory first.");return;}
        withFreshAnalysisPage("Scanning selected range with YARA-style rules…",(bytes,base)->{try{ArrayList<MemoryAnalysis.Match> hits=MemoryAnalysis.scanRules(yaraRules,bytes);StringBuilder out=new StringBuilder("Read-only YARA-style scan · ").append(address(base)).append(" · ").append(bytes.length).append(" bytes\n");
                if(hits.isEmpty())out.append("No rules matched this snapshot.");else{out.append(hits.size()).append(" string match(es):\n");for(MemoryAnalysis.Match hit:hits)out.append(hit.rule).append(" ").append(hit.stringId).append(" at ").append(address(base+hit.offset)).append('\n');}
                out.append("\nSupported YARA syntax is intentionally limited; this is not full YARA compatibility.");analysisText=out.toString();refreshAnalysisOutput();
            }catch(IllegalArgumentException error){analysisText="Rule error: "+error.getMessage();refreshAnalysisOutput();}});
    }
    private void scanYaraReadableMappings(){
        task("Scanning readable mappings with YARA-style rules…",false,request->{MemoryView.Map map=MemoryView.Map.parse(new String(execute("regions","0","0",null,request),StandardCharsets.UTF_8));long budget=32L*1024*1024,scanned=0;int mappingCount=0,matchCount=0;StringBuilder out=new StringBuilder("Read-only YARA-style scan across readable mappings; 32 MiB budget, 1 MiB chunks.\n");
            final int overlap=512;boolean stop=false;
            for(MemoryView.Region region:map.regions){if(!region.readable()||stop)continue;long at=region.start;byte[] carry=new byte[0];boolean used=false;
                while(Long.compareUnsigned(at,region.end)<0&&scanned<budget&&matchCount<1024){long remain=region.end-at;int len=(int)Math.min(MAX_ANALYSIS_RANGE,Math.min(budget-scanned,remain));if(len<=0)break;boolean finalChunk=Long.compareUnsigned(remain,len)<=0;byte[] fresh=readAnalysisRange(request,at,len);byte[] combined=new byte[carry.length+fresh.length];System.arraycopy(carry,0,combined,0,carry.length);System.arraycopy(fresh,0,combined,carry.length,fresh.length);long combinedBase=at-carry.length;
                    ArrayList<MemoryAnalysis.Match> hits=MemoryAnalysis.scanRules(yaraRules,combined,region.end-region.start,combinedBase-region.start);for(MemoryAnalysis.Match hit:hits){if(!finalChunk&&hit.offset>=combined.length-overlap)continue;out.append(hit.rule).append(' ').append(hit.stringId).append(" at ").append(address(combinedBase+hit.offset)).append('\n');if(++matchCount>=1024){stop=true;break;}}
                    scanned+=fresh.length;at+=fresh.length;if(!used){mappingCount++;used=true;}int keep=Math.min(overlap,combined.length);carry=Arrays.copyOfRange(combined,combined.length-keep,combined.length);
                }
                if(scanned>=budget||matchCount>=1024)stop=true;
            }
            if(matchCount==0)out.append("No matches in ").append(scanned).append(" scanned byte(s).\n");else out.insert(out.indexOf("\n")+1,matchCount+" match(es):\n");out.append("Mappings read: ").append(mappingCount).append(" · Bytes scanned: ").append(scanned);if(scanned>=budget)out.append(" · scan budget reached");if(matchCount>=1024)out.append(" · result limit reached");final String report=out.toString();return()->{analysisText=report;refreshAnalysisOutput();};});
    }
    private void dissectCodePage(){
        if(analysisBase<0){setMessage("Read an address in Memory first.");return;}
        choices("Dissect Code As",new String[]{"ARM64 / AArch64","ARM32 / ARM","ARM32 / Thumb","x86 32-bit","x86-64"},which->{
            final long base=analysisBase;final int architecture=which;final int length=analysisLength;
            task("Dissecting code…",false,request->{byte[] code=readAnalysisRange(request,base,length);String report=dissectLiveCode(code,architecture,base);return()->{analysisText=report==null?"Code dissection unavailable.":report;refreshAnalysisOutput();};});
        });
    }
    private void disassembleMemoryPage(){
        if(analysisBase<0){setMessage("Read an address in Memory first.");return;}
        choices("Disassemble As",new String[]{"ARM64 / AArch64","ARM32 / ARM","ARM32 / Thumb","x86 32-bit","x86-64"},which->{
            final long base=analysisBase;final int architecture=which;
            final int length=analysisLength;
            task("Disassembling memory snapshot…",false,request->{byte[] code=readAnalysisRange(request,base,length);String report=disassembleLivePage(code,architecture,base);return()->{analysisText=report==null?"Disassembly unavailable for this memory snapshot.":report;refreshAnalysisOutput();};});
        });
    }
    private EditTypeHistory editTypeHistory(){return new EditTypeHistory(getSharedPreferences("edit-type-history",0).getString(addressHistoryKey(),""));}
    private void rememberEditedTypes(ArrayList<Edit> edits){
        EditTypeHistory history=editTypeHistory();
        long[] pairs=new long[Math.multiplyExact(edits.size(),2)];
        int i=0;
        for(Edit edit:edits){pairs[i++]=edit.address;pairs[i++]=edit.kind;}
        history.rememberAll(pairs);
        getSharedPreferences("edit-type-history",0).edit().putString(addressHistoryKey(),history.encode()).apply();
    }
    private String addressHistoryKey(){String pkg=getIntent().getStringExtra("package");return "addresses:"+(pkg==null||pkg.isEmpty()?appName:pkg)+":"+pid+":"+token;}
    private void rememberAddress(long address){String key=addressHistoryKey(),value=Long.toHexString(address).toUpperCase(Locale.ROOT);ArrayList<String> list=new ArrayList<>(Arrays.asList(getSharedPreferences("address-history",0).getString(key,"").split(",")));list.remove("");list.remove(value);list.add(0,value);while(list.size()>32)list.remove(list.size()-1);getSharedPreferences("address-history",0).edit().putString(key,String.join(",",list)).apply();}
    private void addressHistory(EditText input){String key=addressHistoryKey(),raw=getSharedPreferences("address-history",0).getString(key,"");String[] items=raw.isEmpty()?new String[0]:raw.split(",");showDialog(new AlertDialog.Builder(this).setTitle("Address History — "+appName).setItems(items,(d,i)->{input.setText(items[i]);input.selectAll();}).setNeutralButton("Clear History",(d,w)->getSharedPreferences("address-history",0).edit().remove(key).apply()).setNegativeButton("Close",null).create());}
    private void jumpMemory(){
        LinearLayout form=column();EditText input=field("Hex Address",Long.toHexString(memoryBase+memorySelected).toUpperCase(Locale.ROOT));form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Go To Address",()->addressHistory(input))).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Go",null).create();showDialog(dialog);
        Runnable submit=()->{try{long address=Long.parseUnsignedLong(input.getText().toString().trim().replaceFirst("(?i)^0x",""),16);rememberAddress(address);dialog.dismiss();readMemory(address);}catch(Exception e){Toast.makeText(this,"Enter a hexadecimal address.",Toast.LENGTH_LONG).show();}};
        dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.requestFocus();input.selectAll();
    }
    private void gotoSelected() {
        Long at = null;
        if (tab == SEARCH && results != null && selected >= 0) at = results.address(selected);
        if (tab == SAVED && selectedSaved >= 0 && selectedSaved < saved.entries.size()) at = saved.entries.get(selectedSaved).address;
        if (at == null) { setMessage("Select a value first."); return; }
        openMemoryAt(at,memoryKind);
    }
    private void openMemoryAt(long at,int kind){
        memoryKind=kind;
        rememberQuery(); tab = MEMORY; memoryBytes = null; memoryBase = at & ~511L; memorySelected = (int)(at - memoryBase);
        skipNextBuildMemoryRead=true;rememberAddress(at);buildContent(); readMemory(at);
    }
    private void editSelection(){
        if(tab==SEARCH&&SearchSyntax.text(completedQuery)){editTextSequence();return;}
        if(busy)return;if(tab==MEMORY){editMemory();return;}
        final boolean savedSelection=tab==SAVED;
        final ArrayList<LiveSavedList.Entry> savedEntries=savedSelection?selectedSaved():new ArrayList<>();
        if(savedSelection){if(savedEntries.isEmpty()){setMessage("Select a value first.");return;}for(LiveSavedList.Entry entry:savedEntries)if(entry.dropdownReadOnly){if(savedEntries.size()==1)chooseSavedDropdown(entry);else setMessage("Edit read-only dropdown entries one at a time.");return;}}
        ArrayList<Edit> edits=new ArrayList<>();
        if(tab==SEARCH){ArrayList<Long> indices=selectedResults();if(indices==null||indices.isEmpty()){setMessage("Select a value first.");return;}if(indices.size()==1){editAddressGroup(indices.get(0));return;}
            LinkedHashMap<Long,ArrayList<Long>> addresses=new LinkedHashMap<>();for(long index:indices){long key=byteOrder==LiveValue.BIG?results.address(index)+LiveValue.WIDTHS[results.kind(index)]-1:results.address(index);addresses.computeIfAbsent(key,k->new ArrayList<>()).add(index);}
            EditTypeHistory.Choices requests=new EditTypeHistory.Choices();
            for(ArrayList<Long> aliases:addresses.values()){
                long index=aliases.get(0);int[] available=new int[aliases.size()];int fallback=results.kind(index);for(int j=0;j<available.length;j++){available[j]=results.kind(aliases.get(j));if(available[j]==2)fallback=2;}
                requests.add(results.address(index),available,fallback);
            }
            long[] preferences=editTypeHistory().chooseAll(requests);
            int n=0;
            for(ArrayList<Long> aliases:addresses.values()){
                long index=aliases.get(0);
                long preferred=preferences[n++];
                for(long alias:aliases)if(results.kind(alias)==preferred){index=alias;break;}edits.add(new Edit(results.address(index),results.kind(index),results.value(index),results.value(index),byteOrder,encrypted?xorKey:""));}}
        else if(savedSelection)for(LiveSavedList.Entry entry:savedEntries)edits.add(new Edit(entry.address,entry.kind,entry.value,entry.value,entry.byteOrder,entry.xorKey));
        if(edits.isEmpty()){setMessage("Select a value first.");return;}
        if(tab==SEARCH&&edits.size()==1){editAddressGroup(selectedResults().get(0));return;}
        task("Reading current values…",false,request->{ArrayList<Edit> fresh=new ArrayList<>();if(savedSelection){for(LiveSavedList.Entry entry:savedEntries){long at=resolveEntryAddress(entry,request);byte[] before=execute("read",Long.toUnsignedString(at),Integer.toString(entry.value.length),null,request);if(before.length!=entry.value.length)throw new IOException("Incomplete saved value.");fresh.add(new Edit(at,entry.kind,before,before,entry.byteOrder,entry.xorKey));}}else for(Edit edit:edits){byte[] before=execute("read",Long.toUnsignedString(edit.address),Integer.toString(edit.before.length),null,request);fresh.add(new Edit(edit.address,edit.kind,before,before,edit.byteOrder,edit.xorKey));}return()->editDialog(fresh);});
    }
    private void editTextSequence(){
        if(results==null||results.size()==0)return;final Results source=results;final ArrayList<Long> indices=new ArrayList<>();
        if(checked.isEmpty()){if(selected>=0)indices.add(selected);}else for(long i=checked.nextSetBit(0);i>=0&&i<source.size();i=checked.nextSetBit(i+1)){indices.add(i);if(indices.size()>65536){setMessage("Select at most 65536 byte/word entries per sequence write.");return;}}
        if(indices.isEmpty()){setMessage("Select text/byte results first.");return;}for(long i:indices)if(source.kind(i)>1){setMessage("Sequence replacement requires Byte or Word results.");return;}
        LinearLayout form=column();EditText input=field("Text or Hex Replacement",completedQuery);input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(65536)});form.addView(input);form.addView(text("Each contiguous selected sequence is filled independently. Short replacements are zero-padded; long replacements are truncated.",12));LinearLayout title=valueTitle("Replace Text / Byte Sequence",()->history(input));
        Button cancelEdit=appendValueAction(title,"Cancel",48,2),saveEdit=appendValueAction(title,"Save",48,2);
        AlertDialog dialog=new AlertDialog.Builder(this).setView(valueDialogBody(form,input,new EditText[]{input},title)).create();
        showDialog(dialog);fitBetweenToolbars(dialog);
        cancelEdit.setOnClickListener(v->dialog.cancel());
        Runnable submit=()->{try{final byte[] replacement=TextQuery.parse(input.getText().toString(),true);dialog.dismiss();task("Reading selected sequences…",false,request->{ArrayList<Edit> edits=new ArrayList<>();int at=0;while(at<indices.size()){int end=at+1;long first=indices.get(at),base=source.address(first);int bytes=LiveValue.WIDTHS[source.kind(first)];while(end<indices.size()){long next=indices.get(end);if(source.address(next)!=base+bytes)break;bytes+=LiveValue.WIDTHS[source.kind(next)];end++;}byte[] before=execute("read",Long.toUnsignedString(base),Integer.toString(bytes),null,request);int offset=0;for(int i=at;i<end;i++){long row=indices.get(i);int kind=source.kind(row),width=LiveValue.WIDTHS[kind];byte[] after=new byte[width];for(int j=0;j<width;j++)if(offset+j<replacement.length)after[j]=replacement[offset+j];edits.add(new Edit(source.address(row),kind,Arrays.copyOfRange(before,offset,offset+width),after,LiveValue.LITTLE,""));offset+=width;}at=end;}return()->applyEdits(edits,true,"Replacing Selected Sequences…",null,true);});}catch(Exception error){Toast.makeText(this,error.getMessage(),Toast.LENGTH_LONG).show();}};
        saveEdit.setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.selectAll();
    }
    private void withMemoryValue(java.util.function.Consumer<byte[]> action) {
        if (memoryBytes == null) { setMessage("Read a memory address first."); return; }
        final long at = memoryBase + memorySelected;
        final int width = LiveValue.WIDTHS[memoryKind];
        if (!MemoryView.allValid(memoryValid, memorySelected, Math.min(width, memoryBytes.length - memorySelected))) { setMessage("The selected bytes are unreadable."); return; }
        if (memorySelected + width > memoryBytes.length) {
            task("Reading selected value…", false, request -> {
                byte[] bytes = execute("read", Long.toUnsignedString(at), Integer.toString(width), null, request);
                if (bytes.length != width) throw new IOException("Incomplete selected value.");
                return () -> action.accept(bytes);
            });
        } else action.accept(Arrays.copyOfRange(memoryBytes, memorySelected, memorySelected + width));
    }
    private void editMemory() {
        final long at = memoryBase + memorySelected;
        final int kind = memoryKind;
        withMemoryValue(before -> editMemoryValue(at, kind, before));
    }
    private void editMemoryValue(long at,int kind,byte[] before){
        ArrayList<Edit> edits=new ArrayList<>();edits.add(new Edit(at,kind,before,before,byteOrder,""));
        ArrayList<Edit> alternatives=new ArrayList<>();
        if(memoryBytes!=null){
            int offset=(int)(at-memoryBase);
            for(int k=0;k<LiveValue.WIDTHS.length;k++){
                int w=LiveValue.WIDTHS[k];
                if(offset>=0&&offset+w<=memoryBytes.length&&MemoryView.allValid(memoryValid,offset,w)){
                    byte[] raw=Arrays.copyOfRange(memoryBytes,offset,offset+w);
                    alternatives.add(new Edit(at,k,raw,raw,byteOrder,""));
                }
            }
        }
        editDialog(edits,alternatives.isEmpty()?null:alternatives,true);
    }
    private void sendEdits(OutputStream out,ArrayList<Edit> edits)throws IOException{
        little(out,edits.size(),4);for(Edit e:edits){little(out,e.address,8);out.write(e.before.length);out.write(e.before);out.write(e.after);}
    }
    private void applyEdits(ArrayList<Edit> edits,boolean remember,String label){applyEdits(edits,remember,label,null);}
    private void applyEdits(ArrayList<Edit> edits, boolean remember, String label,Runnable afterWrite) {
        applyEdits(edits,remember,label,afterWrite,edits.size()>128);
    }
    private void applyEdits(ArrayList<Edit> edits, boolean remember,String label,Runnable afterWrite,boolean sequence){
        if (edits.isEmpty() || edits.size() > (sequence?65536:128)) { setMessage("Selected write exceeds its operation limit."); return; }
        final Results source=results;final LongBitSet oldChecked=checked.clone();final long selectedAddress=source!=null&&selected>=0&&selected<source.size()?source.address(selected):0;final boolean hadSelection=source!=null&&selected>=0&&selected<source.size();
        task(label, true, request -> {
            byte[] reply = execute(sequence?"sequencepatch":"batchpatch", "0", "0", out -> sendEdits(out, edits), request);
            if (!new String(reply, StandardCharsets.US_ASCII).trim().equals("OK")) throw new IOException("Write was not confirmed.");
            final Results applied=source==null?null:applyResultWrites(source,edits,oldChecked);
            return () -> {
                liveFault = false;
                if (remember) editHistory.record(new ArrayList<>(edits));
                for (Edit edit : edits) {
                    for(ArrayList<LiveSavedList.Entry> held:cheatHeld.values())for(LiveSavedList.Entry entry:held)if(overlap(entry.address,entry.value.length,edit.address,edit.after.length))entry.held=null;
                    for (LiveSavedList.Entry entry : saved.entries) {
                        if (overlap(entry.address, entry.value.length, edit.address, edit.after.length)) entry.held = null;
                        LiveBytes.overlay(entry.address, entry.value, 0, entry.value.length, edit.address, edit.after);
                    }
                    previousValues.put(revertKey(edit.address,edit.kind),edit.before.clone());
                    if (memoryBytes != null) {
                        for (int i = 0; i < edit.after.length; i++) {
                            long offset = edit.address + i - memoryBase;
                            if (offset >= 0 && offset < memoryBytes.length) memoryBytes[(int)offset] = edit.after[i];
                        }
                    }
                    long firstPage=edit.address&~511L,lastPage=(edit.address+Math.max(0,edit.after.length-1))&~511L;
                    for(long pBase=firstPage;Long.compareUnsigned(pBase,lastPage)<=0;pBase+=512){
                        MemoryPage mp=memoryPageCache.get(pBase);
                        if(mp!=null){
                            for(int i=0;i<edit.after.length;i++){
                                long off=edit.address+i-pBase;
                                if(off>=0&&off<mp.bytes.length)mp.bytes[(int)off]=edit.after[i];
                            }
                            mp.pointers=MemoryView.pointerClasses(memoryMap,mp.bytes,mp.valid,pBase,byteOrder);
                        }
                    }
                }
                if(applied!=null&&results==source){setResults(applied);checked.clear();checked.or(applied.carriedSelection);selected=results.size()==0?-1:0;for(long i=0;i<results.size();i++)if(hadSelection&&results.address(i)==selectedAddress){selected=i;break;}}
                if (tab == MEMORY) memoryFocusPending = true;
                boolean stored = persistSaved(); renderCurrent(); setMessage("Written and verified " + edits.size() + (edits.size()==1?" value.":" values.") + (stored ? "" : " Saved-list persistence failed."));if(afterWrite!=null)afterWrite.run();persistedResults=null;checkpoint();
            };
        });
    }
    private static boolean overlap(long a, int as, long b, int bs) { return a < b + bs && b < a + as; }
    private void revertLast() {
        if(busy)return;final ArrayList<Edit> batch=editHistory.undo();if(batch==null){setMessage("No write to undo.");return;}
        ArrayList<Edit> reversed=new ArrayList<>();for(Edit edit:batch)reversed.add(edit.reverse());
        applyEdits(reversed,false,"Undoing write…",()->{editHistory.undone(batch);updateButtons();});
    }
    private void redoLast(){
        if(busy)return;final ArrayList<Edit> batch=editHistory.redo();if(batch==null){setMessage("No write to redo.");return;}
        applyEdits(batch,false,"Redoing write…",()->{editHistory.redone(batch);updateButtons();});
    }
    private void renderCurrent() {
        if (tab == SEARCH) renderSearch();
        else if (tab == SAVED) renderSaved();
        else if (tab == MEMORY) renderMemory();
        else if(tab==CHEATS)renderCheats();
    }
    private void invalidateAfterWrite() {
        setResults(null); checked.clear(); selected = -1; memoryBytes = null; editHistory.clear(); tabDirty[MEMORY]=true; tabDirty[SAVED]=true;
        for (LiveSavedList.Entry entry : saved.entries) { entry.held = null; entry.available = false; }
        renderCurrent();
    }
    private boolean persistSaved() {
        tabDirty[SAVED]=true;
        try { saved.save(); return true; }
        catch (Exception e) { setMessage("Could not save the list. " + e.getMessage()); return false; }
    }
    private void saveSelection() {
        if (tab == MEMORY) { saveMemory(); return; }
        if (tab != SEARCH) return;
        ArrayList<Long> indices = selectedResults();
        if (indices == null) return;
        int added = 0;
        for (long index : indices) {
            if (saveValue(results.address(index), results.kind(index), results.value(index))) added++;
        }
        if (persistSaved()) setMessage("Saved " + added + " values to this target's saved list.");
    }
    private boolean saveValue(long at,int kind,byte[] bytes){
        for(LiveSavedList.Entry entry:saved.entries)if(entry.address==at&&entry.kind==kind){
            entry.value=bytes.clone();entry.byteOrder=byteOrder;entry.xorKey=tab==SEARCH&&encrypted?xorKey:"";return true;
        }
        if(saved.entries.size()>=LiveSavedList.LIMIT){setMessage("The saved list holds "+LiveSavedList.LIMIT+" values.");return false;}
        LiveSavedList.Entry entry=new LiveSavedList.Entry(LiveValue.TYPES[kind+1]+" "+address(at),at,kind,bytes);
        entry.byteOrder=byteOrder;entry.xorKey=tab==SEARCH&&encrypted?xorKey:"";saved.entries.add(entry);return true;
    }
    private void saveMemory() {
        final long at = memoryBase + memorySelected;
        final int kind = memoryKind;
        withMemoryValue(bytes -> {
            if (saveValue(at, kind, bytes) && persistSaved()) setMessage("Value saved.");
        });
    }
    private void freezeSelection() {
        ArrayList<LiveSavedList.Entry> entries = new ArrayList<>();
        if (tab == SEARCH) {
            ArrayList<Long> indices = selectedResults();
            if (indices == null) return;
            for (long index : indices) {
                if (!saveValue(results.address(index), results.kind(index), results.value(index))) continue;
                for (LiveSavedList.Entry entry : saved.entries) {
                    if (entry.address == results.address(index) && entry.kind == results.kind(index)) entries.add(entry);
                }
            }
            if (!persistSaved()) return;
        } else entries = selectedSaved();
        int started = 0, stopped = 0, rejected = 0;
        for (LiveSavedList.Entry entry : entries) {
            if (entry.held != null) { entry.held = null; stopped++; }
            else if (arm(entry)) started++;
            else rejected++;
        }
        renderSaved();
        setMessage("Freeze started: " + started + " • stopped: " + stopped +
                (rejected == 0 ? "" : " • unavailable or overlapping: " + rejected));
    }
    private boolean arm(LiveSavedList.Entry entry) {
        if (!entry.available) return false;
        for (LiveSavedList.Entry other : saved.entries) {
            if (other != entry && other.held != null && overlap(entry.address, entry.value.length, other.address, other.value.length)) return false;
        }
        entry.held = entry.value.clone(); entry.nextCheck = android.os.SystemClock.elapsedRealtime(); return true;
    }
    /** Poll only the displayed page. Never alter candidates, checkboxes, focus or scan statistics. */
    private final Runnable liveTick = new Runnable() {
        @Override public void run() {
            if (isFinishing() || isDestroyed()) return;
            if (liveUpdates&&(tab==SEARCH||tab==MEMORY||tab==SAVED)&&resumed && hasWindowFocus() && !busy && !freezeQueued && !liveQueued && !liveFault) pollVisible();
            handler.postDelayed(this, 750);
        }
    };
    private void pollVisible() {
        final int request = generation, viewTab = tab, viewSavedPage = savedPage;final long viewPage=page;
        final Results source = results;
        final long base = memoryBase;
        final byte[] memory = memoryBytes;
        final ArrayList<Long> indices = new ArrayList<>();
        final ArrayList<LiveSavedList.Entry> entries = new ArrayList<>();
        if (viewTab == SEARCH && source != null) {
            AddressGroups g=groups();for(long group=viewPage*PAGE;group<Math.min(g.count,(viewPage+1)*PAGE);group++)for(int j=0;j<g.size(group);j++)indices.add(g.member(group,j));
        } else if (viewTab == SAVED) {
            for (int i = viewSavedPage * PAGE; i < Math.min(saved.entries.size(), (viewSavedPage + 1) * PAGE); i++) entries.add(saved.entries.get(i));
        } else if (viewTab != MEMORY || memory == null) return;
        if (viewTab != MEMORY && indices.isEmpty() && entries.isEmpty()) return;
        // Snapshot the small request on the UI thread. Scan results may be replaced before worker execution.
        final long[] addresses = new long[indices.size() + entries.size()];
        final byte[] kinds = new byte[addresses.length], values = new byte[addresses.length * 8];
        for (int i = 0; i < addresses.length; i++) {
            if (viewTab == SEARCH) {
                long at = indices.get(i); addresses[i] = source.address(at); kinds[i] = source.kind(at);
                System.arraycopy(source.padded(at,false),0,values,i*8,8);
            } else {
                LiveSavedList.Entry entry = entries.get(i); addresses[i] = entry.address; kinds[i] = (byte)entry.kind;
                System.arraycopy(entry.value, 0, values, i * 8, entry.value.length);
            }
        }
        liveQueued = true;
        liveWorker.submit(() -> {
            try {
                if (request != generation || !resumed) return;
                LiveReader reader = liveReader;
                if (reader == null) {
                    reader = new LiveReader(helper, pid, token); liveReader = reader;
                    if (!resumed) { closeLiveReader(); return; }
                }
                final byte[] bytes;final boolean[] liveValid;
                final LiveSnapshot fresh;
                if (viewTab == MEMORY) {
                    long[] chunks = new long[64]; byte[] widths = new byte[64]; Arrays.fill(widths, (byte)3);
                    for (int i = 0; i < 64; i++) chunks[i] = base + i * 8;
                    byte[][] data = reader.read(chunks, widths); bytes = memory.clone(); liveValid = new boolean[512];
                    // Mapping edges are page aligned, so each 8-byte chunk is wholly readable or wholly unmapped.
                    for (int i = 0; i < 64; i++) if (data[i] != null) { System.arraycopy(data[i], 0, bytes, i * 8, 8); Arrays.fill(liveValid, i * 8, i * 8 + 8, true); }
                    fresh = null;
                } else {
                    bytes = null; liveValid = null;
                    byte[][] data = reader.read(addresses, kinds); int n = 0;
                    for (byte[] value : data) if (value != null) n++;
                    long[] a = new long[n]; byte[] k = new byte[n], v = new byte[n * 8];
                    int to = 0;
                    for (int i = 0; i < data.length; i++) if (data[i] != null) {
                        a[to] = addresses[i]; k[to] = kinds[i]; System.arraycopy(data[i], 0, v, to * 8, 8); to++;
                    }
                    fresh = new LiveSnapshot(a,k,v);
                }
                runOnUiThread(() -> {
                    if (request != generation || busy || !resumed || tab != viewTab || !hasWindowFocus()) return;
                    if (viewTab == SEARCH && (results != source || page != viewPage)) return;
                    if (viewTab == SAVED && savedPage != viewSavedPage) return;
                    if (viewTab == MEMORY) {
                        if (memoryBytes != memory || memoryBase != base) return;
                        boolean changed=!Arrays.equals(memory,bytes)||!Arrays.equals(memoryValid,liveValid);
                        if(!MemoryView.any(liveValid)&&MemoryView.any(memoryValid))setMessage("Memory page is no longer readable.");
                        java.util.BitSet before=changed&&memoryFilter!=null?memoryMatches():null;
                        System.arraycopy(bytes, 0, memory, 0, Math.min(bytes.length, memory.length));memoryValid=liveValid;
                        // Rebuild only when the visible row set changes; otherwise cells update in place and focus stays put.
                        if(changed&&(MemoryView.code(memoryFormat)||before!=null&&!before.equals(memoryMatches()))){memoryFocusPending=true;renderMemory();return;}
                        memoryPointers=MemoryView.pointerClasses(memoryMap,memoryBytes,memoryValid,memoryBase,byteOrder);
                        for(Button cell:liveButtons.values())if(cell instanceof MemoryRowButton)((MemoryRowButton)cell).update(memoryBytes,memoryValid,memoryPointers,memoryDecimal,memorySelected);
                        MemoryPage mp=memoryPageCache.get(base);if(mp!=null){System.arraycopy(bytes,0,mp.bytes,0,Math.min(bytes.length,mp.bytes.length));System.arraycopy(liveValid,0,mp.valid,0,Math.min(liveValid.length,mp.valid.length));mp.pointers=memoryPointers;}
                        if(memoryList!=null&&memoryAdapter!=null&&mp!=null){
                            int first=memoryList.getFirstVisiblePosition();
                            for(int i=0;i<memoryList.getChildCount();i++){
                                long rowAddr=memoryAdapter.addressAt(first+i);
                                if((rowAddr&~511L)!=base)continue;
                                View row=memoryList.getChildAt(i);
                                if(row instanceof LinearLayout&&((LinearLayout)row).getChildCount()==2){
                                    int st=(int)(rowAddr-base);
                                    MemoryRowButton cell=(MemoryRowButton)((LinearLayout)row).getChildAt(1);
                                    int cur=(memoryBase==base&&memorySelected>=st&&memorySelected<st+16)?memorySelected:-1;
                                    cell.bind(mp.bytes,st,mp.valid,mp.pointers,mp.hits,memoryFormat,base,memoryDecimal,memoryAscii,signed,byteOrder,cur);
                                }
                            }
                        }
                        int width = LiveValue.WIDTHS[memoryKind];
                        String value = memorySelected + width <= memory.length ?
                                LiveValue.display(Arrays.copyOfRange(memory, memorySelected, memorySelected + width), memoryKind, base + memorySelected, signed,byteOrder) : "crosses page";
                        updateInformation();
                    } else {
                        HashMap<Long,byte[]> liveChanges=new HashMap<>();
                        for (int i = 0; i < addresses.length; i++) {
                            long found = -1;
                            for (long j = 0; j < fresh.size(); j++) {
                                if (addresses[i] == fresh.address(j) && kinds[i] == fresh.kind(j)) { found = j; break; }
                            }
                            if (viewTab == SEARCH) {
                                long at = indices.get(i); source.unavailable.set(at, found < 0);
                                if (found >= 0) liveChanges.put(at,fresh.padded(found,false));
                                // All aliases are applied before the grouped button is redrawn below.
                            } else {
                                LiveSavedList.Entry entry = entries.get(i);
                                if (!saved.entries.contains(entry)) continue;
                                entry.available = found >= 0;
                                if (found >= 0) entry.value = fresh.value(found); else entry.held = null;
                                Button button = liveButtons.get((long)(viewSavedPage * PAGE + i));
                                if(button instanceof ResultRowButton){((ResultRowButton)button).updateValues(new String[]{savedValue(entry)});((ResultRowButton)button).setName((entry.held==null?"":"Frozen · ")+entry.name);button.setContentDescription(savedLabel(entry));}
                            }
                        }
                        if(viewTab==SEARCH){source.setValues(liveChanges);updateGroupedRows();}
                    }
                });
            } catch (Exception error) {
                closeLiveReader();
                runOnUiThread(() -> {
                    if (request != generation || busy || !resumed || tab != viewTab) return;
                    liveFault = true;
                    setMessage("Live updates paused: " + error.getMessage() + " Use Refresh to retry.");
                });
            } finally { runOnUiThread(() -> liveQueued = false); }
        });
    };

    private final Runnable freezeTick = new Runnable() {
        @Override public void run() {
            if (isFinishing() || isDestroyed()) return;
            if (!busy && !freezeQueued) {
                final int request = generation;
                final ArrayList<LiveSavedList.Entry> due = new ArrayList<>();
                long now = android.os.SystemClock.elapsedRealtime();
                ArrayList<LiveSavedList.Entry> freezeEntries=new ArrayList<>(saved.entries);for(ArrayList<LiveSavedList.Entry> cheat:cheatHeld.values())freezeEntries.addAll(cheat);
                for (LiveSavedList.Entry entry : freezeEntries) {
                    if (entry.held != null && entry.nextCheck <= now) { due.add(entry); entry.nextCheck = now + entry.interval; }
                }
                if (!due.isEmpty()) {
                    freezeQueued = true;
                    worker.submit(() -> {
                        for (LiveSavedList.Entry entry : batchFreeze(due, request)) {
                            if (request != generation) break;
                            final byte[] held = entry.held;
                            if (held == null) continue;
                            try {
                                long targetAddr = resolveEntryAddress(entry, request);
                                byte[] desired=held;
                                if(entry.freezeMode!=0){
                                    byte[] current=execute("read",Long.toUnsignedString(targetAddr),Integer.toString(held.length),null,request);
                                    byte[] logicalCurrent=LiveValue.xor(LiveValue.toOrder(current,entry.byteOrder),entry.xorKey);
                                    byte[] logicalHeld=LiveValue.xor(LiveValue.toOrder(held,entry.byteOrder),entry.xorKey);
                                    byte[] logicalLow=entry.low==null?null:LiveValue.xor(LiveValue.toOrder(entry.low,entry.byteOrder),entry.xorKey);
                                    byte[] logicalHigh=entry.high==null?null:LiveValue.xor(LiveValue.toOrder(entry.high,entry.byteOrder),entry.xorKey);
                                    byte[] chosen=FreezeRules.desired(entry.freezeMode,logicalCurrent,logicalHeld,logicalLow,logicalHigh,entry.kind,targetAddr,entry.signed,LiveValue.LITTLE);
                                    if(Arrays.equals(chosen,logicalCurrent)){
                                        final byte[] observed=current;runOnUiThread(()->{if(entry.held==held){entry.value=observed.clone();if(entry.freezeMode==1||entry.freezeMode==2)entry.held=observed.clone();}});continue;
                                    }
                                    byte[] encoded=LiveValue.xor(chosen,entry.xorKey);desired=LiveValue.toOrder(encoded,entry.byteOrder);
                                }
                                if(entry.held!=held)continue;
                                final byte[] write=desired;
                                byte[] reply = execute("hold", Long.toUnsignedString(targetAddr), Integer.toString(write.length),
                                        out -> out.write(write), request);
                                if (!new String(reply, StandardCharsets.US_ASCII).trim().equals("OK")) throw new IOException("Freeze write was not confirmed.");
                                runOnUiThread(() -> { if (entry.held == held) { entry.value = write.clone(); entry.available = true; } });
                            } catch (Exception e) {
                                runOnUiThread(() -> { if (request == generation && entry.held == held) {
                                    entry.held = null;for(String id:new ArrayList<>(cheatHeld.keySet()))if(cheatHeld.get(id).contains(entry))stopCheat(id);setMessage("Freeze stopped. " + e.getMessage());if(tab==CHEATS)renderCheats();else renderSaved();
                                }});
                            }
                        }
                        runOnUiThread(() -> { freezeQueued = false; });
                    });
                }
            }
            handler.postDelayed(this, 500);
        }
    };
    private long resolveEntryAddress(LiveSavedList.Entry entry, int request) throws Exception {
        if (entry.pointerOffsets == null || entry.pointerOffsets.length == 0) return entry.address;
        if (entry.pointerOffsets.length > 64) throw new IOException("Pointer chain exceeds 64 offsets.");
        long ptr = entry.address;
        if (!entry.pointerBase.isEmpty()) {
            String base = entry.pointerBase.trim();
            int plus = base.indexOf('+');
            if (plus > 0) {
                String mod = base.substring(0, plus).trim();
                if (mod.length() >= 2 && mod.startsWith("\"") && mod.endsWith("\"")) mod = mod.substring(1, mod.length() - 1).trim();
                if (mod.isEmpty()) throw new IOException("Pointer base has an empty module name.");
                long off = Long.parseUnsignedLong(base.substring(plus + 1).trim().replaceFirst("(?i)^0x", ""), 16);
                MemoryView.Map map = memoryMap(request, false);
                long modBase = 0;boolean foundModule=false;
                if (map != null && map.regions != null) {
                    for (MemoryView.Region r : map.regions) {
                        if (r.name == null || r.name.isEmpty()) continue;
                        String mapped=r.name.trim();int slash=Math.max(mapped.lastIndexOf('/'),mapped.lastIndexOf('\\'));String file=mapped.substring(slash+1);
                        if (mapped.equalsIgnoreCase(mod) || mapped.endsWith("/"+mod) || file.equalsIgnoreCase(mod)) {
                            if(!foundModule||Long.compareUnsigned(r.start,modBase)<0)modBase=r.start;
                            foundModule=true;
                        }
                    }
                }
                if (!foundModule) throw new IOException("Pointer base module not found: " + mod);
                ptr = modBase + off;
                if(Long.compareUnsigned(ptr,modBase)<0)throw new IOException("Pointer module base plus offset wraps the address space.");
            } else {
                ptr = Long.parseUnsignedLong(base.replaceFirst("(?i)^0x", ""), 16);
            }
        }
        int width = entry.pointerWidth == 4 ? 4 : 8;
        java.nio.ByteOrder order = entry.byteOrder == LiveValue.BIG ? java.nio.ByteOrder.BIG_ENDIAN : java.nio.ByteOrder.LITTLE_ENDIAN;
        for (int i = 0; i < entry.pointerOffsets.length; i++) {
            byte[] raw = execute("read", Long.toUnsignedString(ptr), Integer.toString(width), null, request);
            if (raw.length != width) throw new IOException("Pointer dereference failed at 0x" + Long.toHexString(ptr));
            long deref = width == 4
                    ? (java.nio.ByteBuffer.wrap(raw).order(order).getInt() & 0xFFFFFFFFL)
                    : java.nio.ByteBuffer.wrap(raw).order(order).getLong();
            long offset=entry.pointerOffsets[i];long next=deref+offset;
            if((offset>=0&&Long.compareUnsigned(next,deref)<0)||(offset<0&&Long.compareUnsigned(next,deref)>0))throw new IOException("Pointer offset wraps the address space at chain level "+(i+1)+".");
            ptr = next;
        }
        entry.resolvedAddress = ptr;
        return ptr;
    }

    private void importCheatTableXml() {
        java.io.File staged=new java.io.File(getFilesDir(),"retroshark-ct-import.ct");
        if(!staged.isFile()){importStaged("retroshark-ct-import.ct");return;}
        task("Importing .CT table…",false,request->{if(staged.length()>32L*1024*1024)throw new IOException("CE table exceeds 32 MiB.");CheatTableXml.CtImport imported=CheatTableXml.parseForImport(new String(java.nio.file.Files.readAllBytes(staged.toPath()),StandardCharsets.UTF_8));
            ArrayList<LiveSavedList.Entry> entries=CheatTableXml.toSavedEntries(imported.entries);
            MemoryView.Map targetMap=null;
            for(LiveSavedList.Entry entry:entries){
                if(entry.pointerOffsets==null||entry.pointerOffsets.length==0)continue;
                if(targetMap==null)targetMap=memoryMap(request,false);
                if(targetMap==null)throw new IOException("Cannot determine the attached process pointer width.");
                entry.pointerWidth=targetMap.wide?8:4;
            }
            if(entries.isEmpty())throw new IOException("No supported numeric or module-rooted entries were found. "+(imported.skipped==0?"":"Skipped "+imported.skipped+" unsupported entries; first: "+imported.firstSkipped));int skipped=imported.skipped;String firstSkipped=imported.firstSkipped;
            return()->{staged.delete();String note=skipped==0?"":("\nSkipped "+skipped+" unsupported script, type or address entr"+(skipped==1?"y":"ies")+"; first: "+firstSkipped+".");new AlertDialog.Builder(this).setTitle("Import Cheat Engine Table").setMessage(entries.size()+" supported numeric entries. Absolute addresses and module+offset pointer entries are supported. Imported activation states are recorded as values; freezes do not start."+note).setNegativeButton("Cancel",null).setPositiveButton("Append",(d,w)->{int added=0;for(LiveSavedList.Entry e:entries){if(saved.entries.size()>=LiveSavedList.LIMIT)break;saved.entries.add(e);added++;}persistSaved();setMessage("Imported "+added+" .CT entries; freezes remain stopped.");showTab(SAVED);}).show();};});
    }

    private void exportCheatTableXml() {
        if (saved.entries.isEmpty()) { setMessage("Saved list is empty."); return; }
        task("Exporting .CT table…", false, request -> {
            String xml = CheatTableXml.toXml(saved.entries);
            java.io.File out = new java.io.File(getFilesDir(), "retroshark-export.ct");
            java.nio.file.Files.write(out.toPath(), xml.getBytes(StandardCharsets.UTF_8));
            return () -> {setMessage("Exporting "+saved.entries.size()+" CE entries…");exportStaged("retroshark-export.ct");};
        });
    }

    private boolean triggerSavedHotkey(int keyCode,int metaState) {
        if (keyCode == 0 || saved == null || saved.entries.isEmpty()) return false;
        boolean handled = false;
        for (LiveSavedList.Entry entry : saved.entries) {
            ArrayList<LiveSavedList.Hotkey> hotkeys=new ArrayList<>(entry.hotkeys);
            if(hotkeys.isEmpty()&&entry.hotkeyKeyCode>0)hotkeys.add(new LiveSavedList.Hotkey(entry.hotkeyKeyCode,entry.hotkeyAction,entry.hotkeyModifiers,entry.hotkeyValue));
            for(LiveSavedList.Hotkey hotkey:hotkeys){
                int requiredMeta=((hotkey.modifiers&1)!=0?android.view.KeyEvent.META_SHIFT_ON:0)|((hotkey.modifiers&2)!=0?android.view.KeyEvent.META_CTRL_ON:0)|((hotkey.modifiers&4)!=0?android.view.KeyEvent.META_ALT_ON:0);
                int actualMeta=android.view.KeyEvent.normalizeMetaState(metaState)&(android.view.KeyEvent.META_SHIFT_ON|android.view.KeyEvent.META_CTRL_ON|android.view.KeyEvent.META_ALT_ON);
                if (hotkey.keyCode != keyCode||actualMeta!=requiredMeta) continue;
                handled = true;
                if (hotkey.action == 0 || hotkey.action == 4 || hotkey.action == 5) {
                    int mode=hotkey.action==4?2:hotkey.action==5?1:entry.freezeMode;
                    if(entry.held==null){entry.freezeMode=mode;entry.held=entry.value.clone();}else{entry.held=null;entry.freezeMode=0;}
                    persistSaved();setMessage((entry.held != null ? "Froze " : "Unfroze ") + entry.name);
                } else if(hotkey.action==6||hotkey.action==7){
                    entry.freezeMode=0;entry.held=hotkey.action==6?entry.value.clone():null;persistSaved();setMessage((hotkey.action==6?"Activated ":"Deactivated ")+entry.name);
                } else if ((hotkey.action==1||hotkey.action==2||hotkey.action==3) && !hotkey.value.isEmpty()) {
                    final LiveSavedList.Entry target=entry;final int action=hotkey.action;final String hotkeyValue=hotkey.value;
                    task(action==1?"Setting hotkey value…":action==2?"Increasing hotkey value…":"Decreasing hotkey value…",false,request->{long at=resolveEntryAddress(target,request);byte[] current=execute("read",Long.toUnsignedString(at),Integer.toString(target.value.length),null,request);if(current.length!=target.value.length)throw new IOException("Incomplete hotkey value read.");byte[] next=action==1?LiveValue.encode(hotkeyValue,target.kind,at,target.byteOrder,target.xorKey):NumericFields.edited(hotkeyValue,action==2,current,target.kind,at,target.signed,target.byteOrder,target.xorKey);execute("patch",Long.toUnsignedString(at),Integer.toString(next.length),out->{out.write(current);out.write(next);},request);byte[] verify=execute("read",Long.toUnsignedString(at),Integer.toString(next.length),null,request);if(!Arrays.equals(next,verify))throw new IOException("Hotkey write verification failed.");return()->{target.value=next.clone();if(target.held!=null)target.held=next.clone();persistSaved();setMessage("Updated "+target.name+" = "+LiveValue.display(next,target.kind,at,target.signed,target.byteOrder,target.xorKey));};});
                }
            }
        }
        if (handled && tab == SAVED) renderSaved();
        return handled;
    }

    private void renameSaved() {
        if (selectedSaved < 0 || selectedSaved >= saved.entries.size()) return;
        LiveSavedList.Entry entry = saved.entries.get(selectedSaved);
        QueryInput.show(this, entry.name, true, bytes -> {
            String name = new String(bytes, StandardCharsets.UTF_8).trim();
            if (name.isEmpty() || name.length() > 64) { setMessage("Use a name of 1–64 characters."); return; }
            entry.name = name; persistSaved(); renderSaved();
        });
    }
    /** EF-07: value before the most recent confirmed RetroShark write, per address and type (GG "previous value"). */
    private final HashMap<Long,byte[]> previousValues=new HashMap<>();
    private static long revertKey(long address,int kind){return address*8+kind;}
    /** GG "Remove selected → Revert and remove": restore previous values where RetroShark wrote, then remove the items. */
    private void revertAndRemove(){
        final ArrayList<long[]> targets=new ArrayList<>();final ArrayList<Edit> templates=new ArrayList<>();
        if(tab==SAVED){for(LiveSavedList.Entry entry:selectedSaved()){byte[] previous=previousValues.get(revertKey(entry.address,entry.kind));if(previous!=null)templates.add(new Edit(entry.address,entry.kind,previous,previous,entry.byteOrder,entry.xorKey));}}
        else if(tab==SEARCH&&results!=null){ArrayList<Long> indices=selectedResults();if(indices==null||indices.isEmpty()){setMessage("Select values first.");return;}for(long i:indices){byte[] previous=previousValues.get(revertKey(results.address(i),results.kind(i)));if(previous!=null)templates.add(new Edit(results.address(i),results.kind(i),previous,previous,byteOrder,encrypted?xorKey:""));}}
        else return;
        final int currentTab=tab;
        Runnable remove=()->{if(currentTab==SAVED)removeSaved();else excludeSelected();};
        if(templates.isEmpty()){remove.run();setMessage("No RetroShark edits to revert; removed the selected items.");return;}
        task("Reading current values…",false,request->{ArrayList<Edit> edits=new ArrayList<>();for(Edit t:templates){byte[] current=execute("read",Long.toUnsignedString(t.address),Integer.toString(t.before.length),null,request);if(current.length!=t.before.length)throw new IOException("Incomplete current value.");if(!Arrays.equals(current,t.after))edits.add(new Edit(t.address,t.kind,current,t.after,t.byteOrder,t.xorKey));}
            return()->{if(edits.isEmpty()){remove.run();setMessage("Values already match their previous values; removed the selected items.");return;}applyEdits(edits,true,"Reverting "+edits.size()+" values…",()->{for(Edit e:edits)previousValues.remove(revertKey(e.address,e.kind));if(tab==currentTab)remove.run();});};});
    }
    private void removeChoice(){choices("Remove Selected",new String[]{"Remove","Revert and remove"},which->{if(which==0){if(tab==SAVED)removeSaved();else excludeSelected();}else revertAndRemove();});}
    /** SL-07: Normal-mode freezes are read and written 64 at a time (one helper call per write batch); failures fall back to the per-entry path. */
    private ArrayList<LiveSavedList.Entry> batchFreeze(ArrayList<LiveSavedList.Entry> due,int request){
        ArrayList<LiveSavedList.Entry> rest=new ArrayList<>(),normal=new ArrayList<>();
        for(LiveSavedList.Entry e:due)(e.freezeMode==0&&e.held!=null?normal:rest).add(e);
        if(normal.size()<4){rest.addAll(normal);return rest;}
        for(int at=0;at<normal.size();at+=64){
            List<LiveSavedList.Entry> chunk=normal.subList(at,Math.min(normal.size(),at+64));
            if(request!=generation){rest.addAll(chunk);continue;}
            try{
                LiveReader reader=freezeReader;if(reader==null){reader=new LiveReader(helper,pid,token);freezeReader=reader;}
                long[] addresses=new long[chunk.size()];byte[] kinds=new byte[chunk.size()];for(int i=0;i<chunk.size();i++){addresses[i]=chunk.get(i).address;kinds[i]=(byte)chunk.get(i).kind;}
                byte[][] current=reader.read(addresses,kinds);
                ArrayList<Edit> edits=new ArrayList<>();ArrayList<LiveSavedList.Entry> written=new ArrayList<>();ArrayList<byte[]> values=new ArrayList<>();
                for(int i=0;i<chunk.size();i++){LiveSavedList.Entry e=chunk.get(i);byte[] held=e.held;if(held==null)continue;if(current[i]==null){rest.add(e);continue;}byte[] now=Arrays.copyOf(current[i],held.length);written.add(e);values.add(held);if(!Arrays.equals(now,held))edits.add(new Edit(e.address,e.kind,now,held.clone()));}
                if(!edits.isEmpty()){byte[] reply=execute("sequencepatch","0","0",out->sendEdits(out,edits),request);if(!new String(reply,StandardCharsets.US_ASCII).trim().equals("OK"))throw new IOException("Freeze batch was not confirmed.");}
                runOnUiThread(()->{for(int i=0;i<written.size();i++){LiveSavedList.Entry e=written.get(i);if(e.held==values.get(i)){e.value=values.get(i).clone();e.available=true;}}});
            }catch(Exception batchFailed){LiveReader broken=freezeReader;freezeReader=null;if(broken!=null)broken.close();for(LiveSavedList.Entry e:chunk)if(!rest.contains(e))rest.add(e);}
        }
        return rest;
    }
    private void removeSaved() {
        int oldFocus=selectedSaved;ArrayList<LiveSavedList.Entry> remove = selectedSaved();
        for (LiveSavedList.Entry entry : remove) entry.held = null;
        saved.entries.removeAll(remove); selectedSaved = -1; checkedSaved.clear();
        savedPage = Math.min(savedPage, Math.max(0, (saved.entries.size() - 1) / PAGE));savedFocusAfterRender=Math.max(0,Math.min(Math.max(0,oldFocus),saved.entries.size()-1));
        persistSaved(); renderSaved();
    }
    private void restoreSaved() {
        ArrayList<Edit> edits = new ArrayList<>();
        for (LiveSavedList.Entry entry : selectedSaved()) edits.add(new Edit(entry.address, entry.kind, entry.value, entry.original,entry.byteOrder,entry.xorKey));
        applyEdits(edits, true, "Restoring saved originals…");
    }
    private void cycleInterval() {
        int[] intervals = {500, 1000, 2000, 5000};
        for (LiveSavedList.Entry entry : selectedSaved()) {
            int at = 0; while (at < intervals.length && intervals[at] != entry.interval) at++;
            entry.interval = intervals[(at + 1) % intervals.length];
        }
        if (persistSaved()) setMessage(selectedSaved().isEmpty() ? "Select a saved value." : "Interval " + selectedSaved().get(0).interval + " ms. Checks wait during scans and edits.");
    }
    private void retainResults(Results source,LongBitSet keep,String message){
        task("Updating search results…",false,request->{Results retained=source.subset(keep);return()->{if(results!=source){retained.discard();return;}setResults(retained);checked.clear();selected=retained.size()==0?-1:0;page=Math.min(page,Math.max(0,(groups().count-1)/PAGE));renderSearch();setMessage(message);checkpoint();};});
    }
    private void excludeSelected() {
        if (results == null) return;
        LongBitSet keep = new LongBitSet(); keep.set(0, results.size());
        if (checked.isEmpty() && selected >= 0) keep.clear(selected); else keep.andNot(checked);
        retainResults(results,keep,"Removed the selected candidates.");
    }
    private void clearActiveTab(){
        if(tab==SPEED){if(speedClient!=null&&speedClient.state().active)speedClient.set(1,speedClient.state().mask);return;}
        if(busy)return;
        if(tab==SEARCH){clearSearch();return;}
        if(tab==MEMORY){memoryBytes=null;memoryBase=0;memorySelected=0;memoryFocusPending=false;renderMemory();updateInformation();checkpoint();return;}
        if(tab==SAVED){if(saved.entries.isEmpty())return;showDialog(new AlertDialog.Builder(this).setTitle("Clear Saved List?").setMessage("Remove this process's saved entries and stop their freezes? Search results and memory are kept.").setNegativeButton("Cancel",null).setPositiveButton("Clear",(d,which)->{for(LiveSavedList.Entry entry:saved.entries)entry.held=null;saved.entries.clear();checkedSaved.clear();selectedSaved=-1;savedPage=0;persistSaved();renderSaved();checkpoint();}).create());return;}
        if(tab==CHEATS){for(String id:new ArrayList<>(cheatHeld.keySet()))stopCheat(id);cheatEntries.clear();cheatBankStatus="";cheatsCleared=true;renderCheats();updateInformation();setMessage("Cheat list cleared. Reload restores imported files.");return;}
        if(tab==ANALYSIS){analysisText="Analysis output cleared. Captured baseline and saved YARA-style rules are retained.";refreshAnalysisOutput();return;}
        setMessage("Nothing to clear in Settings.");
    }
    private void clearSearch() {
        queryText="";typeIndex=0;firstLimit=0;encrypted=false;xorKey="";lastScanMillis=0;partialSession=false;
        setResults(null); selected = -1; checked.clear(); page = 0; renderSearch(); updateButtons(); setMessage("Search cleared.");checkpoint();
    }
    private void history(){history(null);}
    private void history(EditText input){
        try{
            org.json.JSONArray entries=new org.json.JSONArray(getPreferences(MODE_PRIVATE).getString("history","[]"));
            String[] labels=new String[entries.length()];for(int i=0;i<labels.length;i++)labels[i]=entries.getString(i);
            AlertDialog d=new AlertDialog.Builder(this,android.R.style.Theme_Material_Dialog_Alert).setTitle("Input history")
                .setItems(labels,(dialog,index)->{if(input!=null){input.setText(labels[index]);input.requestFocus();input.selectAll();}else{queryText=labels[index];searchDialog();}})
                .setNeutralButton("Clear", (dialog,which)->getPreferences(MODE_PRIVATE).edit().remove("history").apply()).setNegativeButton("Close",null).create();
            showDialog(d);
        }catch(Exception e){setMessage("No input history.");}
    }
    private void addHistory(String value) {
        try {
            org.json.JSONArray old = new org.json.JSONArray(getPreferences(MODE_PRIVATE).getString("history", "[]"));
            org.json.JSONArray next = new org.json.JSONArray(); next.put(value);
            for (int i = 0; i < old.length() && next.length() < 32; i++) if (!value.equals(old.getString(i))) next.put(old.getString(i));
            getPreferences(MODE_PRIVATE).edit().putString("history", next.toString()).apply();
        } catch (Exception ignored) { }
    }
    private interface Choice { void select(int index); }
    private void choices(String title, String[] items, Choice action) {
        AlertDialog dialog = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(title).setItems(items, (d, i) -> action.select(i)).setNegativeButton("Close", null).create();
        showDialog(dialog);
    }
    private void filterAddresses() {
        if (results == null) { setMessage("Search first."); return; }
        LinearLayout form = column();
        EditText pattern = new EditText(this); pattern.setSingleLine(true); pattern.setTextColor(UiStyle.WHITE);
        pattern.setHintTextColor(0xffaaaaaa); pattern.setHint("Address pattern, e.g. 12?");
        EditText mask = new EditText(this); mask.setSingleLine(true); mask.setTextColor(UiStyle.WHITE);
        mask.setHintTextColor(0xffaaaaaa); mask.setHint("Mask, e.g. FF0 (blank uses all pattern bits)");
        UiToggleButton exclude = new UiToggleButton(this,"Include Matching Addresses","Exclude Matching Addresses",false);
        form.addView(pattern); form.addView(mask); form.addView(exclude);
        AlertDialog dialog = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("Filter addresses").setView(form).setNegativeButton("Cancel", null)
                .setPositiveButton("Filter", (d, which) -> {
                    try {
                        AddressFilter filter = new AddressFilter(pattern.getText().toString(), mask.getText().toString(), exclude.isChecked());
                        final Results source=results;
                        task("Filtering addresses…",false,request->{LongBitSet keep=new LongBitSet();for(long i=0;i<source.size();i++){if(i%4096==0&&request!=generation)throw new IOException("Canceled");if(filter.matches(source.address(i)))keep.set(i);}Results retained=source.subset(keep);return()->{setResults(retained);checked.clear();page=0;selected=retained.size()==0?-1:0;renderSearch();setMessage("Address filter retained "+retained.size()+" results.");checkpoint();};});
                    } catch (IllegalArgumentException e) { setMessage(e.getMessage()); }
                }).create();
        showDialog(dialog);
    }
    private String profileApp(){
        String pkg=getIntent().getStringExtra("package");
        String base=(pkg==null||pkg.isEmpty())?(baseAppName==null?appName:baseAppName):pkg;
        if(targetGame()!=null&&targetGame().found())return base+":"+targetGame().gameId;
        return base;
    }
    private EmulatorMemory.Bank optionalProfileBank(){try{return EmulatorTools.verifiedBank(this,pid,token);}catch(Exception unavailable){return null;}}
    private void createSaveProfile(){
        if(saved.entries.isEmpty()){setMessage("No saved values to include in a profile.");return;}
        String defaultName=targetGame()!=null&&targetGame().found()?targetGame().displayTitle():"Saved Values";
        if(defaultName.length()>64)defaultName=defaultName.substring(0,64);
        EditText name=field("Profile Name",defaultName);name.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(64)});LinearLayout form=column();form.addView(name);
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Create Save Profile",null)).setView(keyboardForm(form,name,new EditText[]{name})).setNegativeButton("Cancel",null).setPositiveButton("Create",null).create();showDialog(dialog);
        dialog.getButton(-1).setOnClickListener(v->{String label=name.getText().toString().trim();if(label.isEmpty()){name.setError("Enter a profile name.");return;}try{
            String gid=targetGame()!=null&&targetGame().found()?targetGame().gameId:"";
            String gtitle=targetGame()!=null&&targetGame().found()?targetGame().title:"";
            org.json.JSONObject snapshot=SavedProfiles.capture(label,profileApp(),pid,token,new ArrayList<>(saved.entries),optionalProfileBank(),gid,gtitle);
            dialog.dismiss();task("Saving profile...",false,request->{SavedProfiles.save(this,snapshot);return ()->setMessage("Save profile created: "+label);});}catch(Exception e){name.setError(e.getMessage());}});modalKeys(dialog,()->dialog.getButton(-1).performClick());name.selectAll();modalKeyboard.focusKey("1");
    }
    private void chooseSaveProfile(boolean convert){task("Loading save profiles...",false,request->{ArrayList<SavedProfiles.Ref> profiles=SavedProfiles.list(this);
        String targetApp=profileApp();String gid=targetGame()!=null&&targetGame().found()?targetGame().gameId:"";
        ArrayList<SavedProfiles.Ref> matched=new ArrayList<>(),rest=new ArrayList<>();
        for(SavedProfiles.Ref ref:profiles){
            boolean hit=false;
            try{SavedProfiles.Meta meta=SavedProfiles.meta(this,ref);hit=targetApp.equals(meta.pkg)||(!gid.isEmpty()&&gid.equals(meta.gameId));}catch(Exception ignored){}
            if(hit)matched.add(ref);else rest.add(ref);
        }
        ArrayList<SavedProfiles.Ref> ordered=new ArrayList<>(matched.size()+rest.size());ordered.addAll(matched);ordered.addAll(rest);
        return ()->{if(ordered.isEmpty()){setMessage("No save profiles in the selected directory.");return;}String[] names=new String[ordered.size()];for(int i=0;i<names.length;i++)names[i]=(i<matched.size()?"[Match] ":"")+ordered.get(i).name;choices(convert?"Convert Profile to Cheat File":"Load Save Profile",names,which->readSaveProfile(ordered.get(which),convert));};});}
    private void readSaveProfile(SavedProfiles.Ref ref,boolean convert){task("Reading save profile...",false,request->{org.json.JSONObject profile=SavedProfiles.read(this,ref);EmulatorMemory.Bank bank=optionalProfileBank();ArrayList<LiveSavedList.Entry> entries=SavedProfiles.decode(profile,profileApp(),pid,token,bank);
        if(convert){if(bank==null)throw new IOException("Validate a guest RAM bank before converting a profile.");StringBuilder text=new StringBuilder();for(LiveSavedList.Entry entry:entries){if(!entry.xorKey.isEmpty())throw new IOException("Encrypted values cannot be exported as direct console writes.");text.append(EmulatorMemory.format(bank,entry.address,entry.value));}String output=text.toString();if(output.isEmpty())throw new IOException("Profile has no values to convert.");return ()->showDialog(new AlertDialog.Builder(this).setTitle("Convert Profile to Cheat File").setMessage(output).setNegativeButton("Cancel",null).setPositiveButton("Export",(d,w)->{try{java.nio.file.Files.write(new File(getFilesDir(),"retroshark-generated-cheat.txt").toPath(),output.getBytes(StandardCharsets.UTF_8));setMessage("Profile cheat staged. Choose where to save it.");localAction("exportGenerated");}catch(Exception e){setMessage(e.getMessage());}}).create());}
        return ()->showDialog(new AlertDialog.Builder(this).setTitle("Load Save Profile").setMessage("Replace the saved list with "+entries.size()+" values from "+profile.optString("name",ref.name)+"? Existing freezes stop. Loading does not write memory or enable freezes.").setNegativeButton("Cancel",null).setPositiveButton("Load",(d,w)->{for(LiveSavedList.Entry old:saved.entries)old.held=null;saved.entries.clear();saved.entries.addAll(entries);checkedSaved.clear();selectedSaved=-1;savedPage=0;persistSaved();renderSaved();checkpoint();setMessage("Profile loaded; freezes remain off.");liveFault=false;refreshSaved();}).create());
    });}
    private void convertSavedToCheat(){
        ArrayList<LiveSavedList.Entry> chosen=selectedSaved();if(chosen.isEmpty()){setMessage("Select one or more saved values first.");return;}if(chosen.size()>128){setMessage("Choose up to128 saved values.");return;}
        try{EmulatorMemory.Bank bank=EmulatorTools.verifiedBank(this,pid,token);StringBuilder code=new StringBuilder();for(LiveSavedList.Entry entry:chosen){if(!entry.available)throw new IllegalArgumentException("A selected saved value is unavailable. Refresh it first.");if(entry.xorKey!=null&&!entry.xorKey.isEmpty())throw new IllegalArgumentException("Encrypted saved values must be decoded before making a console cheat.");code.append(EmulatorMemory.format(bank,entry.address,entry.value));}String output=code.toString();AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Convert Saved Values to Cheat").setMessage(output).setNegativeButton("Close",null).setPositiveButton("Export",(d,w)->{try{java.nio.file.Files.write(new File(getFilesDir(),"retroshark-generated-cheat.txt").toPath(),output.getBytes(StandardCharsets.UTF_8));setMessage("Cheat staged. Choose where to save it.");localAction("exportGenerated");}catch(Exception e){setMessage(e.getMessage());}}).create();showDialog(dialog);}catch(Exception e){showDialog(new AlertDialog.Builder(this).setTitle("Cannot Convert Saved Values").setMessage(e.getMessage()).setPositiveButton("Close",null).create());}
    }
    private void generateCheat(){
        if(tab==MEMORY){withMemoryValue(bytes->EmulatorTools.export(this,pid,token,memoryBase+memorySelected,bytes));return;}
        if(results!=null&&selected>=0)EmulatorTools.export(this,pid,token,results.address(selected),results.value(selected));
        else setMessage("Select a live value first.");
    }
    private void createSignature(){
        long at=tab==MEMORY?memoryBase+memorySelected:results!=null&&selected>=0?results.address(selected):-1;
        if(at<0){setMessage("Select a live address first.");return;}
        task("Reading AoB signature…",false,request->{
            byte[] bytes=execute("read",Long.toUnsignedString(at),"16",null,request);
            StringBuilder pattern=new StringBuilder();for(byte b:bytes){if(pattern.length()>0)pattern.append(' ');pattern.append(String.format(Locale.ROOT,"%02X",b&255));}
            return()->{queryText=pattern.toString();typeIndex=8;encrypted=false;firstLimit=0;tab=SEARCH;buildContent();searchDialog();};
        });
    }
    private void memoryAsResult() {
        if(memoryBytes==null){setMessage("Read a memory address first.");return;}
        memoryAsResult(memoryBase+memorySelected,memoryKind);
    }
    private void memoryAsResult(final long at,final int kind){
        Runnable open=()->task("Reading selected value…",false,request->{
            int required=LiveValue.WIDTHS[kind];byte[] read=null;
            for(int width=8;width>=required;width/=2){
                try{byte[] candidate=execute("read",Long.toUnsignedString(at),Integer.toString(width),null,request);
                    if(candidate.length==width){read=candidate;break;}
                }catch(IOException error){if(width==required)throw error;}
            }
            if(read==null)throw new IOException("Incomplete selected value.");
            final byte[] bytes=read;final MemorySearchValue value=new MemorySearchValue(at,kind,bytes);
            return()->{
                setResults(new Results(value.addresses,value.kinds,value.values,bytes.length,0));
                checked.clear();selected=0;page=0;lastScanMillis=0;partialSession=false;
                encrypted=false;xorKey="";comparison=0;firstLimit=0;searchFrom=searchTo=0;
                queryText=LiveValue.display(Arrays.copyOf(bytes,required),kind,at,signed,byteOrder);typeIndex=0;
                tab=SEARCH;buildContent();checkpoint();setMessage("Opened memory value as a search result.");
            };
        });
        if(results!=null&&results.size()>0)showDialog(new AlertDialog.Builder(this).setTitle("Open as Search Result")
            .setMessage("Replace the current search results with this address and its readable integer types? Wider types include neighboring bytes. Saved values are kept.")
            .setNegativeButton("Cancel",null).setPositiveButton("Open",(dialog,which)->open.run()).create());
        else open.run();
    }
    private void copyAddress() {
        Long at = tab == MEMORY ? memoryBase + memorySelected : tab == SAVED && selectedSaved >= 0 ?
                saved.entries.get(selectedSaved).address : results != null && selected >= 0 ? results.address(selected) : null;
        if (at == null) return;
        getSystemService(android.content.ClipboardManager.class).setPrimaryClip(android.content.ClipData.newPlainText("Memory address", address(at)));
        setMessage("Address copied.");
    }
    private void menu() {
        if (tab == SEARCH) {
            String[] labels = {"Edit selected", "Save selected", "Freeze selected", "Open address in memory editor", "Refresh values",
                    "Select page", "Select all", "Remove selected…", "Clear search", "Revert last edit", "Input history", "Search statistics", "Filter addresses", "Copy address", "New Search", "Next scan"};
            Runnable[] actions = {this::editSelection, this::saveSelection, this::freezeSelection, this::gotoSelected, this::refresh,
                    () -> { if (results != null) { AddressGroups g=groups();for(long group=page*PAGE;group<Math.min(g.count,(page+1)*PAGE);group++)for(int j=0;j<g.size(group);j++)checked.set(g.member(group,j)); renderSearch(); } },
                    () -> { if (results != null) { checked.set(0, results.size()); renderSearch(); } },
                    this::removeChoice, this::clearSearch, this::revertLast, this::history, this::statistics, this::filterAddresses, this::copyAddress, () -> scan(false), () -> scan(true)};
            choices("Search actions", labels, index -> actions[index].run());
        } else if (tab == SAVED) {
            String[] labels = {"Edit selected", "Freeze / unfreeze", "Rename", "Open address in memory editor", "Refresh values",
                    "Restore originals", "Remove selected…", "Change freeze interval", "Revert last edit", "Dropdown / Hotkey"};
            Runnable[] actions = {this::editSelection, this::freezeSelection, this::renameSaved, this::gotoSelected, this::refresh,
                    this::restoreSaved, this::removeChoice, this::cycleInterval, this::revertLast, this::configureSavedExtras};
            choices("Saved-list actions", labels, index -> actions[index].run());
        } else {
            choices("Memory actions", new String[]{"Edit value", "Save value", "Go to address", "Refresh", "Revert last edit", "Open as Search Result", "Copy address", "Change read type", "Follow 32-bit Pointer", "Follow 64-bit Pointer", "Copy Memory Page", "Dump Memory Range", "Assemble Instruction"},
                    index -> new Runnable[]{this::editMemory, this::saveMemory, this::jumpMemory, this::refresh, this::revertLast, this::memoryAsResult, this::copyAddress, () -> { memoryKind = (memoryKind + 1) % LiveValue.WIDTHS.length; buildContent(); }, () -> followPointer(4), () -> followPointer(8), this::copyMemoryPage, this::dumpMemoryRange, this::assembleAtMemory}[index].run());
        }
    }
    private void configureSavedExtras() {
        if (selectedSaved < 0 || selectedSaved >= saved.entries.size()) {
            setMessage("Select a saved entry first.");
            return;
        }
        final LiveSavedList.Entry entry = saved.entries.get(selectedSaved);
        LinearLayout form = column();
        EditText dd = field("Dropdown presets (value:label; use label:value if DescriptionOnly)", entry.dropdownSpec);
        CheckBox readOnly=new CheckBox(this);readOnly.setText("Disallow manual value editing (ReadOnly)");readOnly.setChecked(entry.dropdownReadOnly);
        CheckBox descriptionOnly=new CheckBox(this);descriptionOnly.setText("Dropdown lines use description:value");descriptionOnly.setChecked(entry.dropdownDescriptionOnly);
        CheckBox displayItem=new CheckBox(this);displayItem.setText("Show selected dropdown item as value");displayItem.setChecked(entry.displayValueAsItem);
        EditText hk = field("Hotkey KeyCode (0=none, e.g. 99=X, 100=Y)", Integer.toString(entry.hotkeyKeyCode));
        EditText modifiers=field("Modifiers (Shift=1 Ctrl=2 Alt=4; combine values)",Integer.toString(entry.hotkeyModifiers));
        Spinner action=spinner(new String[]{"Toggle freeze","Set value","Increase value","Decrease value","Toggle allow increase","Toggle allow decrease","Activate","Deactivate"},Math.max(0,Math.min(7,entry.hotkeyAction)));
        EditText hv = field("Hotkey value / increment amount", entry.hotkeyValue);
        Button captureHotkey=button("Capture keyboard shortcut",()->captureSavedHotkey(hk,modifiers));
        form.addView(dd, new LinearLayout.LayoutParams(-1, dp(44)));
        form.addView(readOnly,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(descriptionOnly,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(displayItem,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(action, new LinearLayout.LayoutParams(-1, dp(44)));
        form.addView(hk, new LinearLayout.LayoutParams(-1, dp(44)));
        form.addView(modifiers,new LinearLayout.LayoutParams(-1,dp(44)));
        form.addView(captureHotkey,new LinearLayout.LayoutParams(-1,dp(42)));
        form.addView(hv, new LinearLayout.LayoutParams(-1, dp(44)));
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Dropdown & Hotkey — " + entry.name).setView(form).setNegativeButton("Cancel", null).setPositiveButton("Save", null).create();
        showDialog(dialog);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            entry.dropdownSpec = dd.getText().toString().trim();
            entry.dropdownReadOnly=readOnly.isChecked();entry.dropdownDescriptionOnly=descriptionOnly.isChecked();entry.displayValueAsItem=displayItem.isChecked();
            try { entry.hotkeyKeyCode = Math.max(0, Integer.parseInt(hk.getText().toString().trim())); } catch (Exception ignored) { entry.hotkeyKeyCode = 0; }
            try{entry.hotkeyModifiers=Integer.parseInt(modifiers.getText().toString().trim())&7;}catch(Exception ignored){entry.hotkeyModifiers=0;}
            entry.hotkeyValue = hv.getText().toString().trim();
            entry.hotkeyAction = action.getSelectedItemPosition();
            LiveSavedList.Hotkey editedHotkey=entry.hotkeyKeyCode>0?new LiveSavedList.Hotkey(entry.hotkeyKeyCode,entry.hotkeyAction,entry.hotkeyModifiers,entry.hotkeyValue):null;
            if(entry.hotkeys.isEmpty()){if(editedHotkey!=null)entry.hotkeys.add(editedHotkey);}else if(editedHotkey==null)entry.hotkeys.remove(0);else entry.hotkeys.set(0,editedHotkey);
            if(!entry.hotkeys.isEmpty()){LiveSavedList.Hotkey firstHotkey=entry.hotkeys.get(0);entry.hotkeyKeyCode=firstHotkey.keyCode;entry.hotkeyAction=firstHotkey.action;entry.hotkeyModifiers=firstHotkey.modifiers;entry.hotkeyValue=firstHotkey.value;}
            persistSaved();
            dialog.dismiss();
            setMessage("Updated dropdown & hotkey for " + entry.name);
        });
    }

    private void captureSavedHotkey(EditText keyField,EditText modifierField){
        AlertDialog capture=new AlertDialog.Builder(this).setTitle("Capture Cheat Engine Hotkey").setMessage("Press one supported keyboard key, optionally with Shift, Ctrl, or Alt. The key and modifier chord will be filled into the saved entry.").setNegativeButton("Cancel",null).create();
        showDialog(capture);capture.setOnKeyListener((dialog,code,event)->{
            if(event.getAction()!=android.view.KeyEvent.ACTION_DOWN||event.getRepeatCount()!=0)return true;
            if(code==android.view.KeyEvent.KEYCODE_SHIFT_LEFT||code==android.view.KeyEvent.KEYCODE_SHIFT_RIGHT||code==android.view.KeyEvent.KEYCODE_CTRL_LEFT||code==android.view.KeyEvent.KEYCODE_CTRL_RIGHT||code==android.view.KeyEvent.KEYCODE_ALT_LEFT||code==android.view.KeyEvent.KEYCODE_ALT_RIGHT)return true;
            int virtual=CheatTableXml.virtualKey(code);if(virtual==0){setMessage("That key cannot be exported as a Cheat Engine virtual key.");return true;}
            int meta=android.view.KeyEvent.normalizeMetaState(event.getMetaState()),mask=0;if((meta&android.view.KeyEvent.META_SHIFT_ON)!=0)mask|=1;if((meta&android.view.KeyEvent.META_CTRL_ON)!=0)mask|=2;if((meta&android.view.KeyEvent.META_ALT_ON)!=0)mask|=4;
            keyField.setText(Integer.toString(code));modifierField.setText(Integer.toString(mask));capture.dismiss();return true;
        });
    }

    private void assembleAtMemory() {
        final long addr = memoryBase + memorySelected;
        int defaultArch = MemoryView.code(memoryFormat) ? MemoryView.FORMAT_ARCH[memoryFormat] : 0;
        choices("Assemble Architecture", new String[]{"ARM64", "ARM32", "Thumb", "x86", "x86-64"}, arch -> {
            LinearLayout form = column();
            EditText input = field("Instruction (e.g. nop, ret, mov w0, #1, b 0x...)", "nop");
            form.addView(input, new LinearLayout.LayoutParams(-1, dp(44)));
            AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Assemble @ " + address(addr)).setView(form).setNegativeButton("Cancel", null).setPositiveButton("Patch", null).create();
            showDialog(dialog);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                String text = input.getText().toString().trim();
                byte[] patched = assembleLiveInstruction(arch, addr, text);
                if (patched == null || patched.length == 0) {
                    Toast.makeText(this, "Could not assemble instruction.", Toast.LENGTH_LONG).show();
                    return;
                }
                dialog.dismiss();
                task("Patching assembled bytes…", false, request -> {
                    byte[] reply = execute("hold", Long.toUnsignedString(addr), Integer.toString(patched.length), out -> out.write(patched), request);
                    if (!new String(reply, StandardCharsets.US_ASCII).trim().equals("OK")) throw new IOException("Write was not confirmed.");
                    return () -> {
                        setMessage("Assembled " + patched.length + " byte(s) at " + address(addr));
                        readMemory(memoryBase);
                    };
                });
            });
        });
    }

    private void followPointer(int width){
        if(memoryBytes==null)return;final long source=memoryBase+memorySelected;final int order=byteOrder;
        task("Reading pointer...",false,request->{byte[] raw=execute("read",Long.toUnsignedString(source),Integer.toString(width),null,request);if(raw.length!=width)throw new IOException("Incomplete pointer read.");long target=0;for(int i=0;i<width;i++)target|=(long)(raw[LiveValue.hostIndex(order,width,i)]&255)<<(8*i);if(width==8&&(target>>>56)!=0&&Long.compareUnsigned(target&0x00ffffffffffffffL,1L<<48)<0)target&=0x00ffffffffffffffL;if(target<0)throw new IOException("Pointer is outside supported host address space.");final long at=target;execute("read",Long.toUnsignedString(at),"1",null,request);return()->{rememberAddress(source);readMemory(at);};});
    }
    private void copyMemoryPage(){
        if(memoryBytes==null)return;StringBuilder out=new StringBuilder();if(MemoryView.code(memoryFormat)&&memoryCode!=null){for(MemoryView.Instruction insn:memoryCode)out.append(address(insn.address)).append("  ").append(insn.bytes.isEmpty()?"??":insn.bytes).append("  ").append(insn.text).append('\n');}else for(int i=0;i<memoryBytes.length;i+=16)out.append(MemoryView.rowText(memoryBytes,memoryValid,i,memoryBase,MemoryView.code(memoryFormat)?MemoryView.BYTES:memoryFormat,memoryDecimal,memoryAscii,signed,byteOrder)).append('\n');
        ((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("RetroShark Memory",out.toString()));setMessage("Memory page copied.");
    }
    private void dumpMemoryRange(){
        LinearLayout form=column();EditText start=field("Start address (hex)",Long.toHexString(memoryBase+memorySelected));EditText length=field("Length in bytes (up to 16777216)","512");form.addView(start);form.addView(length);
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Dump Memory Range",null)).setView(keyboardForm(form,start,new EditText[]{start,length})).setNegativeButton("Cancel",null).setPositiveButton("Stage Dump",null).create();showDialog(dialog);
        Runnable submit=()->{try{long base=Long.parseUnsignedLong(start.getText().toString().trim().replaceFirst("(?i)^0x",""),16);int size=Integer.parseInt(length.getText().toString().trim());if(base<0||size<1||size>16*1024*1024||base>Long.MAX_VALUE-size)throw new IllegalArgumentException("Choose a valid address and 1 to 16777216 bytes.");dialog.dismiss();task("Reading memory dump...",false,request->{byte[] raw=execute("read",Long.toUnsignedString(base),Integer.toString(size),null,request);if(raw.length!=size)throw new IOException("Incomplete dump; existing export retained.");File temp=new File(getFilesDir(),"live-memory-dump.tmp");java.nio.file.Files.write(temp.toPath(),raw);java.nio.file.Files.move(temp.toPath(),new File(getFilesDir(),"live-memory-dump.bin").toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);return()->{setMessage("Memory dump staged. Choose where to save it. Live memory can change during capture.");localAction("exportDump");};});}catch(Exception e){Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show();}};
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->submit.run());modalKeys(dialog,submit);
    }
    private void rowMenu() {
        // Holding a row opens the actions for it only when nothing is checked; existing checkmarks are kept,
        // so "Edit selected" still edits every checked value.
        if (tab == SEARCH) {
            if (checked.isEmpty() && selected >= 0) checked.set(selected);
        } else if (tab == SAVED) { if (checkedSaved.isEmpty() && selectedSaved >= 0) checkedSaved.set(selectedSaved); }
        if (tab == SEARCH) renderSearch(); else if (tab == SAVED) renderSaved();
        menu();
    }
    /** SD-08: search/session statistics; per-type counts are computed off the UI thread for large result sets. */
    private void statistics() {
        final Results source=results;
        task("Counting results…",false,request->{long[] counts=new long[7];long addresses=0,last=-1;if(source!=null)for(long i=0;i<source.size();i++){int k=source.kind(i);if(k>=0&&k<7)counts[k]++;long a=source.address(i);if(i==0||a!=last){addresses++;last=a;}if((i&65535)==0&&request!=generation)throw new IOException("Canceled.");}
            final long distinct=addresses;return()->{int frozen=0;for(LiveSavedList.Entry e:saved.entries)if(e.held!=null)frozen++;
                StringBuilder out=new StringBuilder();out.append("Process: ").append(appName).append(" · PID ").append(pid).append('\n');
                if(source==null)out.append("Found: no completed search\n");else{out.append("Found: ").append(Diagnostics.grouped(Long.toString(source.size()))).append(" typed results at ").append(Diagnostics.grouped(Long.toString(distinct))).append(" addresses\n");out.append("By type: ").append(Diagnostics.typeBreakdown(counts)).append('\n');out.append("Selected: ").append(Diagnostics.grouped(Long.toString(checked.cardinality()))).append('\n');out.append("Memory read: ").append(Diagnostics.grouped(Long.toString(source.read/1024))).append(" KiB · unreadable/unmapped: ").append(Diagnostics.grouped(Long.toString(source.skipped))).append(" bytes\n");if(lastScanMillis>0)out.append(String.format(Locale.ROOT,"Last search: %.2f s\n",lastScanMillis/1000.0));out.append("Query: ").append(completedQuery.isEmpty()?"—":completedQuery).append('\n');}
                out.append("Scope: ").append(regionMask==0?"preset game data":MemoryRegions.labels(regionMask)).append(aligned?" · aligned":" · every byte").append(" · skipped areas: ").append(SKIP_MEMORY[searchSkip]).append(source!=null&&source.pages!=null?"\nPages: "+Diagnostics.grouped(Long.toString(source.pages[3]))+" searched · "+Diagnostics.grouped(Long.toString(source.pages[0]+source.pages[1]))+" empty ("+Diagnostics.grouped(Long.toString(source.pages[1]))+" zero-page) · "+Diagnostics.grouped(Long.toString(source.pages[2]))+" zygote · "+Diagnostics.grouped(Long.toString(source.pages[0]+source.pages[1]+source.pages[2]+source.pages[3]))+" in scope":"").append(byteOrder!=LiveValue.LITTLE?" · "+LiveValue.ORDER_NAMES[byteOrder].toLowerCase(java.util.Locale.ROOT):"").append(encrypted?" · encrypted":"").append('\n');
                out.append("Saved: ").append(saved.entries.size()).append(" · frozen: ").append(frozen).append(" · cheats active: ").append(cheatHeld.size()).append('\n');out.append("Paused: ").append(paused?"yes":"no");
                showDialog(new AlertDialog.Builder(this).setTitle("Search Statistics").setMessage(out.toString()).setPositiveButton("Close",null).create());};});
    }
    // ---- SR-07 time jump / SR-08 unrandomizer (native agent v5 through the speed controller) ----
    /** GG time format: seconds, or colon-separated [days:]hours:minutes:seconds; fractions allowed. */
    static double parseJump(String text){return Diagnostics.parseJump(text);}
    private void timeJump(String text,java.util.function.Consumer<String> done){double seconds;try{seconds=parseJump(text);}catch(RuntimeException e){done.accept(e.getMessage());return;}try{speedClient().jump(seconds,done);}catch(IOException e){done.accept(e.getMessage());}}
    private void unrandomize(Object q,Object qStep,Object d,Object dStep,java.util.function.Consumer<String> done){
        try{int mask=0;long qv=0,qs=0;double dv=0,ds=0;
            if(q!=null&&q!=org.json.JSONObject.NULL){mask|=1;qv=new java.math.BigDecimal(q.toString()).longValueExact();qs=qStep==null||qStep==org.json.JSONObject.NULL?0:new java.math.BigDecimal(qStep.toString()).longValueExact();}
            if(d!=null&&d!=org.json.JSONObject.NULL){mask|=2;dv=Double.parseDouble(d.toString());ds=dStep==null||dStep==org.json.JSONObject.NULL?0:Double.parseDouble(dStep.toString());if(!Double.isFinite(dv)||!Double.isFinite(ds))throw new IllegalArgumentException("Double values must be finite.");}
            speedClient().randomize(mask,qv,qs,dv,ds,done);
        }catch(Exception e){done.accept(e.getMessage()==null?"Invalid unrandomizer values.":e.getMessage());}
    }
    private void timeJumpDialog(){
        LinearLayout form=column();EditText input=field("Seconds, or d:h:m:s (e.g. 1:30:00)","3600");form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));TextView note=text("Moves the game's native timers forward. Negative jumps can hang the game or lose data. Games that use server time are unaffected.",12);note.setMaxLines(4);form.addView(note);
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Time Jump",null)).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Jump",null).create();showDialog(dialog);
        Runnable submit=()->{String text=input.getText().toString();Runnable go=()->{dialog.dismiss();setMessage("Jumping…");timeJump(text,error->setMessage(error==null?"Jumped "+text.trim()+" ("+String.format(Locale.ROOT,"%.0f s total offset",speedClient==null?0:speedClient.state().offsetNanos/1e9)+").":"Time jump failed: "+error));};
            try{if(parseJump(text)<0){showDialog(new AlertDialog.Builder(this).setTitle("Jump backward?").setMessage("Time should only increase. A negative jump can hang the game or lose data.").setNegativeButton("Cancel",null).setPositiveButton("Jump Anyway",(d,w)->go.run()).create());return;}}catch(RuntimeException e){setMessage(e.getMessage());return;}go.run();};
        dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.requestFocus();input.selectAll();
    }
    private void unrandomizerDialog(){
        LinearLayout form=column();UiToggleButton useQ=check("Integer functions (rand, random, lrand48, mrand48, arc4random)");EditText q=field("Qword value","0"),qs=field("Qword step (0 = fixed)","0");UiToggleButton useD=check("drand48 (Double, usually 0 to 1)");EditText d=field("Double value","0"),ds=field("Double step","0");
        useQ.setChecked(true);form.addView(useQ);form.addView(q,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(qs,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(useD);form.addView(d,new LinearLayout.LayoutParams(-1,dp(44)));form.addView(ds,new LinearLayout.LayoutParams(-1,dp(44)));
        TextView note=text("Replaces libc random functions imported by the game's own native libraries. Engines with their own generators (Unity, C++ <random>, Java) are not affected. Stays on while RetroShark keeps the speed session alive.",11);note.setMaxLines(5);form.addView(note);
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Unrandomizer",null)).setView(keyboardForm(form,q,new EditText[]{q,qs,d,ds})).setNeutralButton("Turn Off",null).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);
        Runnable submit=()->{dialog.dismiss();unrandomize(useQ.isChecked()?q.getText().toString().trim():null,qs.getText().toString().trim(),useD.isChecked()?d.getText().toString().trim():null,ds.getText().toString().trim(),error->setMessage(error==null?"Unrandomizer on.":"Unrandomizer failed: "+error));};
        dialog.getButton(-1).setOnClickListener(v->submit.run());dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v->{dialog.dismiss();unrandomize(null,null,null,null,error->setMessage(error==null?"Unrandomizer off; real random functions restored.":"Unrandomizer: "+error));});modalKeys(dialog,submit);
    }
    // ---- SR-01..SR-04: live GameGuardian Lua scripts ----
    /** Runs in the root helper ("luarun"); this side answers UI, saved-list, visibility and speed requests. */
    private boolean speedSystemScope;
    private volatile Process scriptProcess;private volatile boolean uiButtonShown,uiButtonClicked;private String scriptName="";
    private final LinkedHashMap<String,ScriptModelessForm> scriptModelessForms=new LinkedHashMap<>();
    private static final class ScriptModelessForm { final String id; final AlertDialog dialog; final ArrayList<View> fields; final ArrayList<Integer> buttons=new ArrayList<>(); boolean closed,suppressClose; ScriptModelessForm(String id,AlertDialog dialog,ArrayList<View> fields){this.id=id;this.dialog=dialog;this.fields=fields;} }
    static final String SCRIPT_STAGED="script-run.lua";
    private File scriptDir(){File d=new File(getFilesDir(),"scripts");d.mkdirs();return d;}
    private void scriptMenu(){
        if(scriptProcess!=null){choices("Script Running · "+scriptName,new String[]{"Stop Script"},w->stopScript("Script stopped."));return;}
        File staged=new File(getFilesDir(),SCRIPT_STAGED);File[] recent=scriptDir().listFiles((d,n)->n.endsWith(".lua"));ArrayList<File> files=new ArrayList<>();if(recent!=null){files.addAll(Arrays.asList(recent));files.sort((a,b)->Long.compare(b.lastModified(),a.lastModified()));}
        if(staged.isFile()){String name=getSharedPreferences("scripts",0).getString("staged","script.lua").replaceAll("[^A-Za-z0-9._ -]","_");File keep=new File(scriptDir(),name.endsWith(".lua")?name:name+".lua");try{java.nio.file.Files.move(staged.toPath(),keep.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);keep.setLastModified(System.currentTimeMillis());files.remove(keep);files.add(0,keep);}catch(IOException e){setMessage(e.getMessage());}}
        while(files.size()>12)files.remove(files.size()-1).delete();
        String[] items=new String[files.size()+1];items[0]="Choose Script File…";for(int i=0;i<files.size();i++)items[i+1]="Run "+files.get(i).getName();
        choices("Execute Script",items,which->{if(which==0){importStaged(SCRIPT_STAGED);return;}runScript(files.get(which-1));});
    }
    private void runScript(File file){
        if(scriptProcess!=null||busy){setMessage("A script or task is already running.");return;}
        final byte[] source,name;try{if(file.length()>8*1024*1024)throw new IOException("Script exceeds 8 MiB.");source=java.nio.file.Files.readAllBytes(file.toPath());name=file.getName().getBytes(StandardCharsets.UTF_8);file.setLastModified(System.currentTimeMillis());}catch(IOException e){setMessage(e.getMessage());return;}
        scriptName=file.getName();uiButtonShown=uiButtonClicked=false;final StringBuilder printed=new StringBuilder();
        final Process process;try{process=RootBridge.helper(helper,"luarun",pid,token,"0","0",Integer.toString(skipMemory()));}catch(IOException e){setMessage(e.getMessage());return;}
        scriptProcess=process;setMessage("Running "+scriptName+" · long-press the floating icon to stop.");
        Thread errors=new Thread(()->{try(InputStream e=process.getErrorStream()){ByteArrayOutputStream b=new ByteArrayOutputStream();copy(e,b,8192);String text=b.toString("UTF-8").trim();if(!text.isEmpty())synchronized(printed){printed.append(text).append('\n');}}catch(IOException ignored){}},"RetroShark-script-stderr");errors.setDaemon(true);errors.start();
        final Results seed=results;
        Thread runner=new Thread(()->{String outcome=null;boolean ok=false;Results found=null;
            try(OutputStream out=new BufferedOutputStream(process.getOutputStream());InputStream in=new BufferedInputStream(process.getInputStream())){
                little(out,name.length,4);out.write(name);little(out,source.length,4);out.write(source);writeScriptSeed(out,seed);out.flush();
                String line;while((line=scriptLine(in))!=null){org.json.JSONObject msg=new org.json.JSONObject(line);String t=msg.optString("t");
                    if(t.equals("done")){ok=msg.optBoolean("ok");outcome=msg.optString("error","");if(msg.optBoolean("stream"))found=new Results(NumericResults.decode(in));break;}
                    if(t.equals("print")){synchronized(printed){if(printed.length()<64*1024)printed.append(msg.optString("text")).append('\n');}continue;}
                    Object reply=scriptCall(t,msg);if(msg.optBoolean("r")){out.write((reply instanceof String&&((String)reply).startsWith("{\"error\"")?(String)reply:new org.json.JSONObject().put("value",reply==null?org.json.JSONObject.NULL:reply).toString()).getBytes(StandardCharsets.UTF_8));out.write('\n');out.flush();}
                }
            }catch(Exception e){if(outcome==null)outcome=scriptProcess==process?e.getMessage():null;}
            try{process.waitFor(2,TimeUnit.SECONDS);}catch(InterruptedException ignored){}
            final boolean success=ok;final String error=outcome;final Results imported=found;final String text;synchronized(printed){text=printed.toString().trim();}
            runOnUiThread(()->{boolean stopped=scriptProcess!=process;scriptProcess=null;uiButtonShown=false;dismissModelessScriptForms();if(stopped||detached){if(imported!=null)imported.discard();return;}
                if(imported!=null){byteOrder=LiveValue.LITTLE;encrypted=false;xorKey="";encryptedSeed="";completedQuery="";setResults(imported);checked.clear();page=0;selected=imported.size()==0?-1:0;checkpoint();}String summary=imported==null?"":" · "+imported.size()+" results in Search";
                if(success&&text.isEmpty()){setMessage("Script finished: "+scriptName+summary);refreshAfterScript();return;}
                showDialog(new AlertDialog.Builder(this).setTitle(success?"Script finished":"Script error").setMessage(((error==null||error.isEmpty())?"":error+"\n\n")+(imported==null?"":imported.size()+" results loaded into Search.\n\n")+text).setPositiveButton("Close",null).setNeutralButton("Copy",(d,w)->((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("Script output",((error==null?"":error+"\n")+text)))).create());
                refreshAfterScript();});
        },"RetroShark-script");runner.setDaemon(true);runner.start();
    }
    /** SR-04: the current Search results go to the script first (GG scripts start from them): u32 count, u8 types, address|kind|raw value rows. */
    private static void writeScriptSeed(OutputStream out,Results seed)throws IOException{
        long n=seed==null?0:Math.min(seed.size(),1000000L);little(out,n,4);out.write(seed==null?127:seed.types&127);
        for(long i=0;i<n;i++){little(out,seed.address(i),8);out.write(seed.kind(i));byte[] v=seed.value(i);for(int j=0;j<8;j++)out.write(j<v.length?v[j]:0);}
    }
    /** One UTF-8 JSON line of the script channel; the bytes after "done" may be a binary DSW3 result stream (SR-04). */
    private static String scriptLine(InputStream in)throws IOException{ByteArrayOutputStream b=new ByteArrayOutputStream();for(;;){int c=in.read();if(c<0)return b.size()==0?null:b.toString("UTF-8");if(c=='\n')return b.toString("UTF-8");if(b.size()>=16*1024*1024)throw new IOException("Script message exceeds 16 MiB.");b.write(c);}}
    private void refreshAfterScript(){if(tab==SAVED)renderSaved();else if(tab==SEARCH)renderSearch();}
    private void stopScript(String message){Process p=scriptProcess;scriptProcess=null;uiButtonShown=false;dismissModelessScriptForms();if(p!=null)p.destroyForcibly();setMessage(message);}
    /** Called on the script thread; UI work is marshalled to the main thread and awaited. */
    private Object scriptCall(String t,org.json.JSONObject msg)throws Exception{
        switch(t){
            case "ceFormShow":case "ceFormHide":case "ceFormPoll":break;
            case "isVisible":return visible();
            case "isClickedUiButton":{if(!uiButtonShown)return null;boolean c=uiButtonClicked;uiButtonClicked=false;return c;}
            case "showUiButton":uiButtonShown=true;uiButtonClicked=false;return true;
            case "hideUiButton":uiButtonShown=false;return true;
            case "getSpeed":{SpeedClient c=speedClient;return c==null?1.0:c.state().rate;}
            case "allocatePage":{int mode=msg.isNull("mode")?3:msg.optInt("mode",3);long at=msg.isNull("address")?0:(long)msg.optDouble("address",0);return SpeedClient.allocatePage(this,pid,token,mode,at);}
            case "disasm":return ggDisasm(msg.optInt("type",6),(long)msg.optDouble("address",0),(long)msg.optDouble("opcode",0));
            case "makeRequest":return makeRequest(msg.optString("url",""),msg.opt("headers"),msg.isNull("data")?null:msg.opt("data"));
        }
        final java.util.concurrent.CompletableFuture<Object> result=new java.util.concurrent.CompletableFuture<>();
        runOnUiThread(()->{try{scriptUi(t,msg,result);}catch(Exception e){result.complete("{\"error\":"+org.json.JSONObject.quote(e.getMessage()==null?e.toString():e.getMessage())+"}");}});
        try{return result.get();}catch(java.util.concurrent.ExecutionException e){throw new IOException(e.getCause());}
    }
    private void scriptUi(String t,org.json.JSONObject msg,java.util.concurrent.CompletableFuture<Object> done)throws Exception{
        switch(t){
            case "ceFormShow":modelessCeFormShow(msg,done);return;
            case "ceFormHide":modelessCeFormHide(msg,done);return;
            case "ceFormPoll":modelessCeFormPoll(done);return;
            case "toast":Toast.makeText(this,msg.optString("text"),msg.optBoolean("fast")?Toast.LENGTH_SHORT:Toast.LENGTH_LONG).show();done.complete(null);return;
            case "copyText":((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("Script",msg.optString("text")));done.complete(null);return;
            case "setVisible":if(msg.optBoolean("visible"))showWorkspace(false);else hideWorkspace(false);done.complete(null);return;
            case "alert":{AlertDialog.Builder b=new AlertDialog.Builder(this).setTitle(scriptName).setMessage(msg.optString("text"));b.setPositiveButton(msg.isNull("positive")?"OK":msg.optString("positive"),(d,w)->done.complete(1));if(!msg.isNull("negative"))b.setNegativeButton(msg.optString("negative"),(d,w)->done.complete(2));if(!msg.isNull("neutral"))b.setNeutralButton(msg.optString("neutral"),(d,w)->done.complete(3));AlertDialog a=b.create();a.setOnCancelListener(d->done.complete(0));showDialog(a);return;}
            case "choice":case "multiChoice":{Object items=msg.opt("items");ArrayList<Object> keys=new ArrayList<>();ArrayList<String> labels=new ArrayList<>();
                if(items instanceof org.json.JSONArray){org.json.JSONArray a=(org.json.JSONArray)items;for(int i=0;i<a.length();i++){keys.add(i+1);labels.add(a.optString(i));}}else if(items instanceof org.json.JSONObject){org.json.JSONObject o=(org.json.JSONObject)items;for(Iterator<String> it=o.keys();it.hasNext();){String k=it.next();keys.add(k.matches("-?\\d{1,15}")?(Object)Long.parseLong(k):k);labels.add(o.optString(k));}}
                AlertDialog.Builder b=new AlertDialog.Builder(this).setTitle(msg.isNull("message")?scriptName:msg.optString("message"));
                if(t.equals("choice")){int sel=-1;Object s=msg.opt("selected");for(int i=0;i<keys.size();i++)if(String.valueOf(keys.get(i)).equals(String.valueOf(s)))sel=i;b.setSingleChoiceItems(labels.toArray(new String[0]),sel,(d,w)->{d.dismiss();done.complete(keys.get(w));});}
                else{boolean[] checked=new boolean[keys.size()];Object sel=msg.opt("selection");for(int i=0;i<keys.size();i++){if(sel instanceof org.json.JSONArray)checked[i]=((org.json.JSONArray)sel).optBoolean(i);else if(sel instanceof org.json.JSONObject)checked[i]=((org.json.JSONObject)sel).optBoolean(String.valueOf(keys.get(i)));}
                    b.setView(toggleList(labels.toArray(new String[0]),checked,new UiToggleButton[checked.length])).setPositiveButton("OK",(d,w)->{try{org.json.JSONObject r=new org.json.JSONObject();for(int i=0;i<checked.length;i++)if(checked[i])r.put(String.valueOf(keys.get(i)),true);done.complete(r);}catch(org.json.JSONException e){done.complete(null);}});}
                AlertDialog a=b.setNegativeButton("Cancel",(d,w)->done.complete(null)).create();a.setOnCancelListener(d->done.complete(null));showDialog(a);a.setOnDismissListener(d->done.complete(null));return;}
            case "ceForm":{org.json.JSONArray controls=msg.optJSONArray("controls");LinearLayout body=column();body.setPadding(dp(16),dp(8),dp(16),dp(8));ArrayList<View> fields=new ArrayList<>();java.util.concurrent.atomic.AtomicInteger clicked=new java.util.concurrent.atomic.AtomicInteger(-1);java.util.concurrent.atomic.AtomicBoolean completed=new java.util.concurrent.atomic.AtomicBoolean(false);final AlertDialog[] dialog={null};
                if(controls!=null)for(int i=0;i<controls.length();i++){org.json.JSONObject c=controls.optJSONObject(i);if(c==null){fields.add(null);continue;}String kind=c.optString("ClassName"),caption=c.optString("Caption"),value=c.optString("Text","");boolean enabled=c.optBoolean("Enabled",true),visible=c.optBoolean("Visible",true);View v=null;
                    if(kind.equals("label")){v=text(caption,14);fields.add(null);}
                    else if(kind.equals("edit")){EditText e=field(caption,value);e.setEnabled(enabled);body.addView(e,new LinearLayout.LayoutParams(-1,dp(44)));v=e;fields.add(v);}
                    else if(kind.equals("checkbox")){UiToggleButton b=check(caption);b.setChecked(c.optBoolean("Checked"));b.setEnabled(enabled);body.addView(b);v=b;fields.add(v);}
                    else if(kind.equals("button")){android.widget.Button b=new android.widget.Button(this);b.setText(caption);b.setEnabled(enabled);body.addView(b,new LinearLayout.LayoutParams(-1,dp(48)));final int index=i+1;b.setOnClickListener(w->{clicked.set(index);finishCeForm(done,fields,clicked,completed);if(dialog[0]!=null)dialog[0].dismiss();});fields.add(null);v=b;}
                    else {fields.add(null);continue;}if(v!=null){v.setVisibility(visible?View.VISIBLE:View.GONE);if(kind.equals("label"))body.addView(v);}}
                AlertDialog a=new AlertDialog.Builder(this).setCustomTitle(titleLine(msg.optString("title",scriptName),null)).setView(body).setNegativeButton("Close",null).create();dialog[0]=a;a.setOnCancelListener(d->finishCeForm(done,fields,clicked,completed));a.setOnDismissListener(d->finishCeForm(done,fields,clicked,completed));showDialog(a);return;}
            case "prompt":{org.json.JSONArray prompts=msg.optJSONArray("prompts"),defaults=msg.optJSONArray("defaults"),types=msg.optJSONArray("types");org.json.JSONObject promptMap=msg.optJSONObject("prompts");
                if(prompts==null&&promptMap!=null){prompts=new org.json.JSONArray();for(Iterator<String> it=promptMap.keys();it.hasNext();)prompts.put(promptMap.optString(it.next()));}
                if(prompts==null)prompts=new org.json.JSONArray();LinearLayout form=column();form.setPadding(dp(16),dp(4),dp(16),dp(4));ArrayList<View> fields=new ArrayList<>();ArrayList<EditText> texts=new ArrayList<>();
                for(int i=0;i<prompts.length();i++){String type=types==null?"text":types.optString(i,"text");String def=defaults==null||defaults.isNull(i)?"":defaults.optString(i,"");form.addView(text(prompts.optString(i),13));
                    if(type.equals("checkbox")){UiToggleButton c=check(prompts.optString(i));c.setChecked(def.equals("true"));form.addView(c);fields.add(c);}else{EditText e=field(prompts.optString(i),def);form.addView(e,new LinearLayout.LayoutParams(-1,dp(44)));fields.add(e);texts.add(e);}}
                final org.json.JSONArray count=prompts;EditText first=texts.isEmpty()?field("",""):texts.get(0);
                AlertDialog a=new AlertDialog.Builder(this).setCustomTitle(titleLine(scriptName,null)).setView(texts.isEmpty()?form:keyboardForm(form,first,texts.toArray(new EditText[0]))).setNegativeButton("Cancel",(d,w)->done.complete(null)).setPositiveButton("OK",null).create();showDialog(a);a.setOnDismissListener(d->done.complete(null));
                Runnable submit=()->{org.json.JSONArray r=new org.json.JSONArray();for(int i=0;i<count.length();i++){View v=fields.get(i);r.put(v instanceof UiToggleButton?(Object)((UiToggleButton)v).isChecked():((EditText)v).getText().toString());}done.complete(r);a.dismiss();};
                a.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->submit.run());modalKeys(a,submit);return;}
            case "getListItems":case "getSelectedListItems":{org.json.JSONArray r=new org.json.JSONArray();for(LiveSavedList.Entry e:t.equals("getListItems")?saved.entries:selectedSaved())r.put(listItem(e));done.complete(r);return;}
            case "addListItems":{org.json.JSONArray items=msg.optJSONArray("items");if(items==null&&msg.optJSONObject("items")!=null){items=new org.json.JSONArray();org.json.JSONObject o=msg.getJSONObject("items");for(Iterator<String> it=o.keys();it.hasNext();)items.put(o.get(it.next()));}
                final org.json.JSONArray rows=items==null?new org.json.JSONArray():items;task("Script: adding saved values…",false,request->{ArrayList<LiveSavedList.Entry> add=new ArrayList<>();
                    for(int i=0;i<rows.length();i++){org.json.JSONObject o=rows.getJSONObject(i);int kind=SavedInterop.kindFromFlags(o.getInt("flags"));if(kind<0)throw new IOException("Unsupported flags "+o.opt("flags"));long at=Long.parseLong(o.get("address").toString().replaceFirst("\\.0$",""));
                        byte[] current=execute("read",Long.toUnsignedString(at),Integer.toString(LiveValue.WIDTHS[kind]),null,request);byte[] value=o.has("value")&&!o.isNull("value")?LiveValue.encode(new java.math.BigDecimal(o.get("value").toString()).stripTrailingZeros().toPlainString().replaceFirst("\\.0+$",""),kind,at):current;
                        LiveSavedList.Entry e=new LiveSavedList.Entry(o.optString("name","Var #"+Long.toHexString(at).toUpperCase(Locale.ROOT)),at,kind,value);System.arraycopy(current,0,e.original,0,current.length);int ft=o.optInt("freezeType",0);e.freezeMode=SavedInterop.modeFromGg(ft);
                        if(e.freezeMode==3){try{e.low=LiveValue.encode(o.get("freezeFrom").toString(),kind,at);e.high=LiveValue.encode(o.get("freezeTo").toString(),kind,at);}catch(Exception bad){e.freezeMode=0;}}
                        if(o.optBoolean("freeze"))e.held=value.clone();add.add(e);}
                    return()->{for(LiveSavedList.Entry e:add){saved.entries.removeIf(x->x.address==e.address&&x.kind==e.kind);if(saved.entries.size()<LiveSavedList.LIMIT)saved.entries.add(e);}persistSaved();if(tab==SAVED)renderSaved();done.complete(true);};});
                if(!busy)done.complete("{\"error\":\"RetroShark is busy.\"}");return;}
            case "removeListItems":{org.json.JSONArray items=msg.optJSONArray("items");if(items!=null)for(int i=0;i<items.length();i++){org.json.JSONObject o=items.getJSONObject(i);long at=Long.parseLong(o.get("address").toString().replaceFirst("\\.0$",""));int kind=SavedInterop.kindFromFlags(o.optInt("flags",-1));saved.entries.removeIf(x->{boolean hit=x.address==at&&(kind<0||x.kind==kind);if(hit)x.held=null;return hit;});}persistSaved();if(tab==SAVED)renderSaved();done.complete(true);return;}
            case "clearList":for(LiveSavedList.Entry e:saved.entries)e.held=null;saved.entries.clear();persistSaved();if(tab==SAVED)renderSaved();done.complete(true);return;
            case "gotoAddress":{long at=Long.parseLong(msg.get("address").toString().replaceFirst("\\.0$",""));showTab(MEMORY);readMemory(at);done.complete(true);return;}
            case "setSpeed":{double rate=msg.optDouble("speed",1);if(!(rate>=0.1&&rate<=1000)){done.complete("{\"error\":\"Speed must be 0.1 to 1000.\"}");return;}SpeedClient c=speedClient();c.set(rate,c.state().mask,error->done.complete(error==null?(Object)true:"{\"error\":"+org.json.JSONObject.quote(error)+"}"));return;}
            case "timeJump":{timeJump(msg.optString("time","0"),error->done.complete(error==null?(Object)true:"{\"error\":"+org.json.JSONObject.quote(error)+"}"));return;}
            case "unrandomizer":{unrandomize(msg.opt("qword"),msg.opt("qincr"),msg.opt("double"),msg.opt("dincr"),error->done.complete(error==null?(Object)true:"{\"error\":"+org.json.JSONObject.quote(error)+"}"));return;}
            case "getSelectedResults":done.complete(selectedResultsJson(false));return;
            case "getSelectedElements":{if(tab==SAVED){org.json.JSONArray r=new org.json.JSONArray();for(LiveSavedList.Entry e:selectedSaved())r.put(e.address);done.complete(r);}else done.complete(selectedResultsJson(true));return;}
            case "saveListText":{ArrayList<SavedInterop.Row> rows=new ArrayList<>();for(LiveSavedList.Entry e:saved.entries)rows.add(interopRow(e));done.complete(SavedInterop.ggListText(pid,rows,(msg.optInt("flags",0)&1)!=0));return;}
            case "loadListText":{int flags=msg.optInt("flags",0);ArrayList<SavedInterop.Row> rows=SavedInterop.parseGgList(msg.optString("text"),LiveSavedList.LIMIT);
                boolean values=(flags&3)==2||(flags&3)==3,freeze=(flags&3)==3;org.json.JSONArray writes=new org.json.JSONArray();
                if((flags&8)==0){for(LiveSavedList.Entry e:saved.entries)e.held=null;saved.entries.clear();}
                for(SavedInterop.Row r:rows){saved.entries.removeIf(x->x.address==r.address&&x.kind==r.kind);if(saved.entries.size()>=LiveSavedList.LIMIT)break;
                    LiveSavedList.Entry e=new LiveSavedList.Entry(r.name,r.address,r.kind,r.value);e.freezeMode=r.freezeMode;
                    if(r.freezeMode==3)try{e.low=LiveValue.encode(NumericFields.evaluate(r.low),r.kind,r.address);e.high=LiveValue.encode(NumericFields.evaluate(r.high),r.kind,r.address);}catch(RuntimeException bad){e.freezeMode=0;}
                    if(values){StringBuilder h=new StringBuilder();for(byte b:r.value)h.append(String.format(Locale.ROOT,"%02x",b&255));writes.put(new org.json.JSONArray().put(r.address).put(h.toString()));}
                    if(freeze&&r.freeze)e.held=r.value.clone();saved.entries.add(e);}
                persistSaved();if(tab==SAVED)renderSaved();done.complete(new org.json.JSONObject().put("writes",writes).put("count",rows.size()));return;}
            default:done.complete("{\"error\":\"gg."+t+" is not available in RetroShark.\"}");
        }
    }
    private void modelessCeFormShow(org.json.JSONObject msg,java.util.concurrent.CompletableFuture<Object> done)throws Exception{
        String id=msg.optString("id");ScriptModelessForm old=scriptModelessForms.remove(id);if(old!=null){old.suppressClose=true;old.dialog.dismiss();}
        org.json.JSONArray controls=msg.optJSONArray("controls");LinearLayout body=column();body.setPadding(dp(16),dp(8),dp(16),dp(8));ArrayList<View> fields=new ArrayList<>();final ScriptModelessForm[] state={null};
        if(controls!=null)for(int i=0;i<controls.length();i++){org.json.JSONObject c=controls.optJSONObject(i);if(c==null){fields.add(null);continue;}String kind=c.optString("ClassName"),caption=c.optString("Caption"),value=c.optString("Text","");boolean enabled=c.optBoolean("Enabled",true),visible=c.optBoolean("Visible",true);View v=null;
            if(kind.equals("label")){v=text(caption,14);fields.add(null);}
            else if(kind.equals("edit")){EditText e=field(caption,value);e.setEnabled(enabled);body.addView(e,new LinearLayout.LayoutParams(-1,dp(44)));v=e;fields.add(v);}
            else if(kind.equals("checkbox")){UiToggleButton b=check(caption);b.setChecked(c.optBoolean("Checked"));b.setEnabled(enabled);body.addView(b);v=b;fields.add(v);}
            else if(kind.equals("button")){android.widget.Button b=new android.widget.Button(this);b.setText(caption);b.setEnabled(enabled);body.addView(b,new LinearLayout.LayoutParams(-1,dp(48)));final int index=i+1;b.setOnClickListener(w->{if(state[0]!=null)state[0].buttons.add(index);});fields.add(null);v=b;}
            else{fields.add(null);continue;}if(v!=null){v.setVisibility(visible?View.VISIBLE:View.GONE);if(kind.equals("label"))body.addView(v);}}
        AlertDialog a=new AlertDialog.Builder(this).setCustomTitle(titleLine(msg.optString("title",scriptName),null)).setView(body).setNegativeButton("Close",null).create();ScriptModelessForm form=new ScriptModelessForm(id,a,fields);state[0]=form;scriptModelessForms.put(id,form);
        a.setOnCancelListener(d->{if(!form.suppressClose)form.closed=true;});showDialog(a,()->{if(!form.suppressClose)form.closed=true;});done.complete(true);
    }
    private void dismissModelessScriptForms(){for(ScriptModelessForm form:new ArrayList<>(scriptModelessForms.values())){form.suppressClose=true;form.dialog.dismiss();}scriptModelessForms.clear();}
    private void modelessCeFormHide(org.json.JSONObject msg,java.util.concurrent.CompletableFuture<Object> done){ScriptModelessForm form=scriptModelessForms.remove(msg.optString("id"));if(form!=null){form.suppressClose=true;form.dialog.dismiss();}done.complete(true);}
    private void modelessCeFormPoll(java.util.concurrent.CompletableFuture<Object> done){org.json.JSONArray events=new org.json.JSONArray();for(ScriptModelessForm form:new ArrayList<>(scriptModelessForms.values())){try{org.json.JSONArray values=new org.json.JSONArray();for(View v:form.fields)values.put(v instanceof UiToggleButton?(Object)((UiToggleButton)v).isChecked():v instanceof EditText?((EditText)v).getText().toString():org.json.JSONObject.NULL);
            if(form.buttons.isEmpty()&&!form.closed)events.put(new org.json.JSONObject().put("id",form.id).put("values",values));
            while(!form.buttons.isEmpty())events.put(new org.json.JSONObject().put("id",form.id).put("button",form.buttons.remove(0)).put("values",values));
            if(form.closed){form.closed=false;scriptModelessForms.remove(form.id);events.put(new org.json.JSONObject().put("id",form.id).put("closed",true).put("values",values));}}catch(org.json.JSONException ignored){}}
        try{done.complete(new org.json.JSONObject().put("events",events));}catch(org.json.JSONException e){done.complete("{\"events\":[]}");}}
    private static void finishCeForm(java.util.concurrent.CompletableFuture<Object> done,ArrayList<View> fields,java.util.concurrent.atomic.AtomicInteger clicked,java.util.concurrent.atomic.AtomicBoolean completed){
        if(!completed.compareAndSet(false,true))return;try{org.json.JSONArray values=new org.json.JSONArray();for(View v:fields){if(v instanceof UiToggleButton)values.put(((UiToggleButton)v).isChecked());else if(v instanceof EditText)values.put(((EditText)v).getText().toString());else values.put(org.json.JSONObject.NULL);}org.json.JSONObject result=new org.json.JSONObject().put("values",values);if(clicked.get()>0)result.put("button",clicked.get());done.complete(result);}catch(org.json.JSONException e){done.complete("{\"error\":"+org.json.JSONObject.quote(e.getMessage())+"}");}
    }
    /** gg.getSelectedResults rows (address, flags, value) or, for getSelectedElements, just the addresses of checked results. */
    private org.json.JSONArray selectedResultsJson(boolean addressesOnly)throws org.json.JSONException{
        org.json.JSONArray r=new org.json.JSONArray();Results source=results;if(source==null)return r;ArrayList<Long> picked=selectedResults();if(picked==null)return r;
        for(long i:picked){if(i<0||i>=source.size()||r.length()>=1000000)continue;long at=source.address(i);int kind=source.kind(i);
            if(addressesOnly){r.put(at);continue;}byte[] v=Arrays.copyOf(source.value(i),LiveValue.WIDTHS[kind]);String d=LiveValue.display(v,kind,at,true);
            r.put(new org.json.JSONObject().put("address",at).put("flags",Diagnostics.GG_FLAGS[kind]).put("value",kind==4||kind==5?(Object)Double.parseDouble(d):(Object)Long.parseLong(d)));}
        return r;
    }
    /** gg.disasm(type, address, opcode) in GG's "MNEMONIC\t operands" form; undecodable words like GG's UNDEFINED row. */
    private static String ggDisasm(int type,long address,long opcode)throws IOException{
        int arch=type==6?0:type==4?1:type==5?2:-1;if(arch<0)throw new IOException("Unknown disasm type "+type);
        byte[] code;if(arch==2&&opcode<=0xFFFF)code=new byte[]{(byte)opcode,(byte)(opcode>>>8)};
        else if(arch==2){long hi=opcode>>>16,lo=opcode&0xFFFF;code=new byte[]{(byte)hi,(byte)(hi>>>8),(byte)lo,(byte)(lo>>>8)};}
        else code=new byte[]{(byte)opcode,(byte)(opcode>>>8),(byte)(opcode>>>16),(byte)(opcode>>>24)};
        String text=disassembleLivePage(code,arch,address);MemoryView.Instruction insn=null;
        if(text!=null)for(String line:text.split("\n")){insn=MemoryView.parseLine(line,address);if(insn!=null)break;}
        if(insn==null||insn.offset!=0)return "\t ; <UNDEFINED> instruction: 0x"+Long.toHexString(opcode).toUpperCase(Locale.ROOT);
        String t=insn.text.trim();int sp=t.indexOf(' ');return sp<0?t.toUpperCase(Locale.ROOT):t.substring(0,sp).toUpperCase(Locale.ROOT)+"\t "+t.substring(sp+1).trim().toUpperCase(Locale.ROOT);
    }
    /** gg.makeRequest: GET, or POST when data is given. Returns GG's response table, or the error text as a string. */
    private static Object makeRequest(String url,Object headers,Object data)throws org.json.JSONException{
        java.net.HttpURLConnection c=null;
        try{if(!url.matches("(?i)https?://.+"))return "Only http and https URLs are supported.";
            c=(java.net.HttpURLConnection)new java.net.URL(url).openConnection();c.setConnectTimeout(15000);c.setReadTimeout(30000);c.setInstanceFollowRedirects(true);
            if(headers instanceof org.json.JSONObject){org.json.JSONObject h=(org.json.JSONObject)headers;for(Iterator<String> it=h.keys();it.hasNext();){String k=it.next();c.setRequestProperty(k,h.optString(k));}}
            if(data!=null){c.setRequestMethod("POST");c.setDoOutput(true);try(OutputStream o=c.getOutputStream()){o.write(data.toString().getBytes(StandardCharsets.UTF_8));}}
            int code=c.getResponseCode();InputStream in=code>=400?c.getErrorStream():c.getInputStream();ByteArrayOutputStream body=new ByteArrayOutputStream();
            if(in!=null)try(InputStream s=in){byte[] b=new byte[8192];int n;while((n=s.read(b))!=-1){if(body.size()+n>16*1024*1024)throw new IOException("Response exceeds 16 MiB.");body.write(b,0,n);}}
            org.json.JSONObject h=new org.json.JSONObject();for(Map.Entry<String,List<String>> e:c.getHeaderFields().entrySet())if(e.getKey()!=null)h.put(e.getKey(),new org.json.JSONArray(e.getValue()));
            return new org.json.JSONObject().put("url",c.getURL().toString()).put("requestMethod",c.getRequestMethod()).put("code",code).put("message",c.getResponseMessage()==null?"":c.getResponseMessage())
                    .put("headers",h).put("content",body.toString("UTF-8"));
        }catch(IOException e){return e.getMessage()==null?e.toString():e.getMessage();}finally{if(c!=null)c.disconnect();}
    }
    private org.json.JSONObject listItem(LiveSavedList.Entry e)throws org.json.JSONException{
        org.json.JSONObject o=new org.json.JSONObject().put("address",e.address).put("flags",Diagnostics.GG_FLAGS[e.kind]).put("name",e.name).put("freeze",e.held!=null).put("freezeType",e.freezeMode==1?2:e.freezeMode==2?1:e.freezeMode);
        String v=LiveValue.display(e.value,e.kind,e.address,true,e.byteOrder,e.xorKey);o.put("value",e.kind==4||e.kind==5?(Object)Double.parseDouble(v):(Object)Long.parseLong(v));
        if(e.freezeMode==3&&e.low!=null&&e.high!=null){o.put("freezeFrom",LiveValue.display(e.low,e.kind,e.address,true,e.byteOrder,e.xorKey));o.put("freezeTo",LiveValue.display(e.high,e.kind,e.address,true,e.byteOrder,e.xorKey));}
        return o;
    }
    @Override protected boolean onBubbleTap(){if(scriptProcess!=null&&uiButtonShown){uiButtonClicked=true;return true;}return false;}
    // ---- SL-06 / SL-08: GameGuardian interchange and whole-session export/import ----
    static final String GG_EXPORT="retroshark-gg-export.lua",SESSION_EXPORT="retroshark-session.zip",GG_LIST_IMPORT="gg-list-import.txt",SESSION_IMPORT="retroshark-session-import.zip";
    private void importStaged(String name){hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("importStaged",name));}
    private SavedInterop.Row interopRow(LiveSavedList.Entry e){
        String low=null,high=null;if(e.freezeMode==3&&e.low!=null&&e.high!=null){low=LiveValue.display(e.low,e.kind,e.address,true,e.byteOrder,e.xorKey);high=LiveValue.display(e.high,e.kind,e.address,true,e.byteOrder,e.xorKey);}
        byte[] logical=LiveValue.xor(LiveValue.toOrder(e.value,e.byteOrder),e.xorKey);return new SavedInterop.Row(e.name,e.address,e.kind,logical,e.held!=null,e.freezeMode,low,high);
    }
    /** Writes a GG Lua script that restores up to 1,000,000 results and the whole saved list inside GameGuardian. */
    private void exportGgScript(){
        final Results source=results;final ArrayList<SavedInterop.Row> rows=new ArrayList<>();for(LiveSavedList.Entry e:saved.entries)rows.add(interopRow(e));
        task("Writing GameGuardian script…",false,request->{long n=source==null?0:Math.min(source.size(),1000000L);
            Iterable<SavedInterop.Row> found=()->new Iterator<SavedInterop.Row>(){long i;public boolean hasNext(){return i<n;}public SavedInterop.Row next(){long at=i++;return new SavedInterop.Row("",source.address(at),source.kind(at),source.value(at),false,0,null,null);}};
            String script=SavedInterop.ggScript(appName,pid,found,n,rows);java.nio.file.Files.write(new File(getFilesDir(),GG_EXPORT).toPath(),script.getBytes(StandardCharsets.UTF_8));
            final long written=n;return()->{setMessage("GameGuardian script ready: "+written+" results, "+rows.size()+" saved values"+(source!=null&&source.size()>written?" (results capped at 1,000,000)":"")+".");exportStaged(GG_EXPORT);};});
    }
    /** Loads a staged GG list as saved entries. Like profiles, loading never writes memory or arms a freeze. */
    private void loadGgList(){
        File file=new File(getFilesDir(),GG_LIST_IMPORT);if(!file.isFile()){importStaged(GG_LIST_IMPORT);return;}
        task("Reading GameGuardian list…",false,request->{if(file.length()>32L*1024*1024)throw new IOException("List exceeds 32 MiB.");ArrayList<SavedInterop.Row> rows=SavedInterop.parseGgList(new String(java.nio.file.Files.readAllBytes(file.toPath()),StandardCharsets.UTF_8),LiveSavedList.LIMIT);
            return()->showDialog(new AlertDialog.Builder(this).setTitle("Load GameGuardian List").setMessage(rows.size()+" values. Addresses are only valid for the process instance that saved them. Freezes in the list are recorded but not started.").setNegativeButton("Cancel",null)
                .setNeutralButton("Append",(d,w)->applyGgList(rows,false)).setPositiveButton("Replace",(d,w)->applyGgList(rows,true)).create());});
    }
    private void applyGgList(ArrayList<SavedInterop.Row> rows,boolean replace){
        if(replace){for(LiveSavedList.Entry e:saved.entries)e.held=null;saved.entries.clear();}
        HashSet<Long> present=new HashSet<>();for(LiveSavedList.Entry e:saved.entries)present.add(revertKey(e.address,e.kind));int added=0,frozen=0;
        for(SavedInterop.Row r:rows){if(saved.entries.size()>=LiveSavedList.LIMIT)break;if(!present.add(revertKey(r.address,r.kind)))continue;LiveSavedList.Entry e=new LiveSavedList.Entry(r.name,r.address,r.kind,r.value);e.freezeMode=r.freezeMode;
            if(r.freezeMode==3)try{e.low=LiveValue.encode(NumericFields.evaluate(r.low),r.kind,r.address);e.high=LiveValue.encode(NumericFields.evaluate(r.high),r.kind,r.address);}catch(RuntimeException bad){e.freezeMode=0;}
            if(r.freeze)frozen++;saved.entries.add(e);added++;}
        new File(getFilesDir(),GG_LIST_IMPORT).delete();persistSaved();showTab(SAVED);setMessage("Loaded "+added+" values"+(frozen>0?"; "+frozen+" were frozen in GameGuardian — select them and Freeze to start.":"."));
    }
    private org.json.JSONObject sessionState()throws org.json.JSONException{
        return new org.json.JSONObject().put("pid",pid).put("token",token).put("name",appName).put("package",getIntent().getStringExtra("package"))
            .put("query",queryText).put("type",typeIndex).put("page",page).put("selected",selected).put("encryptedSeed",encryptedSeed).put("completedQuery",completedQuery).put("comparison",comparison).put("bigEndian",byteOrder==LiveValue.BIG).put("byteOrder",byteOrder).put("encrypted",encrypted).put("xorKey",xorKey).put("limit",firstLimit).put("limited",partialSession)
            .put("from",Long.toUnsignedString(searchFrom)).put("to",Long.toUnsignedString(searchTo)).put("elapsed",lastScanMillis).put("regionMask",regionMask).put("aligned",aligned).put("signed",signed);
    }
    /** SL-08: zip of session state, saved list and the indexed result store (types, current values and refinement baselines). */
    private void exportSession(){
        final Results source=results;
        task("Packing search session…",false,request->{org.json.JSONObject meta=sessionState().put("format","RetroShark Search Session").put("version",1).put("saved",LiveSavedList.encode(new ArrayList<>(saved.entries))).put("results",source!=null);
            File out=new File(getFilesDir(),SESSION_EXPORT),tmp=new File(getFilesDir(),SESSION_EXPORT+".tmp");
            try(java.util.zip.ZipOutputStream zip=new java.util.zip.ZipOutputStream(new BufferedOutputStream(new FileOutputStream(tmp)))){
                zip.putNextEntry(new java.util.zip.ZipEntry("session.json"));zip.write(meta.toString(1).getBytes(StandardCharsets.UTF_8));zip.closeEntry();
                if(source!=null)for(File part:new File[]{source.file,source.index}){zip.putNextEntry(new java.util.zip.ZipEntry(part==source.file?"results.dsr":"results.dsr.idx"));java.nio.file.Files.copy(part.toPath(),zip);zip.closeEntry();if(request!=generation)throw new IOException("Canceled.");}
            }
            java.nio.file.Files.move(tmp.toPath(),out.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);final long size=out.length();
            return()->{setMessage(String.format(Locale.ROOT,"Session packed (%.1f MiB).",size/1048576.0));exportStaged(SESSION_EXPORT);};});
    }
    private void importSession(){
        File file=new File(getFilesDir(),SESSION_IMPORT);if(!file.isFile()){importStaged(SESSION_IMPORT);return;}
        task("Reading search session…",false,request->{org.json.JSONObject meta=null;File data=null,index=null;Results imported=null;try{
            try(java.util.zip.ZipInputStream zip=new java.util.zip.ZipInputStream(new BufferedInputStream(new FileInputStream(file)))){java.util.zip.ZipEntry entry;
                while((entry=zip.getNextEntry())!=null){String name=entry.getName();
                    if(name.equals("session.json")){ByteArrayOutputStream b=new ByteArrayOutputStream();byte[] buf=new byte[8192];int n;while((n=zip.read(buf))!=-1){b.write(buf,0,n);if(b.size()>64*1024*1024)throw new IOException("Session metadata is too large.");}meta=new org.json.JSONObject(new String(b.toByteArray(),StandardCharsets.UTF_8));}
                    else if(name.equals("results.dsr")){data=File.createTempFile("results-",".dsr",NumericResults.directory);java.nio.file.Files.copy(zip,data.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);}
                    else if(name.equals("results.dsr.idx")){index=new File(NumericResults.directory,"pending-import.idx");java.nio.file.Files.copy(zip,index.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);}
                    else throw new IOException("Unexpected session entry "+name+".");
                }}
            if(meta==null||!("RetroShark Search Session".equals(meta.optString("format"))||"DroidShark Search Session".equals(meta.optString("format")))||meta.optInt("version")!=1)throw new IOException("Not a RetroShark search session.");
            String pkg=getIntent().getStringExtra("package");if(pkg!=null&&!pkg.isEmpty()&&!meta.optString("package").isEmpty()&&!pkg.equals(meta.optString("package")))throw new IOException("This session belongs to "+meta.optString("package")+".");
            if(meta.optBoolean("results",false)){if(data==null||index==null)throw new IOException("The session's result store is missing.");File idx=new File(data.getPath()+".idx");java.nio.file.Files.move(index.toPath(),idx.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);imported=new Results(NumericResults.open(data));}else if(data!=null)data.delete();
            ArrayList<LiveSavedList.Entry> entries=LiveSavedList.decode(meta.optJSONArray("saved")==null?new org.json.JSONArray():meta.getJSONArray("saved"));
            final org.json.JSONObject m=meta;final Results r=imported;final boolean same=pid.equals(meta.optString("pid"))&&token.equals(meta.optString("token"));
            return()->showDialog(new AlertDialog.Builder(this).setTitle("Load Search Session").setMessage((r==null?"No results":r.size()+" results")+" · "+entries.size()+" saved values · query "+m.optString("completedQuery","—")+(same?"\nSame process instance.":"\nSaved from another process instance (PID "+m.optString("pid")+"). Addresses may no longer hold the same data; refresh before editing.")+"\nFreezes are not started.").setNegativeButton("Cancel",(d,w)->{if(r!=null)r.discard();})
                .setPositiveButton("Load",(d,w)->applySession(m,r,entries)).create());
            }catch(Exception bad){if(imported!=null)imported.discard();else if(data!=null){data.delete();new File(data.getPath()+".idx").delete();}if(index!=null)index.delete();
                // Toasts can be suppressed for overlay apps, so a refused session is reported in a dialog.
                final String why=bad.getMessage()==null||bad.getMessage().isEmpty()?"The file is not a readable RetroShark search session.":bad.getMessage();
                return()->{setMessage("Session not loaded: "+why);showDialog(new AlertDialog.Builder(this).setTitle("Could Not Load Session").setMessage(why+"\nCurrent results and saved values were not changed.").setPositiveButton("Close",null).create());};}
            finally{file.delete();}});
    }
    private void applySession(org.json.JSONObject data,Results imported,ArrayList<LiveSavedList.Entry> entries){
        try{queryText=data.optString("query","");typeIndex=Math.max(0,Math.min(14,data.optInt("type",0)));comparison=Math.max(0,Math.min(14,data.optInt("comparison",0)));byteOrder=data.has("byteOrder")?LiveValue.order(data.optInt("byteOrder",0)):data.optBoolean("bigEndian",false)?LiveValue.BIG:LiveValue.LITTLE;encrypted=data.optBoolean("encrypted",false);xorKey=data.optString("xorKey","");encryptedSeed=data.optString("encryptedSeed","");completedQuery=data.optString("completedQuery",queryText);
            firstLimit=data.optLong("limit",0);partialSession=data.optBoolean("limited",false);searchFrom=Long.parseUnsignedLong(data.optString("from","0"));searchTo=Long.parseUnsignedLong(data.optString("to","0"));lastScanMillis=data.optLong("elapsed",0);regionMask=data.optInt("regionMask",regionMask);aligned=data.optBoolean("aligned",aligned);signed=data.optBoolean("signed",signed);
        }catch(RuntimeException bad){setMessage("Session settings were invalid: "+bad.getMessage());return;}
        setResults(imported);checked.clear();page=imported==null?0:Math.min(Math.max(0,data.optLong("page",0)),Math.max(0,(imported.size()-1)/PAGE));selected=imported==null||imported.size()==0?-1:0;
        for(LiveSavedList.Entry e:saved.entries)e.held=null;saved.entries.clear();saved.entries.addAll(entries);persistSaved();
        new File(getFilesDir(),SESSION_IMPORT).delete();showTab(SEARCH);checkpoint();setMessage("Session loaded"+(imported==null?".":": "+imported.size()+" results ready to refine."));
    }
    // ---- Settings → Diagnostics and Help (SD-05..SD-08) ----
    private String helpQuery="";private ArrayList<Diagnostics.Topic> helpTopics;
    private void exportStaged(String name){hideWorkspace(false);startActivity(new Intent(this,LauncherActivity.class).putExtra("files",true).putExtra("exportStaged",name));}
    /** SD-05: GameGuardian-layout region log: header, /proc listing, every process map, current pid, results and saved list. */
    private void createRegionLog(){
        final Results source=results;final ArrayList<LiveSavedList.Entry> savedEntries=new ArrayList<>(saved.entries);final int order=byteOrder;final String key=encrypted?xorKey:"";
        task("Writing region log…",false,request->{
            File out=new File(getFilesDir(),"retroshark-regions.log"),temp=new File(getFilesDir(),"retroshark-regions.log.tmp"),errors=new File(getFilesDir(),"retroshark-regions.err");
            Process process=RootBridge.regionLog();running=process;
            try(InputStream in=process.getInputStream();OutputStream target=new BufferedOutputStream(new FileOutputStream(temp))){copy(in,target,32*1024*1024);}
            if(!process.waitFor(3,TimeUnit.MINUTES)){process.destroyForcibly();throw new IOException("Region listing timed out.");}
            if(request!=generation)throw new IOException("Canceled.");
            if(temp.length()==0)throw new IOException("Root listing failed. Grant RetroShark superuser access and try again.");
            long rows=0;
            try(Writer w=new BufferedWriter(new OutputStreamWriter(new FileOutputStream(temp,true),StandardCharsets.UTF_8),1<<16)){
                w.write("current pid: "+pid+"\n");w.write("search results:\n");
                if(source!=null){
                    ArrayList<LiveSavedList.Entry> page=new ArrayList<>(1024);
                    long n=source.size();
                    for(long i=0;i<n;i++){
                        long address=source.address(i);
                        if(page.size()>=1024&&address!=page.get(page.size()-1).address){
                            w.write(NativeLogic.diagnosticsRows(SavedListWire.pack(page),true));
                            page.clear();
                        }
                        LiveSavedList.Entry row=new LiveSavedList.Entry("",address,source.kind(i),source.value(i));
                        row.byteOrder=order;row.xorKey=key;page.add(row);rows++;
                        if((i&65535)==0&&request!=generation)throw new IOException("Canceled.");
                    }
                    if(!page.isEmpty())w.write(NativeLogic.diagnosticsRows(SavedListWire.pack(page),true));
                }
                w.write("saved list:\n");
                for(int i=0;i<savedEntries.size();i+=1024){
                    w.write(NativeLogic.diagnosticsRows(SavedListWire.pack(
                            savedEntries.subList(i,Math.min(i+1024,savedEntries.size()))),false));
                }
            }
            java.nio.file.Files.move(temp.toPath(),out.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);errors.delete();
            final long size=out.length(),written=rows;
            return()->showDialog(new AlertDialog.Builder(this).setTitle("Region Log Ready").setMessage(String.format(Locale.ROOT,"%.1f MiB · %s search results · %d saved values.\nLayout is compatible with GameGuardian's memory-region log.",size/1048576.0,Diagnostics.grouped(Long.toString(written)),savedEntries.size())).setNegativeButton("Close",null).setPositiveButton("Export",(d,w)->exportStaged("retroshark-regions.log")).create());
        });
    }
    // Region-log formatting runs once per page in diagnostics::format_rows.
    /** SD-07: bounded root logcat dump with level/text/process filters, auto-refresh, copy and export. */
    private int logLevel=2,logScope=0;private String logFilter="";private boolean logPaused;
    private void logcatViewer(){
        TextView output=text("Reading logcat…",11);output.setTypeface(android.graphics.Typeface.MONOSPACE);output.setGravity(Gravity.TOP|Gravity.LEFT);output.setTextIsSelectable(true);output.setPadding(dp(8),dp(6),dp(8),dp(6));output.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));
        ScrollView scroll=new ScrollView(this);scroll.addView(output);LinearLayout body=column();body.setPadding(dp(10),dp(4),dp(10),dp(4));
        TextView state=text("",12);body.addView(state);
        final Button[] controls=new Button[5];LinearLayout row=line();String[] labels={"Level","Scope","Filter","Pause","Export"};for(int i=0;i<labels.length;i++){controls[i]=button(labels[i],()->{});row.addView(controls[i],weight());}body.addView(row);
        body.addView(scroll,new LinearLayout.LayoutParams(-1,Math.min(dp(320),screenHeight()-dp(220))));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Logcat",null)).setView(body).setNegativeButton("Close",null).setNeutralButton("Copy",null).setPositiveButton("Refresh",null).create();
        final String[] shown={""};final boolean[] open={true};
        Runnable describe=()->{String[] scopes={"All processes",appName+" ("+pid+")","RetroShark"};state.setText(Diagnostics.LEVEL_NAMES[logLevel]+" and above · "+scopes[logScope]+(logFilter.isEmpty()?"":" · \""+logFilter+"\"")+(logPaused?" · paused":" · auto-refresh 2 s"));controls[3].setText(logPaused?"Resume":"Pause");};
        final Runnable[] load=new Runnable[1];
        load[0]=()->{final int level=logLevel,scope=logScope;final String filter=logFilter;final String scopePid=scope==1?pid:scope==2?Integer.toString(android.os.Process.myPid()):null;
            worker.submit(()->{String text;try{text=readLogcat(level,scopePid,filter);}catch(Exception e){text="Logcat unavailable: "+e.getMessage();}final String result=text;
                runOnUiThread(()->{if(!open[0])return;boolean bottom=!scroll.canScrollVertically(1);shown[0]=result;output.setText(result.isEmpty()?"No matching log lines.":result);describe.run();if(bottom)scroll.post(()->scroll.fullScroll(View.FOCUS_DOWN));});});};
        Runnable tick=new Runnable(){public void run(){if(!open[0])return;if(!dialog.isShowing()){open[0]=false;return;}if(!logPaused)load[0].run();handler.postDelayed(this,2000);}};
        controls[0].setOnClickListener(v->choices("Minimum Level",Diagnostics.LEVEL_NAMES,which->{logLevel=which;load[0].run();}));
        controls[1].setOnClickListener(v->choices("Process",new String[]{"All processes","Target: "+appName,"RetroShark"},which->{logScope=which;load[0].run();}));
        controls[2].setOnClickListener(v->{LinearLayout form=column();EditText input=field("Text to find (blank shows all)",logFilter);form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));AlertDialog f=new AlertDialog.Builder(this).setCustomTitle(titleLine("Filter Logcat",null)).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(f);Runnable submit=()->{logFilter=input.getText().toString().trim();if(logFilter.length()>128)logFilter=logFilter.substring(0,128);f.dismiss();load[0].run();};f.getButton(-1).setOnClickListener(x->submit.run());modalKeys(f,submit);input.requestFocus();});
        controls[3].setOnClickListener(v->{logPaused=!logPaused;describe.run();});
        controls[4].setOnClickListener(v->{try{java.nio.file.Files.write(new File(getFilesDir(),"retroshark-logcat.txt").toPath(),shown[0].getBytes(StandardCharsets.UTF_8));dialog.dismiss();exportStaged("retroshark-logcat.txt");}catch(IOException e){Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show();}});
        showDialog(dialog);describe.run();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->load[0].run());
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("RetroShark logcat",shown[0]));Toast.makeText(this,"Logcat copied.",Toast.LENGTH_SHORT).show();});
        load[0].run();handler.postDelayed(tick,2000);
    }
    /** Reads up to 4000 lines through su; falls back to the app's own log when root logcat is refused. Display is capped at 2000 lines. */
    private String readLogcat(int level,String scopePid,String filter)throws Exception{
        String command=Diagnostics.logcatCommand(4000,level,scopePid);ArrayList<String> lines=runLines(new String[]{"su","-c",command});String note="";
        if(lines==null){lines=runLines(new String[]{"sh","-c",command});note="Root logcat was refused; showing only RetroShark's own log.\n";}
        if(lines==null)throw new IOException("logcat could not be started.");
        StringBuilder out=new StringBuilder(note);for(String line:Diagnostics.filterLog(lines,level,filter,2000)){if(out.length()>512*1024)break;out.append(line).append('\n');}return out.toString();
    }
    private ArrayList<String> runLines(String[] command){
        try{Process process=new ProcessBuilder(command).redirectErrorStream(true).start();ArrayList<String> lines=new ArrayList<>();
            ScheduledExecutorService timer=Executors.newSingleThreadScheduledExecutor();ScheduledFuture<?> deadline=timer.schedule(()->process.destroyForcibly(),10,TimeUnit.SECONDS);
            try(BufferedReader reader=new BufferedReader(new InputStreamReader(process.getInputStream(),StandardCharsets.UTF_8))){String line;while((line=reader.readLine())!=null){lines.add(line);if(lines.size()>8000)lines.remove(0);}}
            finally{deadline.cancel(false);timer.shutdownNow();}
            return process.waitFor()==0?lines:null;
        }catch(Exception e){return null;}
    }
    /** SD-06: searchable topics from assets/help/retroshark-guide.txt. */
    private ArrayList<Diagnostics.Topic> helpTopics(){
        if(helpTopics==null)try(InputStream in=getAssets().open("help/retroshark-guide.txt")){ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1)out.write(b,0,n);helpTopics=Diagnostics.parseHelp(new String(out.toByteArray(),StandardCharsets.UTF_8));}catch(IOException e){helpTopics=new ArrayList<>();}
        return helpTopics;
    }
    private void helpSearch(){
        LinearLayout form=column();EditText input=field("Search help (all words must match)",helpQuery);form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setCustomTitle(titleLine("Search Help",null)).setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Search",null).create();showDialog(dialog);
        Runnable submit=()->{helpQuery=input.getText().toString().trim();dialog.dismiss();buildContent();};dialog.getButton(-1).setOnClickListener(v->submit.run());modalKeys(dialog,submit);input.requestFocus();input.selectAll();
    }
    private void helpTopic(Diagnostics.Topic topic){
        activeHelpTopic=topic;
        buildContent();
    }
    private void cancel() {
        generation++; Process process = running; if (process != null) process.destroyForcibly();
        busy = false;
        if (writing) { writing = false; invalidateAfterWrite(); setMessage("Write canceled. Refresh before another write."); }
        else setMessage("Scan canceled. Previous results retained.");
        updateButtons();
    }
    private void expireTarget(){
        if(!targetValid||isDestroyed())return;
        boolean reopen=resumed||speedPanel!=null;targetValid=false;detached=true;generation++;busy=false;writing=false;paused=pauseWanted=false;manualEndian=false;detectedCoreOrder=-1;
        Process operation=running;if(operation!=null)operation.destroyForcibly();
        {Process sp=scriptProcess;scriptProcess=null;if(sp!=null)sp.destroyForcibly();}if(speedClient!=null){speedClient.close();speedClient=null;}closeLiveReader();closeRootSession();
        for(LiveSavedList.Entry entry:saved.entries)entry.held=null;for(String id:new ArrayList<>(cheatHeld.keySet()))stopCheat(id);
        setResults(null);checked.clear();memoryBytes=null;SessionAttachment.clear(getFilesDir());
        dismissWorkspaceDialogs();if(reopen)showWorkspace(false);chooseTarget();
        Toast.makeText(this,"The attached process exited or restarted. Choose the running app again.",Toast.LENGTH_LONG).show();
    }
    private void chooseTarget() {
        if(busy)return;
        horizontalToolbars=horizontalToolbarsFor(isBottomDisplay(),toolbarPreferencePortrait());
        final int epoch=++pickerEpoch;pickerShowing=true;
        controls.clear();LinearLayout picker=overlayRoot();picker.setPadding(0,0,0,0);
        LinearLayout frame=line();frame.setGravity(Gravity.TOP);LinearLayout main=column();main.setPadding(0,0,0,0);
        LinearLayout left=toolbarColumn();
        if(targetValid){ImageButton back=targetLogoButton("Return to "+appName,this::buildWorkspace);controls.add(back);left.addView(back,toolbarCell());}
        else{
            ImageButton blank=new ImageButton(this);blank.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));blank.setAlpha(0.45f);blank.setEnabled(false);blank.setFocusable(false);
            blank.setContentDescription("No app attached");blank.setStateListAnimator(null);blank.setElevation(0);left.addView(blank,toolbarCell());
        }
        if(!horizontalToolbars)for(int i=0;i<5;i++)left.addView(new View(this),toolbarCell());
        addScreenToggle(left);
        left.addView(createPeekButton(),toolbarCell());
        LinearLayout header=line();header.setGravity(Gravity.CENTER);header.setPadding(dp(8),dp(9),dp(8),dp(3));
        header.setBackground(UiStyle.edgeBar(this,UiStyle.TOOLBAR,UiStyle.DIVIDER,false,false,false,true));
        ImageView mark=new ImageView(this);mark.setImageResource(getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName()));mark.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams markSize=new LinearLayout.LayoutParams(dp(34),dp(34));markSize.rightMargin=dp(8);header.addView(mark,markSize);
        TextView heading=text("RetroShark",22);heading.setGravity(Gravity.CENTER);header.addView(heading,new LinearLayout.LayoutParams(-2,toolbarButtonSize()));
        LinearLayout.LayoutParams headerSize=new LinearLayout.LayoutParams(-1,toolbarButtonSize()+dp(12));headerSize.bottomMargin=0;main.addView(header,headerSize);
        final ArrayList<ProcessCatalog.Entry> loaded=new ArrayList<>();final String[] signature={""};final boolean[] loading={false};
        TextView label=text("Reading processes…",13);
        LinearLayout list=column();final Runnable[] load=new Runnable[1];
        PullRefresh pull=new PullRefresh(this,()->load[0].run());pull.setPadding(dp(8),0,dp(8),0);pull.scroll.addView(list);
        Runnable renderApps=()->{
            String focus=ProcessPicker.focusedPid(picker.findFocus());
            controls.removeIf(v->inside(v,list));
            int pickerWidth=screenWidth()-(horizontalToolbars?dp(18):2*STRIP_DP_PX(this)+dp(18));
            ProcessPicker.render(this,list,loaded,ProcessPicker.isGrid(this),Math.max(pull.getWidth(),pickerWidth),entry->{
                if(targetValid&&pid.equals(entry.pid)&&token.equals(entry.token)){buildWorkspace();return;}
                boolean wasDetached=!targetValid;
                if(targetValid)checkpoint();
                Intent intent=entry.target(this).putExtra(LiveOverlayService.DISPLAY_ID,getIntent().getIntExtra(LiveOverlayService.DISPLAY_ID,0));
                service.startForegroundService(intent);
                if(wasDetached&&entry.packageName!=null){
                    Intent launch=getPackageManager().getLaunchIntentForPackage(entry.packageName);
                    if(launch!=null)startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT|Intent.FLAG_ACTIVITY_NEW_TASK));
                }
            },controls);
            ProcessPicker.restoreFocus(list,focus);
        };
        load[0]=()->{if(loading[0])return;loading[0]=true;worker.submit(()->{
            try {ArrayList<ProcessCatalog.Entry> apps=ProcessCatalog.load(this,false);String next=ProcessPicker.signature(apps);
                runOnUiThread(()->{
                    loading[0]=false;if(isDestroyed()||epoch!=pickerEpoch)return;
                    label.setVisibility(View.GONE);if(next.equals(signature[0])&&!loaded.isEmpty())return;signature[0]=next;loaded.clear();loaded.addAll(apps);renderApps.run();
                });
            }catch(Exception e){runOnUiThread(()->{loading[0]=false;if(epoch!=pickerEpoch)return;label.setText(e.getMessage());label.setVisibility(View.VISIBLE);});}
        });};
        main.addView(label);main.addView(pull,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout strip=toolbarColumn();
        ImageButton brand=brandButton();controls.add(brand);strip.addView(brand,toolbarCell());
        strip.addView(iconButton(UiIcons.REFRESH,"Refresh app list",()->{signature[0]="";load[0].run();}),toolbarCell());
        if(!horizontalToolbars)for(int i=0;i<4;i++)strip.addView(new View(this),toolbarCell());
        Button viewMode=iconButton(UiIcons.LIST,"Switch view",()->{});ProcessPicker.styleToggleButton(viewMode,ProcessPicker.isGrid(this));
        viewMode.setOnClickListener(v->{boolean grid=ProcessPicker.toggleGrid(this);ProcessPicker.styleToggleButton(viewMode,grid);if(!loaded.isEmpty())renderApps.run();});
        strip.addView(viewMode,toolbarCell());
        strip.addView(iconButton(UiIcons.SETTINGS,"Settings",()->{buildWorkspace();showTab(0);}),toolbarCell());
        for(int i=0;i<strip.getChildCount();i++){View control=strip.getChildAt(i);control.setStateListAnimator(null);control.setElevation(0);}
        if(horizontalToolbars){spreadToolbarRow(left);spreadToolbarRow(strip);}
        if(horizontalToolbars){
            frame.setOrientation(LinearLayout.VERTICAL);
            frame.addView(left,new LinearLayout.LayoutParams(-1,dp(48)));
            frame.addView(main,new LinearLayout.LayoutParams(-1,0,1));
            frame.addView(strip,new LinearLayout.LayoutParams(-1,dp(48)));
        }else{
            frame.addView(left,new LinearLayout.LayoutParams(STRIP_DP_PX(this),-1));frame.addView(main,new LinearLayout.LayoutParams(0,-1,1));frame.addView(strip,new LinearLayout.LayoutParams(STRIP_DP_PX(this),-1));
        }
        picker.addView(frame,horizontalToolbars?new LinearLayout.LayoutParams(-1,screenHeight()):new LinearLayout.LayoutParams(-1,0,1));
        applyChrome(picker,new View[]{left,strip},main);
        setContentView(picker);load[0].run();
        Runnable live=new Runnable(){@Override public void run(){if(isDestroyed()||epoch!=pickerEpoch)return;if(visible()&&!busy)load[0].run();handler.postDelayed(this,4000);}};handler.postDelayed(live,4000);
    }
    private final ExecutorService signals = Executors.newSingleThreadExecutor();
    private final java.util.concurrent.atomic.AtomicInteger signalEpoch = new java.util.concurrent.atomic.AtomicInteger();
    private boolean signalPending;
    private void togglePause() { requestPause(!paused, true); }
    private void requestPause(boolean stop, boolean remember) {
        if (pid.equals(Integer.toString(android.os.Process.myPid()))) { setMessage("Choose another app to pause."); return; }
        if (remember) pauseWanted = stop;
        final int epoch = signalEpoch.incrementAndGet(); signalPending = true; updateButtons();
        signals.submit(() -> {
            if (signalEpoch.get() != epoch) return;
            String error = null;
            try {
                Process process = RootBridge.helper(helper,"signal",pid,token,(stop ? "stop" : "cont"),"0");
                process.getOutputStream().close();
                if (!process.waitFor(15, TimeUnit.SECONDS)) { process.destroyForcibly(); throw new IOException("Pause request timed out."); }
                if (process.exitValue() != 0) {
                    ByteArrayOutputStream detail = new ByteArrayOutputStream();
                    copy(process.getErrorStream(), detail, 4096);
                    throw new IOException(new String(detail.toByteArray(), StandardCharsets.UTF_8).trim());
                }
            } catch (Exception e) { error = e.getMessage(); }
            final String failed = error;
            runOnUiThread(() -> {
                if (signalEpoch.get() != epoch || isDestroyed()) return;
                signalPending = false;
                if (failed == null) { paused = stop; setMessage(stop ? "Target paused." : "Target resumed."); }
                else { pauseWanted = false; setMessage(failed); }
                updateButtons();
            });
        });
    }
    @Override protected void onFloatingControls(){if(scriptProcess!=null){choices("Script Running · "+scriptName,new String[]{"Stop Script","Game Speed"},w->{if(w==0)stopScript("Script stopped.");else speedDialog();});return;}try{speedClient();}catch(Exception ignored){}toggleBubbleSpeedCluster();}
    @Override protected void onBubbleSpeedStep(int direction){try{speedClient();}catch(Exception ignored){}speedStep(direction);}
    @Override protected String bubbleSpeedLabel(){
        double r=speedClient!=null?speedClient.state().rate:1.0;
        if(Math.abs(r-Math.round(r))<0.001)return Math.round(r)+"\u00d7";
        return String.format(Locale.ROOT,"%.2g\u00d7",r);
    }
    @Override protected void onBubbleSpeedTap(){speedDialog();}
    private void floatingControls(){showDialog(new AlertDialog.Builder(this).setTitle("Floating Controls · "+appName).setItems(new String[]{"Open RetroShark",paused?"Resume Target":"Pause Target","Memory Regions","Icon Settings","Switch Screen","Quit RetroShark"},(d,which)->{if(which==0)showWorkspace(false);else if(which==1)requestPause(!paused,false);else if(which==2)regionDialog(regionMask,mask->{regionMask=mask;writableData=gameData=false;getSharedPreferences("live-workspace",0).edit().putInt("regionMask",mask).apply();clearSearch();});else if(which==3)floatingIconSettings();else if(which==4)service.switchScreen();else LiveOverlayService.exit(this);}).setNegativeButton("Close",null).create());}
    
    private SpeedClient speedClient() throws IOException {if(speedClient==null)speedClient=new SpeedClient(this,pid,token);return speedClient;}
    private static final double[] SPEEDS={.1,.25,.5,.75,1,2,5,10,100,1000};
    private void speedStep(int direction){if(speedClient==null)return;double value=speedClient.state().rate,chosen=direction>0?1000:.1;if(direction>0){for(double rate:SPEEDS)if(rate>value+.0001){chosen=rate;break;}}else{for(int i=SPEEDS.length-1;i>=0;i--)if(SPEEDS[i]<value-.0001){chosen=SPEEDS[i];break;}}speedClient.set(chosen,speedClient.state().mask);updateBubbleSpeedLabel();}
    private double hotkeySpeedRate=2;
    /** Global speed hotkeys (work with the workspace minimized): step up, step down, or toggle between 1x and the last speed. */
    void speedHotkey(int action){
        if(isDestroyed())return;
        if(!targetValid){Toast.makeText(this,"Speed hotkey: no target attached.",Toast.LENGTH_SHORT).show();return;}
        SpeedClient client;
        try{client=speedClient();}catch(Exception e){Toast.makeText(this,"Speed hotkey: "+e.getMessage(),Toast.LENGTH_SHORT).show();return;}
        double rate=client.state().rate;boolean on=client.state().active&&Math.abs(rate-1)>.0001;
        String shown;
        if(action==ControllerHotkey.SPEED_TOGGLE){
            if(on){hotkeySpeedRate=rate;client.deactivate();shown="Speed off (1×)";}
            else{client.set(hotkeySpeedRate,client.state().mask);shown=String.format(Locale.ROOT,"Speed %s×",trimRate(hotkeySpeedRate));}
        }else{
            speedStep(action==ControllerHotkey.SPEED_UP?1:-1);
            double next=client.state().rate;if(Math.abs(next-1)>.0001)hotkeySpeedRate=next;
            shown=String.format(Locale.ROOT,"Speed %s×",trimRate(next));
        }
        updateBubbleSpeedLabel();setMessage(shown);Toast.makeText(this,shown,Toast.LENGTH_SHORT).show();
    }
    private static String trimRate(double r){return Math.abs(r-Math.round(r))<.001?Long.toString(Math.round(r)):String.format(Locale.ROOT,"%.2f",r);}
    private void speedCustom(){
        if(speedClient==null)return;LinearLayout form=column();EditText input=field("Speed: 0.1×–1000×",String.format(Locale.ROOT,"%.2f",speedClient.state().rate));form.addView(input,new LinearLayout.LayoutParams(-1,dp(44)));
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Game Speed Multiplier").setView(keyboardForm(form,input,new EditText[]{input})).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create();showDialog(dialog);
        Runnable apply=()->{try{double value=Double.parseDouble(input.getText().toString().trim());if(!Double.isFinite(value)||value<.1||value>1000)throw new IllegalArgumentException();speedClient.set(value,speedClient.state().mask);dialog.dismiss();}catch(Exception error){Toast.makeText(this,"Enter a multiplier from 0.1 to 1000.",Toast.LENGTH_SHORT).show();}};dialog.getButton(-1).setOnClickListener(v->apply.run());modalKeys(dialog,apply);input.requestFocus();input.selectAll();if(modalKeyboard!=null)modalKeyboard.focusKey("1");
    }
    /** Tag of the speed step row, which the Speed tab shows as its bottom toolbar. */
    private static final String SPEED_BAR="speed-bar";
    private void buildSpeed(){
        try{final SpeedClient client=speedClient();if(client.state().staleTarget){expireTarget();return;}TextView heading=text("Game Speed",18);heading.setPadding(dp(4),dp(4),dp(4),dp(8));content.addView(heading);ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);LinearLayout controlsPanel=speedControls(client);View bar=controlsPanel.findViewWithTag(SPEED_BAR);if(bar!=null)controlsPanel.removeView(bar);scroll.addView(controlsPanel);content.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));if(bar instanceof LinearLayout)attachBottomBar((LinearLayout)bar);}catch(Exception error){content.addView(text(error.getMessage(),15));}
    }
    private LinearLayout speedControls(final SpeedClient client){
        LinearLayout panel=column();panel.setPadding(dp(12),dp(8),dp(12),dp(8));TextView status=text("",14);status.setMaxLines(2);status.setEllipsize(android.text.TextUtils.TruncateAt.END);status.setPadding(dp(4),dp(4),dp(4),dp(8));panel.addView(status);
        LinearLayout speeds=line();Button minus=button("−",()->speedStep(-1)),rate=button("1×",this::speedCustom),reset=button("Reset 1×",()->client.set(1,client.state().mask)),plus=button("+",()->speedStep(1));speeds.addView(minus,weight());speeds.addView(rate,weight());speeds.addView(reset,weight());speeds.addView(plus,weight());Button off=button("Turn Speed Off",client::deactivate);off.setContentDescription("Deactivate game speed and return to normal speed");speeds.addView(off,weight());speeds.setTag(SPEED_BAR);panel.addView(speeds);
        LinearLayout presets=line();Button[] presetButtons=new Button[6];double[] presetRates={1,2,5,10,100,1000};for(int i=0;i<presetRates.length;i++){final double preset=presetRates[i];presetButtons[i]=button(String.format(Locale.ROOT,"%.0f\u00d7",preset),()->client.set(preset,client.state().mask));presets.addView(presetButtons[i],weight());}panel.addView(presets);
        String[] labels={"Monotonic","Boot Time","Wall Clock","Raw Clock","Coarse Clock"};int[] bits={1,2,4,8,16};Button[] timers=new Button[5];
        for(int row=0;row<2;row++){LinearLayout line=line();for(int i=row*3;i<Math.min(5,row*3+3);i++){final int timer=i;timers[i]=button(labels[i],()->{int mask=client.state().mask^bits[timer];if(mask==0){Toast.makeText(this,"Keep at least one timer selected.",Toast.LENGTH_SHORT).show();return;}client.set(client.state().rate,mask);});line.addView(timers[i],weight());}panel.addView(line);}
        TextView help=text("ARM64 native timer imports. Direct syscalls, Java timers and frame-limited games may not respond. Acceleration resets on exit or heartbeat loss; elapsed virtual time is retained.",12);help.setPadding(dp(4),dp(8),dp(4),dp(4));panel.addView(help);
        client.listen(state->{if(isDestroyed())return;if(state.staleTarget){expireTarget();return;}rate.setText(String.format(Locale.ROOT,"%.2f×",state.rate));status.setText(state.message+(state.active?" · "+state.hooks+" imports · "+state.calls+" calls":"")+(state.pending?"":" · "+(state.active?"Connected":"Inactive")));for(int i=0;i<timers.length;i++){UiStyle.select(timers[i],(state.mask&bits[i])!=0);timers[i].setEnabled(!state.pending);}for(int i=0;i<presetButtons.length;i++){presetButtons[i].setEnabled(!state.pending);UiStyle.select(presetButtons[i],state.active&&Math.abs(state.rate-presetRates[i])<.00001);}minus.setEnabled(!state.pending);plus.setEnabled(!state.pending);rate.setEnabled(!state.pending);reset.setEnabled(!state.pending);off.setEnabled(!state.pending&&state.active);off.setAlpha(off.isEnabled()?1f:.45f);updateInformation();});
        return panel;
    }
    private void speedDialog(){
        if(!targetValid){showWorkspace(false);chooseTarget();return;}
        final SpeedClient client;try{client=speedClient();}catch(Exception error){setMessage(error.getMessage());return;}
        if(client.state().staleTarget){expireTarget();return;}
        if(speedPanel!=null&&speedPanel.isShowing())return;
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Game Speed \u00b7 "+appName).setView(speedControls(client)).setNeutralButton("Overlay Controls",(d,w)->floatingControls()).setNegativeButton("Close",null).create();speedPanel=dialog;showDialog(dialog);
    }
    private void hide() { hideWorkspace(true); }

    private void updateTargetStatus(){
        if(targetStatus==null)return;
        String processName=baseAppName==null?(appName==null?"":appName):baseAppName;
        StringBuilder label=new StringBuilder(processName);
        if(showTargetArch)label.append(" [").append(getIntent().getStringExtra("architecture")).append(']');
        if(showTargetPid)label.append(" [").append(pid).append(']');
        if(showTargetSize)label.append(" [").append(getIntent().getLongExtra("rss",0)/1024).append(" MiB RSS]");
        targetStatus.setText(label.toString());
        if(gameStatus!=null){
            String game=targetGame()!=null&&targetGame().found()?targetGame().displayTitle(showTargetRegion):"";
            gameStatus.setText(game);
            updateInfoBottomVisibility();
        }
    }

    private String profileAppFor(EmulatorTools.GameId det){
        String pkg=getIntent().getStringExtra("package");
        String base=(pkg==null||pkg.isEmpty())?(baseAppName==null?appName:baseAppName):pkg;
        return det!=null&&det.found()?(base+":"+det.gameId):base;
    }

    private void refreshGameId(){
        long now=android.os.SystemClock.uptimeMillis();
        if(now-lastGameIdCheckMs<3000)return;
        lastGameIdCheckMs=now;
        worker.submit(()->{try{refreshGameIdNow();}catch(Exception ignored){}});
    }
    /** Worker-thread detection; throws when the root helper call fails. */
    private void refreshGameIdNow()throws Exception{
                // One root process returns the detection, region catalog and maps (was gameid + maps + regions).
                final String detectedKey=pid+":"+token;EmulatorTools.GameId det=EmulatorTools.detectGameIdFull(helper,pid,token);
                if(!det.regions.isEmpty()){memoryMap=MemoryView.Map.parse(det.regions);memoryMapMillis=android.os.SystemClock.uptimeMillis();}
                long detectedBank=det.bankStart;
                if(det.found()&&detectedBank==0&&memoryBytes==null&&memoryBase==0&&!det.profile.isEmpty()){
                    for(EmulatorMemory.Profile p:EmulatorMemory.PROFILES){
                        if(p.id.equals(det.profile)&&p.sizes.length>0){
                            String maps=!det.maps.isEmpty()?det.maps:new String(execute("maps","0","0",null,generation),StandardCharsets.UTF_8);
                            ArrayList<EmulatorMemory.Bank> banks=EmulatorMemory.candidates(maps,p);
                            if(!banks.isEmpty())detectedBank=banks.get(0).host;
                            break;
                        }
                    }
                }
                if(detectedBank==0&&memoryBytes==null&&memoryBase==0){
                    try{
                        MemoryView.Map map=memoryMap(generation,false);
                        MemoryView.Region first=map.nextReadable(0);
                        if(first!=null)detectedBank=first.start;
                    }catch(Exception ignored){}
                }
                final long finalBank=detectedBank;final int finalCoreOrder=det.maps.isEmpty()?-2:EmulatorMemory.coreOrder(det.maps);
                final EmulatorTools.GameId finalDet=det.found()?det:null;
                String next=det.found()?det.displayTitle(showTargetRegion):baseAppName;
                ArrayList<LiveSavedList.Entry> autoEntries=null;String autoName=null;
                if(finalDet!=null&&saved.entries.isEmpty()&&!finalDet.gameId.equals(autoLoadedProfileKey)){
                    try{
                        String targetApp=profileAppFor(finalDet);
                        EmulatorMemory.Bank bank=optionalProfileBank();
                        for(SavedProfiles.Ref ref:SavedProfiles.list(this)){
                            try{
                                SavedProfiles.Meta meta=SavedProfiles.meta(this,ref);
                                if(!(targetApp.equals(meta.pkg)||finalDet.gameId.equals(meta.gameId)))continue;
                                org.json.JSONObject profile=SavedProfiles.read(this,ref);
                                String p=profile.optString("package","");
                                {
                                    ArrayList<LiveSavedList.Entry> decoded=SavedProfiles.decode(profile,p.isEmpty()?targetApp:p,pid,token,bank);
                                    if(!decoded.isEmpty()){autoEntries=decoded;autoName=profile.optString("name",ref.name);break;}
                                }
                            }catch(Exception ignored){}
                        }
                    }catch(Exception ignored){}
                }
                final ArrayList<LiveSavedList.Entry> loadedProfile=autoEntries;
                final String loadedProfileName=autoName;
                runOnUiThread(()->{
                    if(isDestroyed())return;
                    if(!detectedKey.equals(pid+":"+token))return;detectedGame=finalDet;detectedGameFor=detectedKey;
                    if(finalCoreOrder!=-2)detectedCoreOrder=finalCoreOrder;if(!manualEndian&&(results==null||results.size()==0))byteOrder=detectedByteOrder();
                    if(next!=null&&!next.isEmpty()){appName=next;checkpoint();}
                    updateTargetStatus();
                    if(finalBank!=0&&memoryBytes==null&&memoryBase==0){
                        memoryBase=finalBank;
                        if(tab==MEMORY)readMemory(memoryBase);
                    }
                    if(loadedProfile!=null&&saved.entries.isEmpty()&&finalDet!=null){
                        autoLoadedProfileKey=finalDet.gameId;
                        saved.entries.addAll(loadedProfile);
                        persistSaved();
                        if(tab==SAVED)renderSaved();
                        setMessage("Auto-loaded profile "+loadedProfileName+" ("+loadedProfile.size()+" values; freezes off).");
                    }
                    if(tab==CHEATS&&!cheatEntries.isEmpty()){
                        int m=sortCheatsByDetectedGame(cheatEntries);
                        if(m>0)renderCheats();
                    }
                });
    }

    @Override protected void onResume() {
        super.onResume(); resumed = true; liveFault = false; setWindowAlpha(1f);if(tab==CHEATS&&rows!=null&&!cheatsCleared)loadCheats();
        if (pid != null && (autoPause || pauseWanted)) requestPause(true, false);
        if (pid != null && targetValid) refreshGameId();
    }
    @Override protected void onDialogClosed(AlertDialog dialog){if(dialog==speedPanel){speedPanel=null;if(speedClient!=null)speedClient.listen(null);if(tab==SPEED&&targetValid&&!isDestroyed())buildContent();}if(dialog.getWindow()!=null)controls.removeIf(v->inside(v,dialog.getWindow().getDecorView()));}
    private void closeLiveReader() {
        LiveReader reader = liveReader; liveReader = null; if (reader != null) reader.close();
        LiveReader freezes = freezeReader; freezeReader = null; if (freezes != null) freezes.close();
        closeRootSession();
    }
    @Override protected void onPause() { resumed = false; draggingMemoryColumns=false;memoryDragX=Float.NaN;super.onPause(); }
    @Override protected void onStop() {
        if (paused || signalPending) requestPause(false, false);
        super.onStop();
    }
    private void cycleToolbarFocus(int step){
        ArrayList<View> order=new ArrayList<>();if(targetButton!=null)order.add(targetButton);for(int destination:new int[]{SEARCH,MEMORY,SAVED,CHEATS,ANALYSIS,SPEED})if(tabs[destination]!=null)order.add(tabs[destination]);if(tabs[0]!=null)order.add(tabs[0]);if(footerBrand!=null)order.add(footerBrand);
        if(order.isEmpty())return;View focused=root==null?null:root.findFocus();int current=order.indexOf(focused);if(current<0){View active=tabs[tab];current=order.indexOf(active);if(current<0)current=0;}
        View next=order.get(Math.floorMod(current+step,order.size()));if(next==targetButton){next.setFocusableInTouchMode(true);next.requestFocus();return;}if(next==footerBrand){next.setFocusableInTouchMode(true);next.requestFocus();return;}
        int destination=next==tabs[0]?0:-1;for(int candidate:new int[]{SEARCH,MEMORY,SAVED,CHEATS,ANALYSIS,SPEED})if(next==tabs[candidate])destination=candidate;if(destination!=tab)showTab(destination);else{next.setFocusableInTouchMode(true);next.requestFocus();}
    }
    private boolean inlineEditing;
    private long inlineAddress;
    private int inlineKind,inlineDigit;
    private char[] inlineChars;
    private byte[] inlineBefore;
    private boolean inlineHex;private int inlineByteOrder;
    private String inlineXorKey="";
    private String inlineStatusText(){
        StringBuilder sb=new StringBuilder("Inline: ");
        for(int i=0;i<inlineChars.length;i++){
            if(i==inlineDigit)sb.append('[').append(inlineChars[i]).append(']');
            else sb.append(inlineChars[i]);
        }
        sb.append("  (◄► digit · ▲▼ value · Y Save · A Full · B Cancel)");
        return sb.toString();
    }
    private boolean isEditableDigit(char c){return (c>='0'&&c<='9')||(inlineHex&&((c>='A'&&c<='F')||(c>='a'&&c<='f')));}
    private void startInlineEdit(){
        if(tab==MEMORY){
            if(memoryBytes==null)return;
            int kind=memoryFormat==MemoryView.BYTES?0:memoryKind;int w=LiveValue.WIDTHS[kind];
            if(memorySelected<0||memorySelected+w>memoryBytes.length||!MemoryView.allValid(memoryValid,memorySelected,w)){setMessage("Selected bytes are unreadable.");return;}
            inlineAddress=memoryBase+memorySelected;inlineKind=kind;inlineBefore=Arrays.copyOfRange(memoryBytes,memorySelected,memorySelected+w);
            inlineByteOrder=byteOrder;inlineXorKey="";inlineHex=!memoryDecimal&&memoryFormat==MemoryView.BYTES;
        }else if(tab==SEARCH){
            if(results==null||selected<0||selected>=results.size())return;
            inlineAddress=results.address(selected);inlineKind=results.kind(selected);inlineBefore=results.value(selected);
            inlineByteOrder=byteOrder;inlineXorKey=encrypted?xorKey:"";inlineHex=false;
        }else return;
        String text=inlineHex?String.format(Locale.ROOT,"%02X",inlineBefore[0]&255):LiveValue.display(inlineBefore,inlineKind,inlineAddress,signed,inlineByteOrder,inlineXorKey);
        if((inlineKind==4||inlineKind==5)&&text.indexOf('E')>=0)try{text=new java.math.BigDecimal(text).toPlainString();}catch(RuntimeException ignored){}
        inlineChars=text.toCharArray();
        inlineDigit=-1;
        for(int i=inlineChars.length-1;i>=0;i--)if(isEditableDigit(inlineChars[i])&&(inlineHex||indexOfDot()<0||i<indexOfDot())){inlineDigit=i;break;}
        if(inlineDigit<0)for(int i=0;i<inlineChars.length;i++)if(isEditableDigit(inlineChars[i])){inlineDigit=i;break;}
        if(inlineDigit<0){setMessage("This value cannot be edited inline.");return;}
        inlineEditing=true;
        refreshInline();
    }
    private int indexOfDot(){for(int i=0;i<inlineChars.length;i++)if(inlineChars[i]=='.')return i;return -1;}
    private MemoryRowButton inlinePreviewRow;
    /** Shows the pending value in the status line and in the focused Memory Browser cell. */
    private void refreshInline(){
        setMessage(inlineStatusText());
        if(tab!=MEMORY||root==null)return;
        View focus=root.findFocus();MemoryRowButton row=focus instanceof MemoryRowButton?(MemoryRowButton)focus:null;
        if(inlinePreviewRow!=null&&inlinePreviewRow!=row)inlinePreviewRow.setPreview(-1,0,null);
        inlinePreviewRow=row;if(row!=null)row.setPreview(inlineAddress,inlineBefore.length,new String(inlineChars));
    }
    private void endInline(){inlineEditing=false;if(inlinePreviewRow!=null){inlinePreviewRow.setPreview(-1,0,null);inlinePreviewRow=null;}}
    /** Place value (power of the radix) of the digit at {@code index}. */
    private int inlineExponent(int index){
        int dot=inlineHex?-1:indexOfDot();int end=dot<0?inlineChars.length:dot;int e=0;
        if(index<end){for(int i=index+1;i<end;i++)if(isEditableDigit(inlineChars[i]))e++;return e;}
        for(int i=dot+1;i<=index;i++)if(isEditableDigit(inlineChars[i]))e--;return e;
    }
    private int inlineIndexFor(int exponent){int best=-1,bestGap=Integer.MAX_VALUE;for(int i=0;i<inlineChars.length;i++)if(isEditableDigit(inlineChars[i])){int gap=Math.abs(inlineExponent(i)-exponent);if(gap<bestGap){best=i;bestGap=gap;}}return best;}
    private boolean inlineFloat(){return inlineKind==4||inlineKind==5;}
    private void moveInlineDigit(int step){
        int n=inlineChars.length;
        for(int idx=inlineDigit+step;idx>=0&&idx<n;idx+=step)if(isEditableDigit(inlineChars[idx])){inlineDigit=idx;refreshInline();return;}
        if(step<0&&!inlineHex){
            // Past the leading digit: add a zero so a larger value can be dialed in.
            int sign=inlineChars.length>0&&inlineChars[0]=='-'?1:0;int digits=0;int dot=indexOfDot();for(int i=sign;i<(dot<0?n:dot);i++)digits++;
            int limit=inlineFloat()?(inlineKind==4?39:309):BigInteger.ONE.shiftLeft(inlineBefore.length*8).toString().length();
            if(digits<limit){String text=new String(inlineChars);inlineChars=(text.substring(0,sign)+"0"+text.substring(sign)).toCharArray();inlineDigit=sign;refreshInline();}
        }
    }
    /** Adds delta × the selected digit's place value to the whole number, carrying into neighboring digits. */
    private void stepInlineDigit(int delta){
        if(inlineDigit<0||inlineDigit>=inlineChars.length)return;
        int exponent=inlineExponent(inlineDigit);String text=new String(inlineChars);String next;
        try{
            if(inlineHex){int bits=inlineBefore.length*8;BigInteger mod=BigInteger.ONE.shiftLeft(bits);BigInteger v=new BigInteger(text,16).add(BigInteger.valueOf(delta).shiftLeft(4*exponent)).mod(mod);next=String.format(Locale.ROOT,"%0"+(inlineBefore.length*2)+"X",v);}
            else if(inlineFloat()){
                java.math.BigDecimal v=new java.math.BigDecimal(text).add(java.math.BigDecimal.valueOf(delta).scaleByPowerOfTen(exponent));
                next=v.toPlainString();LiveValue.encode(next,inlineKind,inlineAddress);
            }else{
                int bits=inlineBefore.length*8;BigInteger v=new BigInteger(text).add(BigInteger.TEN.pow(exponent).multiply(BigInteger.valueOf(delta)));
                BigInteger min=signed?BigInteger.ONE.shiftLeft(bits-1).negate():BigInteger.ZERO,max=signed?BigInteger.ONE.shiftLeft(bits-1).subtract(BigInteger.ONE):BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);
                if(v.compareTo(min)<0)v=min;if(v.compareTo(max)>0)v=max;
                int width=text.startsWith("-")?text.length()-1:text.length();String digits=v.abs().toString();
                while(digits.length()<width&&digits.length()<=exponent)digits="0"+digits;
                next=(v.signum()<0?"-":"")+digits;
            }
        }catch(RuntimeException e){return;}
        inlineChars=next.toCharArray();int idx=inlineIndexFor(exponent);if(idx>=0)inlineDigit=idx;
        refreshInline();
    }
    private void commitInlineEdit(){
        endInline();
        String text=new String(inlineChars);
        try{
            byte[] after=inlineHex?new byte[]{(byte)Integer.parseInt(text,16)}:LiveValue.encode(text,inlineKind,inlineAddress,inlineByteOrder,inlineXorKey);
            if(Arrays.equals(after,inlineBefore)){setMessage("Value unchanged.");return;}
            ArrayList<Edit> edits=new ArrayList<>();
            edits.add(new Edit(inlineAddress,inlineKind,inlineBefore,after,inlineByteOrder,inlineXorKey));
            applyEdits(edits,true,"Writing Inline Value…");
        }catch(Exception e){setMessage("Invalid value: "+text);}
    }
    @Override public boolean onKeyDown(int code, android.view.KeyEvent event) {
        if(!inlineEditing&&tab==MEMORY&&memoryFormat==MemoryView.BYTES&&memoryAdapter!=null&&!busy){
            if(code==android.view.KeyEvent.KEYCODE_BUTTON_X){draggingMemoryColumns=true;return true;}
            if(draggingMemoryColumns&&(code==android.view.KeyEvent.KEYCODE_DPAD_LEFT||code==android.view.KeyEvent.KEYCODE_DPAD_RIGHT)){
                shiftMemoryColumns(code==android.view.KeyEvent.KEYCODE_DPAD_LEFT?-1:1);
                return true;
            }
        }
        if(inlineEditing){
            // Held D-pad repeats keep adjusting the value instead of falling through to list scrolling.
            if(code==android.view.KeyEvent.KEYCODE_DPAD_UP){stepInlineDigit(1);return true;}
            if(code==android.view.KeyEvent.KEYCODE_DPAD_DOWN){stepInlineDigit(-1);return true;}
            if(code==android.view.KeyEvent.KEYCODE_DPAD_LEFT){moveInlineDigit(-1);return true;}
            if(code==android.view.KeyEvent.KEYCODE_DPAD_RIGHT){moveInlineDigit(1);return true;}
            if(event.getRepeatCount()!=0)return true;
            if(code==android.view.KeyEvent.KEYCODE_BUTTON_START||code==android.view.KeyEvent.KEYCODE_ENTER||code==android.view.KeyEvent.KEYCODE_BUTTON_Y){commitInlineEdit();return true;}
            if(code==android.view.KeyEvent.KEYCODE_BUTTON_B||code==android.view.KeyEvent.KEYCODE_BACK){endInline();setMessage("Inline edit canceled.");return true;}
            if(code==android.view.KeyEvent.KEYCODE_BUTTON_A||code==android.view.KeyEvent.KEYCODE_DPAD_CENTER){endInline();if(tab==MEMORY)editMemory();else if(tab==SEARCH)editAddressGroup(selected);return true;}
        }
        if(code==102||code==103){if(service.controllerModifierHeld()||event.getRepeatCount()!=0)return true;cycleToolbarFocus(code==102?-1:1);return true;}
        if(event.getRepeatCount()==0&&triggerSavedHotkey(code,event.getMetaState()))return true;
        if(event.getRepeatCount()==0){if(code==131){revertLast();return true;}if(code==132){redoLast();return true;}if(code==105){clearActiveTab();return true;}if(code>=133&&code<=137){int destination=new int[]{SEARCH,MEMORY,SAVED,CHEATS,0}[code-133];boolean again=destination==SEARCH&&tab==SEARCH;showTab(destination);if(again)searchDialog();return true;}if(code==140){showTab(ANALYSIS);return true;}if(code==138||code==139){pageStep(code==138?-1:1);return true;}}

        if ((code == android.view.KeyEvent.KEYCODE_BUTTON_B || code == android.view.KeyEvent.KEYCODE_BACK) && event.getRepeatCount() == 0) {
            if (busy) cancel();
            else if (tab != SEARCH) showTab(SEARCH);
            else hide();
            return true;
        }
        if (code == android.view.KeyEvent.KEYCODE_BUTTON_Y && event.getRepeatCount() == 0 && !busy) {
            if(tab==MEMORY||(tab==SEARCH&&checked.isEmpty()))startInlineEdit();
            else editSelection();
            return true;
        }
        return super.onKeyDown(code, event);
    }
    @Override public boolean onKeyUp(int code,android.view.KeyEvent event){
        if(code==android.view.KeyEvent.KEYCODE_BUTTON_X&&draggingMemoryColumns){
            draggingMemoryColumns=false;memoryDragX=Float.NaN;return true;
        }
        return super.onKeyUp(code,event);
    }
    @Override protected void onDestroy() {
        if(speedClient!=null){speedClient.close();speedClient=null;}generation++;for(String id:new ArrayList<>(cheatHeld.keySet()))stopCheat(id);closeLiveReader(); handler.removeCallbacksAndMessages(null);
        for (LiveSavedList.Entry entry : saved == null ? Collections.<LiveSavedList.Entry>emptyList() : saved.entries) entry.held = null;
        Process process = running; if (process != null) process.destroyForcibly();
        removeBubble();
        if (pid != null && (paused || signalPending)) requestPause(false, false);
        signals.shutdown(); worker.shutdownNow(); liveWorker.shutdownNow(); pageLoader.shutdownNow(); super.onDestroy();
    }
}

