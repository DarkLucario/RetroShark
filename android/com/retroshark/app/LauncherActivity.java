package com.retroshark.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.hardware.display.DisplayManager;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Display;
import android.view.Gravity;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;

public final class LauncherActivity extends Activity {
    private String blankCheat="";
    /** Diagnostics files staged by the live workspace and exportable through the document picker. */
    static final String[] STAGED_EXPORTS={"retroshark-regions.log","retroshark-logcat.txt","retroshark-gg-export.lua","retroshark-session.zip","retroshark-trainer.lua","retroshark-export.ct"},STAGED_IMPORTS={"gg-list-import.txt","retroshark-session-import.zip","script-run.lua","retroshark-ct-import.ct","retroshark-symbols.txt","retroshark-types.json","retroshark-structures.ct"};private String pendingExport,pendingImport;
    private void chooseProfileDirectory(){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION),34);}
    private void cheatLibraryAction(String action){
        if("directory".equals(action)){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION),31);}
        else if("database".equals(action)){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),32);}
        else if("blank".equals(action)){new android.app.AlertDialog.Builder(this).setTitle("New Cheat File").setItems(CheatLibrary.FORMATS,(d,i)->{blankCheat=CheatLibrary.template(i);Intent create=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"Untitled"+CheatLibrary.extension(i));String tree=getSharedPreferences("cheat-library",0).getString("tree","");if(!tree.isEmpty()){Uri folder=Uri.parse(tree);create.putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI,android.provider.DocumentsContract.buildDocumentUriUsingTree(folder,android.provider.DocumentsContract.getTreeDocumentId(folder)));}startActivityForResult(create,33);}).setNegativeButton("Cancel",null).show();}
    }
    private Button importCheatButton,importProfileButton;
    private static final int EXPORT_EDITOR = 10;
    private static final int EXPORT_OVERLAY = 11;
    private static final int IMPORT_CWCHEAT = 12;
    private static final int IMPORT_BINARY = 13;
    private static final int EXPORT_BINARY = 14;
    private static final int IMPORT_PROFILE = 15;
    private static final int EXPORT_PROFILE = 16;
    private static final int IMPORT_LUA = 17;
    private static final int EXPORT_CWCHEAT = 18;
    private static final int EXPORT_RANGE = 19;
    private static final int EXPORT_LUA = 20, IMPORT_LIST = 21, EXPORT_LIST = 22;
    private static final int MAX_CWCHEAT_BYTES = 16 * 1024 * 1024;
    @Override public void onCreate(Bundle state) {
        UiStyle.applyTheme(this);
        super.onCreate(state);pickerWorker.submit(()->CheatLibrary.removeLegacyDefaults(this));if(!LiveOverlayService.active)SessionAttachment.clear(getFilesDir());if(state!=null)blankCheat=state.getString("blankCheat","");
        setTitle("RetroShark");
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER);
        layout.setBackgroundColor(UiStyle.WINDOW);
        getWindow().setStatusBarColor(UiStyle.WINDOW);
        getWindow().setNavigationBarColor(UiStyle.WINDOW);
        int padding = UiStyle.dp(this, 20);
        layout.setPadding(padding, padding, padding, padding);
        TextView title = new TextView(this);
        title.setText("RetroShark");
        title.setTextSize(24);
        title.setTextColor(UiStyle.WHITE);
        LinearLayout brand = new LinearLayout(this);
        brand.setGravity(Gravity.CENTER);
        ImageView logo = new ImageView(this);
        logo.setImageResource(getApplicationInfo().icon);
        logo.setImportantForAccessibility(android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams logoParams = new LinearLayout.LayoutParams(
                UiStyle.dp(this, 48), UiStyle.dp(this, 48));
        logoParams.rightMargin = UiStyle.dp(this, 8);
        brand.addView(logo, logoParams);
        brand.addView(title);
        LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        titleParams.bottomMargin = UiStyle.dp(this, 12);
        layout.addView(brand, titleParams);
        Button editor = new Button(this);
        editor.setText("Process Window");
        UiStyle.styleButton(this, editor);
        editor.setOnClickListener(view -> launchUnifiedPicker());

        Display current = getDisplay();
        ArrayList<Display> displays = new ArrayList<>();
        DisplayManager displayManager = getSystemService(DisplayManager.class);
        for (Display candidate : displayManager.getDisplays()) {
            if (candidate.getDisplayId() == Display.DEFAULT_DISPLAY ||
                    (candidate.getFlags() & Display.FLAG_PRESENTATION) != 0) {
                displays.add(candidate);
            }
        }
        if (displays.stream().noneMatch(candidate -> candidate.getDisplayId() == current.getDisplayId())) {
            displays.add(current);
        }
        displays.sort((first, second) -> Boolean.compare(
                first.getDisplayId() != Display.DEFAULT_DISPLAY,
                second.getDisplayId() != Display.DEFAULT_DISPLAY));
        RadioGroup screen = new RadioGroup(this);
        screen.setOrientation(RadioGroup.HORIZONTAL);
        if (displays.size() > 1) {
            int selectedScreenId = 1;
            for (int index = 0; index < displays.size(); index++) {
                Display candidate = displays.get(index);
                RadioButton choice = new RadioButton(this);
                choice.setId(index + 1);
                choice.setText(candidate.getDisplayId() == Display.DEFAULT_DISPLAY ? "Main screen" : "Second screen");
                choice.setTextColor(UiStyle.WHITE);
                choice.setButtonTintList(UiStyle.radioTint());
                choice.setBackground(UiStyle.rounded(this, UiStyle.TOOLBAR));
                choice.setGravity(Gravity.CENTER);
                choice.setPadding(UiStyle.dp(this, 10), UiStyle.dp(this, 4),
                        UiStyle.dp(this, 12), UiStyle.dp(this, 4));
                LinearLayout.LayoutParams choiceParams = new LinearLayout.LayoutParams(
                        UiStyle.dp(this, 148), UiStyle.dp(this, 40));
                choiceParams.setMargins(UiStyle.dp(this, 4), 0, UiStyle.dp(this, 4), 0);
                screen.addView(choice, choiceParams);
                if (candidate.getDisplayId() == current.getDisplayId()) selectedScreenId = choice.getId();
            }
            screen.check(selectedScreenId);
            screen.setOnCheckedChangeListener((group, checkedId) -> updateScreenChoices(group, checkedId));
            updateScreenChoices(screen, selectedScreenId);
            TextView screenLabel = new TextView(this);
            screenLabel.setText("Overlay screen");
            screenLabel.setTextColor(UiStyle.WHITE);
            LinearLayout.LayoutParams screenLabelParams = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            screenLabelParams.topMargin = UiStyle.dp(this, 12);
            layout.addView(screenLabel, screenLabelParams);
            LinearLayout.LayoutParams screenParams = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            screenParams.topMargin = UiStyle.dp(this, 6);
            layout.addView(screen, screenParams);
        }
        Button overlay = new Button(this);
        overlay.setText("Local overlay");
        UiStyle.styleButton(this, overlay);
        overlay.setOnClickListener(view -> startOverlay(displays.get(
                Math.max(0, screen.getCheckedRadioButtonId() - 1)).getDisplayId()));
        layout.addView(actionPair(editor, overlay), fullButtonParams());
        Button export = new Button(this);
        export.setText("Export demo data");
        UiStyle.styleButton(this, export);
        export.setOnClickListener(view -> new AlertDialog.Builder(this)
                .setTitle("Export demo data")
                .setItems(new String[] {"Standalone editor", "Overlay"}, (dialog, choice) ->
                        chooseExportLocation(choice == 0 ? EXPORT_EDITOR : EXPORT_OVERLAY))
                .show());
        Button importCheat = new Button(this);importCheatButton=importCheat;
        importCheat.setText("Import CWCheat file");
        UiStyle.styleButton(this, importCheat);
        importCheat.setOnClickListener(view -> startActivityForResult(
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"), IMPORT_CWCHEAT));
        LinearLayout cwActions = new LinearLayout(this);
        cwActions.addView(importCheat, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        Button exportCw = new Button(this);
        exportCw.setText("Export CWCheat entry");
        UiStyle.styleButton(this, exportCw);
        exportCw.setOnClickListener(view -> {
            if (!new File(getFilesDir(), "retroshark-export.ini").isFile()) {
                Toast.makeText(this, "Prepare an entry for export in the CWCheat screen first.", Toast.LENGTH_SHORT).show();
                return;
            }
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain")
                    .putExtra(Intent.EXTRA_TITLE, "retroshark-entry.ini"), EXPORT_CWCHEAT);
        });
        LinearLayout.LayoutParams cwParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        cwParams.leftMargin = UiStyle.dp(this, 8);
        cwActions.addView(exportCw, cwParams);
        layout.addView(cwActions, fullButtonParams());
        LinearLayout fileActions = new LinearLayout(this);
        Button openBinary = new Button(this);
        openBinary.setText("Import binary");
        UiStyle.styleButton(this, openBinary);
        openBinary.setOnClickListener(view -> {
            if (workspace().isFile()) {
                new AlertDialog.Builder(this).setTitle("Replace working copy?")
                        .setMessage("Export the current copy first if you want to keep its edits.")
                        .setPositiveButton("Choose file", (dialog, which) -> openBinaryPicker())
                        .setNegativeButton("Cancel", null).show();
            } else { openBinaryPicker(); }
        });
        fileActions.addView(openBinary, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        Button saveBinary = new Button(this);
        saveBinary.setText("Export binary / range");
        UiStyle.styleButton(this, saveBinary);
        saveBinary.setOnClickListener(view -> {
            boolean hasWorkspace = workspace().isFile();
            boolean hasRange = new File(getFilesDir(), "retroshark-range.bin").isFile();
            if (hasWorkspace && hasRange) {
                new AlertDialog.Builder(this).setTitle("Export bytes")
                        .setItems(new String[]{"Full working copy", "Prepared range"},
                            (dialog, index) -> chooseByteExport(index == 0 ? EXPORT_BINARY : EXPORT_RANGE))
                        .show();
            } else if (hasRange || hasWorkspace) {
                chooseByteExport(hasRange ? EXPORT_RANGE : EXPORT_BINARY);
            } else {
                Toast.makeText(this, "Import a binary file or prepare a range first.", Toast.LENGTH_SHORT).show();
            }
        });
        LinearLayout.LayoutParams saveParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        saveParams.leftMargin = UiStyle.dp(this, 8);
        fileActions.addView(saveBinary, saveParams);
        layout.addView(fileActions, fullButtonParams());
        LinearLayout profileActions = new LinearLayout(this);
        Button importProfile = new Button(this);importProfileButton=importProfile;
        importProfile.setText("Import RetroArch .cht");
        UiStyle.styleButton(this, importProfile);
        importProfile.setOnClickListener(view -> {
            if (profile().isFile()) {
                new AlertDialog.Builder(this).setTitle("Replace cheat profile?")
                        .setMessage("Export the current profile first if you want to keep its rules.")
                        .setPositiveButton("Choose file", (dialog, which) -> openDocumentPicker(IMPORT_PROFILE))
                        .setNegativeButton("Cancel", null).show();
            } else { openDocumentPicker(IMPORT_PROFILE); }
        });
        profileActions.addView(importProfile, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        Button exportProfile = new Button(this);
        exportProfile.setText("Export .cht profile");
        UiStyle.styleButton(this, exportProfile);
        exportProfile.setOnClickListener(view -> {
            if (!profile().isFile()) {
                Toast.makeText(this, "Import a profile or save a byte as a rule first.", Toast.LENGTH_SHORT).show();
                return;
            }
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE, "retroshark-profile.cht"), EXPORT_PROFILE);
        });
        LinearLayout.LayoutParams profileParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        profileParams.leftMargin = UiStyle.dp(this, 8);
        profileActions.addView(exportProfile, profileParams);
        layout.addView(profileActions, fullButtonParams());
        Button importLua = new Button(this);
        importLua.setText("Lua scripts");
        UiStyle.styleButton(this, importLua);
        importLua.setOnClickListener(view -> {
            if (new File(getFilesDir(), "retroshark-patch.lua").isFile()) {
                new AlertDialog.Builder(this).setTitle("Lua scripts")
                        .setItems(new String[]{"Import script", "Export recorded patch"}, (dialog, index) -> {
                            if (index == 0) {
                                openDocumentPicker(IMPORT_LUA);
                            } else {
                                startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                                        .addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain")
                                        .putExtra(Intent.EXTRA_TITLE, "retroshark-patch.lua"), EXPORT_LUA);
                            }
                        }).show();
            } else { openDocumentPicker(IMPORT_LUA); }
        });
        layout.addView(actionPair(export, importLua), fullButtonParams());
        Button lists = new Button(this);
        lists.setText("Saved lists");
        UiStyle.styleButton(this, lists);
        lists.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle("Saved lists")
                .setItems(new String[]{"Import list", "Export staged selection"}, (d, index) -> {
                    if (index == 0) openDocumentPicker(IMPORT_LIST);
                    else if (new File(getFilesDir(), "list-export.ds").isFile()) {
                        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("text/plain")
                            .addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE, "retroshark-list.ds"), EXPORT_LIST);
                    } else Toast.makeText(this,"Select entries and stage the export in Saved entries.",Toast.LENGTH_LONG).show();
                }).show());
        layout.addView(lists, fullButtonParams());
        Button live=new Button(this);
        live.setText("Local file / demo editor");
        UiStyle.styleButton(this,live);
        live.setOnClickListener(v->startActivity(new Intent(this,EditorActivity.class)));
        layout.addView(live,fullButtonParams());
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(UiStyle.WINDOW);
        scroll.setFillViewport(true);
        scroll.addView(layout);
        Button generated=new Button(this);generated.setText("Export generated cheat");generated.setOnClickListener(v->{
            if(!new File(getFilesDir(),"retroshark-generated-cheat.txt").isFile()){Toast.makeText(this,"Generate and stage a cheat from a validated RAM profile first.",Toast.LENGTH_LONG).show();return;}
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"retroshark-generated-cheat.txt"),24);
        });
        Button dump=new Button(this);dump.setText("Export Memory Dump");dump.setOnClickListener(v->{if(!new File(getFilesDir(),"live-memory-dump.bin").isFile()){Toast.makeText(this,"Stage a dump from Memory actions first.",Toast.LENGTH_LONG).show();return;}startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE,"live-memory-dump.bin"),26);});
        if(state==null&&getIntent().getBooleanExtra("profileDirectory",false))getWindow().getDecorView().post(this::chooseProfileDirectory);if(state==null&&getIntent().hasExtra("importStaged"))getWindow().getDecorView().post(()->importStaged(getIntent().getStringExtra("importStaged")));if(state==null&&getIntent().hasExtra("exportStaged"))getWindow().getDecorView().post(()->exportStaged(getIntent().getStringExtra("exportStaged")));if(state==null&&getIntent().hasExtra("cheatLibraryAction"))getWindow().getDecorView().post(()->cheatLibraryAction(getIntent().getStringExtra("cheatLibraryAction")));Button[] actionButtons={live,overlay,openBinary,saveBinary,importCheat,exportCw,importProfile,exportProfile,importLua,lists,export,generated,dump};for(int i=0;i<actionButtons.length;i++)localActions.put(LOCAL_ACTION_KEYS[i],actionButtons[i]);buildStartScreen();if(state==null&&getIntent().hasExtra("localAction"))getWindow().getDecorView().post(()->runLocalAction(getIntent().getStringExtra("localAction")));if(state==null&&getIntent().getBooleanExtra("settings",false))getWindow().getDecorView().post(()->showSettings(true));if(getIntent().getBooleanExtra("importCheat",false))importCheat.post(()->importCheat.performClick());if(getIntent().getBooleanExtra("importProfile",false))importProfile.post(()->importProfile.performClick());
        if(state==null&&!isFileIntent(getIntent()))launchUnifiedPicker();

    }
    private boolean isFileIntent(Intent intent){
        return intent!=null&&(intent.getBooleanExtra("files",false)||intent.getBooleanExtra("profileDirectory",false)||intent.hasExtra("importStaged")||intent.hasExtra("exportStaged")||intent.hasExtra("cheatLibraryAction")||intent.hasExtra("localAction")||intent.getBooleanExtra("importProfile",false)||intent.getBooleanExtra("importCheat",false)||intent.getBooleanExtra("settings",false));
    }
    private void launchUnifiedPicker(){
        if(!Settings.canDrawOverlays(this)){
            startActivityForResult(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,Uri.parse("package:"+getPackageName())),23);return;
        }
        int displayId=getSharedPreferences("overlay-screen",MODE_PRIVATE).getInt("id",0);
        startForegroundService(new Intent(this,LiveOverlayService.class).setAction("choose").putExtra(LiveOverlayService.DISPLAY_ID,displayId));
        moveTaskToBack(true);
    }

    /** Local-editor transfers formerly in the launcher menu; Settings → Storage starts them by key. */
    static final String[] LOCAL_ACTION_KEYS={"editor","overlay","importBinary","exportBinary","importCw","exportCw","importCht","exportCht","lua","lists","exportDemo","exportGenerated","exportDump"};
    static final String[] LOCAL_ACTION_LABELS={"Local File Editor","Local Overlay","Import Binary","Export Binary / Range","Import CWCheat File","Export CWCheat Entry","Import RetroArch .cht","Export .cht Profile","Lua Scripts","Saved Lists (.ds)","Export Demo Data","Export Generated Cheat","Export Memory Dump"};
    /** Number of LOCAL_ACTION_KEYS shown as Storage buttons; the last two start right after the workspace stages them. */
    static final int LOCAL_ACTION_MENU=11;
    private final java.util.LinkedHashMap<String,Button> localActions=new java.util.LinkedHashMap<>();
    private void runLocalAction(String key){Button action=key==null?null:localActions.get(key);if(action!=null)action.performClick();}
    private final java.util.concurrent.ExecutorService pickerWorker=java.util.concurrent.Executors.newSingleThreadExecutor();
    private final android.os.Handler pickerTicks=new android.os.Handler(android.os.Looper.getMainLooper());
    private int pickerGeneration,selectedDisplay,settingsSection;private boolean pickerLoading,settingsShown,pickerResumed;private String processSignature="";
    private LinearLayout processRows,listArea,settingsArea;private PullRefresh processPull;private Button settingsButton;
    private TextView processStatus;
    private final ArrayList<ProcessCatalog.Entry> cachedProcesses = new ArrayList<>();
    private Intent pendingTarget;
    private final Runnable liveProcesses=new Runnable(){@Override public void run(){pickerTicks.removeCallbacks(this);if(isFinishing())return;if(pickerResumed&&!settingsShown)loadStartProcesses(false);pickerTicks.postDelayed(this,4000);}};
    private LinearLayout.LayoutParams stripCell(){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(UiStyle.dp(this,50),UiStyle.dp(this,46));p.topMargin=UiStyle.dp(this,3);p.bottomMargin=UiStyle.dp(this,3);return p;}
    private void buildStartScreen() {
        LinearLayout page=new LinearLayout(this);page.setOrientation(LinearLayout.HORIZONTAL);page.setBackgroundColor(UiStyle.WINDOW);
        int pad=UiStyle.dp(this,12);page.setPadding(pad,pad,pad,pad);
        ArrayList<Display> screens=new ArrayList<>();
        for(Display d:getSystemService(DisplayManager.class).getDisplays())if(d.getDisplayId()==0||(d.getFlags()&Display.FLAG_PRESENTATION)!=0)screens.add(d);
        screens.sort((a,b)->Integer.compare(a.getDisplayId(),b.getDisplayId()));
        selectedDisplay=getSharedPreferences("overlay-screen",MODE_PRIVATE).getInt("id",0);
        if(screens.size()<2&&selectedDisplay!=0){selectedDisplay=0;getSharedPreferences("overlay-screen",MODE_PRIVATE).edit().putInt("id",0).apply();}
        LinearLayout leftStrip=new LinearLayout(this);leftStrip.setOrientation(LinearLayout.VERTICAL);leftStrip.setGravity(Gravity.CENTER_HORIZONTAL);
        android.widget.ImageButton blankTarget=new android.widget.ImageButton(this);
        blankTarget.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));blankTarget.setAlpha(0.45f);blankTarget.setEnabled(false);blankTarget.setFocusable(false);
        blankTarget.setContentDescription("No app attached");blankTarget.setStateListAnimator(null);blankTarget.setElevation(0);
        leftStrip.addView(blankTarget,stripCell());
        leftStrip.addView(new android.view.View(this),new LinearLayout.LayoutParams(1,0,1));
        Button peek=UiIcons.button(this,UiIcons.EYE,"Hold to peek",()->{});
        peek.setStateListAnimator(null);peek.setElevation(0);peek.setFocusableInTouchMode(true);
        peek.setOnKeyListener((v,code,event)->{if(code==android.view.KeyEvent.KEYCODE_BUTTON_A||code==android.view.KeyEvent.KEYCODE_DPAD_CENTER||code==android.view.KeyEvent.KEYCODE_ENTER){page.setAlpha(event.getAction()==android.view.KeyEvent.ACTION_DOWN?0.05f:1f);return true;}return false;});
        peek.setOnFocusChangeListener((v,on)->{UiStyle.select(peek,false);if(!on)page.setAlpha(1f);});
        peek.setOnTouchListener((v,e)->{
            if(e.getActionMasked()==android.view.MotionEvent.ACTION_DOWN){v.requestFocus();page.setAlpha(0.05f);return true;}
            if(e.getActionMasked()==android.view.MotionEvent.ACTION_UP||e.getActionMasked()==android.view.MotionEvent.ACTION_CANCEL){page.setAlpha(1f);v.performClick();return true;}
            return true;
        });
        leftStrip.addView(peek,stripCell());
        LinearLayout.LayoutParams leftStripSize=new LinearLayout.LayoutParams(UiStyle.dp(this,50),-1);leftStripSize.rightMargin=UiStyle.dp(this,10);
        page.addView(leftStrip,leftStripSize);
        LinearLayout main=new LinearLayout(this);main.setOrientation(LinearLayout.VERTICAL);
        TextView brand=new TextView(this);brand.setText("RetroShark");brand.setTextColor(UiStyle.WHITE);brand.setTextSize(23);brand.setGravity(Gravity.CENTER);
        LinearLayout brandGroup=new LinearLayout(this);brandGroup.setGravity(Gravity.CENTER);
        ImageView mark=new ImageView(this);mark.setImageResource(getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName()));mark.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams markSize=new LinearLayout.LayoutParams(UiStyle.dp(this,36),UiStyle.dp(this,36));markSize.rightMargin=UiStyle.dp(this,8);brandGroup.addView(mark,markSize);brandGroup.addView(brand);
        LinearLayout.LayoutParams brandSize=new LinearLayout.LayoutParams(-1,UiStyle.dp(this,46));brandSize.bottomMargin=UiStyle.dp(this,6);main.addView(brandGroup,brandSize);
        listArea=new LinearLayout(this);listArea.setOrientation(LinearLayout.VERTICAL);
        processStatus=new TextView(this);processStatus.setTextColor(UiStyle.WHITE);processStatus.setTextSize(15);processStatus.setVisibility(android.view.View.GONE);
        listArea.addView(processStatus,new LinearLayout.LayoutParams(-1,-2));
        processPull=new PullRefresh(this,()->loadStartProcesses(true));processRows=new LinearLayout(this);processRows.setOrientation(LinearLayout.VERTICAL);processPull.scroll.addView(processRows);
        listArea.addView(processPull,new LinearLayout.LayoutParams(-1,0,1));
        main.addView(listArea,new LinearLayout.LayoutParams(-1,0,1));
        settingsArea=new LinearLayout(this);settingsArea.setOrientation(LinearLayout.VERTICAL);settingsArea.setVisibility(android.view.View.GONE);
        main.addView(settingsArea,new LinearLayout.LayoutParams(-1,0,1));
        page.addView(main,new LinearLayout.LayoutParams(0,-1,1));
        LinearLayout strip=new LinearLayout(this);strip.setOrientation(LinearLayout.VERTICAL);strip.setGravity(Gravity.CENTER_HORIZONTAL);
        android.widget.ImageButton logo=new android.widget.ImageButton(this);logo.setImageResource(getResources().getIdentifier("ic_retroshark_mark","drawable",getPackageName()));
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);logo.setBackground(UiStyle.rounded(this,UiStyle.TOOLBAR));logo.setPadding(UiStyle.dp(this,4),UiStyle.dp(this,4),UiStyle.dp(this,4),UiStyle.dp(this,4));
        logo.setDefaultFocusHighlightEnabled(false);logo.setOnFocusChangeListener((v,on)->logo.setBackground(UiStyle.rounded(this,on?UiStyle.SELECTED:UiStyle.TOOLBAR)));
        logo.setContentDescription(LiveOverlayService.active?"Maximize RetroShark":"Minimize RetroShark");logo.setTooltipText(logo.getContentDescription());
        logo.setOnClickListener(v->{if(LiveOverlayService.active){startForegroundService(new Intent(this,LiveOverlayService.class).setAction("show").putExtra(LiveOverlayService.DISPLAY_ID,selectedDisplay));}moveTaskToBack(true);});
        strip.addView(logo,stripCell());
        Button refresh=UiIcons.button(this,UiIcons.REFRESH,"Refresh app list",()->{if(settingsShown)showSettings(false);loadStartProcesses(true);});strip.addView(refresh,stripCell());
        strip.addView(new android.view.View(this),new LinearLayout.LayoutParams(1,0,1));
        Button location=UiIcons.button(this,UiIcons.SCREEN_TOP,"Overlay screen",()->{});ProcessPicker.styleScreenButton(location,selectedDisplay==0);
        location.setOnClickListener(v->{
            selectedDisplay=selectedDisplay==0&&screens.size()>1?screens.get(1).getDisplayId():0;
            ProcessPicker.styleScreenButton(location,selectedDisplay==0);getSharedPreferences("overlay-screen",MODE_PRIVATE).edit().putInt("id",selectedDisplay).apply();
        });
        if(screens.size()>1)strip.addView(location,stripCell());
        Button viewMode=UiIcons.button(this,UiIcons.LIST,"Switch view",()->{});ProcessPicker.styleToggleButton(viewMode,ProcessPicker.isGrid(this));
        viewMode.setOnClickListener(v->{boolean grid=ProcessPicker.toggleGrid(this);ProcessPicker.styleToggleButton(viewMode,grid);if(settingsShown)showSettings(false);if(!cachedProcesses.isEmpty())renderStartProcesses();});
        strip.addView(viewMode,stripCell());
        settingsButton=UiIcons.button(this,UiIcons.SETTINGS,"Settings",()->showSettings(!settingsShown));strip.addView(settingsButton,stripCell());
        for(android.view.View control:new android.view.View[]{logo,refresh,location,viewMode,settingsButton}){control.setStateListAnimator(null);control.setElevation(0);}
        LinearLayout.LayoutParams stripSize=new LinearLayout.LayoutParams(UiStyle.dp(this,50),-1);stripSize.leftMargin=UiStyle.dp(this,10);page.addView(strip,stripSize);
        setContentView(page);loadStartProcesses(true);
    }
    private void showSettings(boolean show){
        settingsShown=show;if(settingsButton!=null)UiStyle.select(settingsButton,show);
        listArea.setVisibility(show?android.view.View.GONE:android.view.View.VISIBLE);settingsArea.setVisibility(show?android.view.View.VISIBLE:android.view.View.GONE);
        if(show)buildSettings();else loadStartProcesses(false);
    }
    private Button settingsButton(String label,Runnable action){Button b=new Button(this);b.setText(label);UiStyle.styleButton(this,b);b.setOnClickListener(v->action.run());return b;}
    private void settingsCheck(LinearLayout parent,String label,boolean on,java.util.function.Consumer<Boolean> change){
        UiToggleButton toggle=new UiToggleButton(this,label+" · Off",label+" · On",on);
        toggle.setOnCheckedChangeListener((v,checked)->change.accept(checked));
        parent.addView(toggle);
    }
    private void choose(String title,String[] items,java.util.function.IntConsumer pick){AlertDialog dialog=new AlertDialog.Builder(this).setTitle(title).setItems(items,(d,w)->pick.accept(w)).setNegativeButton("Close",null).create();dialog.show();dialog.getWindow().setBackgroundDrawable(UiStyle.rounded(this,UiStyle.WINDOW));UiStyle.styleButton(this,dialog.getButton(AlertDialog.BUTTON_NEGATIVE));}
    /** Launcher Settings: the workspace's System / Storage / Quit tabs, limited to items that need no attached app. */
    private void buildSettings(){
        settingsArea.removeAllViews();String[] sections={"System","Storage","Quit"};LinearLayout nav=new LinearLayout(this);
        for(int i=0;i<sections.length;i++){final int destination=i;Button section=settingsButton(sections[i],()->{settingsSection=destination;buildSettings();});UiStyle.select(section,i==settingsSection);LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,UiStyle.dp(this,44),1);p.setMargins(UiStyle.dp(this,3),0,UiStyle.dp(this,3),0);nav.addView(section,p);}
        settingsArea.addView(nav);ScrollView scroll=new ScrollView(this);LinearLayout list=new LinearLayout(this);list.setOrientation(LinearLayout.VERTICAL);list.setPadding(UiStyle.dp(this,4),UiStyle.dp(this,8),UiStyle.dp(this,4),UiStyle.dp(this,8));scroll.addView(list);settingsArea.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        android.content.SharedPreferences live=getSharedPreferences("live-workspace",0);
        if(settingsSection==0){
            settingsCheck(list,"Games & emulators only",ProcessPicker.gamesEmulatorsOnly(this),on->{ProcessPicker.setGamesEmulatorsOnly(this,on);renderStartProcesses();});
            settingsCheck(list,"Hide system apps",ProcessPicker.hideSystem(this),on->{ProcessPicker.setHideSystem(this,on);renderStartProcesses();});
            settingsCheck(list,"See-through toolbars",WorkspaceWindow.seeThroughToolbars(this),on->live.edit().putBoolean("seeThroughToolbars",on).apply());
            list.addView(UiStyle.opacitySlider(this,live.getInt("opacity",94),value->live.edit().putInt("opacity",value).apply()));
            list.addView(settingsButton("Keyboard Layout: "+ValueKeyboard.modeLabel(this),()->choose("Keyboard Layout",ValueKeyboard.MODE_LABELS,w->{ValueKeyboard.setMode(this,w);buildSettings();})));
            TextView note=new TextView(this);note.setTextColor(UiStyle.WHITE);note.setTextSize(13);note.setText("Theme: "+UiStyle.THEME_NAMES[UiStyle.themeIndex(this)]+". The overlay uses these settings the next time it opens.");list.addView(note);
        }else if(settingsSection==1){
            for(int i=0;i<LOCAL_ACTION_MENU;i++){final String key=LOCAL_ACTION_KEYS[i];list.addView(settingsButton(LOCAL_ACTION_LABELS[i],()->runLocalAction(key)));}
            list.addView(settingsButton("Choose Save Profile Directory",this::chooseProfileDirectory));
            list.addView(settingsButton("Choose Cheat Directory",()->cheatLibraryAction("directory")));
            list.addView(settingsButton("Import Cheat Database (.db / .zip / text)",()->cheatLibraryAction("database")));
            list.addView(settingsButton("Create Blank Cheat File",()->cheatLibraryAction("blank")));
        }else{
            TextView note=new TextView(this);note.setTextColor(UiStyle.WHITE);note.setTextSize(15);note.setText("Exit stops freezes, unhooks the process and closes RetroShark. Saved lists and imported files are retained.");list.addView(note);
            list.addView(settingsButton("Exit RetroShark",()->LiveOverlayService.exit(this)));
        }
        for(int i=0;i<list.getChildCount();i++){LinearLayout.LayoutParams spacing=new LinearLayout.LayoutParams(-1,-2);spacing.bottomMargin=UiStyle.dp(this,6);list.getChildAt(i).setLayoutParams(spacing);}
    }
    private void renderStartProcesses() {
        if(processRows==null)return;
        String focus=ProcessPicker.focusedPid(getCurrentFocus());
        int widthPx=Math.max(processRows.getWidth(),getResources().getDisplayMetrics().widthPixels-UiStyle.dp(this,84));
        ProcessPicker.render(this,processRows,cachedProcesses,ProcessPicker.isGrid(this),widthPx,entry->attachTarget(entry.target(this).putExtra(LiveOverlayService.DISPLAY_ID,selectedDisplay)),null);
        ProcessPicker.restoreFocus(processRows,focus);
    }
    /** Reads running apps; a visible refresh shows status, a live refresh re-renders only when the list changed. */
    private void loadStartProcesses(boolean visible) {
        if(processStatus==null||pickerLoading&&!visible)return;final int request=++pickerGeneration;pickerLoading=true;
        if(visible&&cachedProcesses.isEmpty()){processStatus.setText("Reading running apps…");processStatus.setVisibility(android.view.View.VISIBLE);}
        pickerWorker.submit(()->{
            try {ArrayList<ProcessCatalog.Entry> entries=ProcessCatalog.load(this,visible);String signature=ProcessPicker.signature(entries);
                runOnUiThread(()->{
                    if(request==pickerGeneration)pickerLoading=false;
                    if(isFinishing()||request!=pickerGeneration)return;
                    processStatus.setText("");processStatus.setVisibility(android.view.View.GONE);
                    if(signature.equals(processSignature)&&!visible&&!cachedProcesses.isEmpty())return;
                    processSignature=signature;cachedProcesses.clear();cachedProcesses.addAll(entries);
                    renderStartProcesses();
                });
            }catch(Exception e){runOnUiThread(()->{if(request==pickerGeneration){pickerLoading=false;if(visible||cachedProcesses.isEmpty()){processStatus.setText("Root/process list: "+e.getMessage());processStatus.setVisibility(android.view.View.VISIBLE);}}});}
        });
    }
    private void attachTarget(Intent target) {
        if(!Settings.canDrawOverlays(this)){
            pendingTarget=target;startActivityForResult(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,Uri.parse("package:"+getPackageName())),23);return;
        }
        startForegroundService(target);
        String name=target.getStringExtra("package");
        if(name!=null){Intent launch=getPackageManager().getLaunchIntentForPackage(name);if(launch!=null)startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT|Intent.FLAG_ACTIVITY_NEW_TASK));}
        moveTaskToBack(true);
    }
    @Override protected void onSaveInstanceState(Bundle state){state.putString("blankCheat",blankCheat);super.onSaveInstanceState(state);}
    @Override protected void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);if(intent.getBooleanExtra("profileDirectory",false))chooseProfileDirectory();if(intent.hasExtra("importStaged"))getWindow().getDecorView().post(()->importStaged(intent.getStringExtra("importStaged")));if(intent.hasExtra("exportStaged"))getWindow().getDecorView().post(()->exportStaged(intent.getStringExtra("exportStaged")));if(intent.hasExtra("cheatLibraryAction"))cheatLibraryAction(intent.getStringExtra("cheatLibraryAction"));if(intent.getBooleanExtra("importProfile",false)&&importProfileButton!=null)importProfileButton.post(()->importProfileButton.performClick());if(intent.getBooleanExtra("importCheat",false)&&importCheatButton!=null)importCheatButton.post(()->importCheatButton.performClick());if(intent.hasExtra("localAction"))getWindow().getDecorView().post(()->runLocalAction(intent.getStringExtra("localAction")));if(intent.getBooleanExtra("settings",false)&&listArea!=null)showSettings(true);if((intent.getBooleanExtra("choose",false)||intent.getBooleanExtra("files",false))&&LiveOverlayService.active)startService(new Intent(this,LiveOverlayService.class).setAction("hide"));}
    private void hideSystemBars(){
        getWindow().getDecorView().setSystemUiVisibility(android.view.View.SYSTEM_UI_FLAG_FULLSCREEN|android.view.View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|android.view.View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
        android.view.WindowInsetsController controller=getWindow().getInsetsController();if(controller!=null){controller.setSystemBarsBehavior(android.view.WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);controller.hide(android.view.WindowInsets.Type.systemBars());}
    }
    @Override public void onWindowFocusChanged(boolean focused){super.onWindowFocusChanged(focused);if(focused)hideSystemBars();}
    @Override protected void onResume(){
        super.onResume();hideSystemBars();pickerResumed=true;pickerTicks.removeCallbacks(liveProcesses);pickerTicks.postDelayed(liveProcesses,4000);
        if(!isFileIntent(getIntent())&&Settings.canDrawOverlays(this)){
            if(!getSharedPreferences("live-workspace",0).getBoolean("stopped",false)&&LiveOverlayService.active&&!getIntent().getBooleanExtra("choose",false)){
                startForegroundService(new Intent(this,LiveOverlayService.class).setAction("show").putExtra(LiveOverlayService.DISPLAY_ID,getSharedPreferences("overlay-screen",0).getInt("id",0)));moveTaskToBack(true);
            }else if(!LiveOverlayService.active){
                launchUnifiedPicker();
            }
        }
    }
    @Override protected void onPause(){pickerResumed=false;pickerTicks.removeCallbacks(liveProcesses);super.onPause();}
    @Override protected void onDestroy(){pickerGeneration++;pickerTicks.removeCallbacksAndMessages(null);pickerWorker.shutdownNow();super.onDestroy();}
    private File workspace() { return new File(getFilesDir(), "retroshark-work.bin"); }

    private void chooseByteExport(int request) {
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE, request == EXPORT_RANGE ? "retroshark-range.bin" : "retroshark-edit.bin"),
                request);
    }
    private File profile() { return new File(getFilesDir(), "retroshark-profile.cht"); }

    private LinearLayout actionPair(Button first, Button second) {
        LinearLayout row = new LinearLayout(this);
        row.addView(first, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        LinearLayout.LayoutParams secondParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        secondParams.leftMargin = UiStyle.dp(this, 8);
        row.addView(second, secondParams);
        return row;
    }

    private void openBinaryPicker() {
        openDocumentPicker(IMPORT_BINARY);
    }

    private void openDocumentPicker(int requestCode) {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), requestCode);
    }

    private File snapshot(int source) {
        return new File(getFilesDir(), source == EXPORT_EDITOR ? "editor-demo.bin" : "overlay-demo.bin");
    }

    private void chooseExportLocation(int source) {
        if (!snapshot(source).isFile()) {
            Toast.makeText(this, "Save or change a demo value before exporting.", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_TITLE, source == EXPORT_EDITOR
                        ? "retroshark-editor.txt" : "retroshark-overlay.txt");
        startActivityForResult(intent, source);
    }

    private void exportStaged(String name){
        if(name==null||!Arrays.asList(STAGED_EXPORTS).contains(name)){Toast.makeText(this,"Unknown diagnostics file.",Toast.LENGTH_LONG).show();return;}
        if(!new File(getFilesDir(),name).isFile()){Toast.makeText(this,"Create the file in Settings → Diagnostics first.",Toast.LENGTH_LONG).show();return;}
        pendingExport=name;startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(name.endsWith(".zip")?"application/zip":"text/plain").putExtra(Intent.EXTRA_TITLE,name),51);
    }
    /** SL-06/SL-08: copies a chosen document into app storage (≤256 MiB) for the live workspace to load. */
    private void importStaged(String name){
        if(name==null||!Arrays.asList(STAGED_IMPORTS).contains(name)){Toast.makeText(this,"Unknown import.",Toast.LENGTH_LONG).show();return;}
        pendingImport=name;startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),52);
    }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if(requestCode==52){String name=pendingImport;pendingImport=null;if(resultCode==RESULT_OK&&data!=null&&data.getData()!=null&&name!=null){Uri uri=data.getData();pickerWorker.submit(()->{File target=new File(getFilesDir(),name),tmp=new File(getFilesDir(),name+".tmp");try(InputStream in=getContentResolver().openInputStream(uri);OutputStream out=new java.io.FileOutputStream(tmp)){if(in==null)throw new IOException("Cannot read the chosen file.");byte[] b=new byte[65536];long total=0;int n;while((n=in.read(b))!=-1){total+=n;if(total>256L*1024*1024)throw new IOException("File exceeds 256 MiB.");out.write(b,0,n);}}catch(Exception e){tmp.delete();runOnUiThread(()->Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show());return;}if(!tmp.renameTo(target)){tmp.delete();runOnUiThread(()->Toast.makeText(this,"Could not stage the file.",Toast.LENGTH_LONG).show());return;}if(name.equals("script-run.lua")){String display="script.lua";try(android.database.Cursor c=getContentResolver().query(uri,new String[]{android.provider.OpenableColumns.DISPLAY_NAME},null,null,null)){if(c!=null&&c.moveToFirst())display=c.getString(0);}catch(Exception ignored){}getSharedPreferences("scripts",0).edit().putString("staged",display).apply();}
            runOnUiThread(()->Toast.makeText(this,"Imported. Return to RetroShark → "+(name.equals("retroshark-symbols.txt")?"Analysis Tools → Symbol Database → Import Symbols.":name.equals("retroshark-types.json")?"Analysis Tools → Symbol Database → Import Type Schema.":name.equals("retroshark-structures.ct")?"Analysis Tools → Symbol Database → Import CE Structures.":name.endsWith(".lua")?"Settings → Tools → Execute Script.":"Settings → Storage → "+(name.endsWith(".zip")?"Load Session":name.endsWith(".ct")?"Import .CT":"Load GG List")+"."),Toast.LENGTH_LONG).show());});}return;}
        if(requestCode==51){String name=pendingExport;pendingExport=null;if(resultCode==RESULT_OK&&data!=null&&data.getData()!=null&&name!=null){Uri uri=data.getData();pickerWorker.submit(()->{try(InputStream in=new java.io.FileInputStream(new File(getFilesDir(),name));OutputStream output=getContentResolver().openOutputStream(uri)){if(output==null)throw new IOException("Cannot create the export file.");byte[] b=new byte[65536];int n;while((n=in.read(b))!=-1)output.write(b,0,n);runOnUiThread(()->Toast.makeText(this,"Exported "+name,Toast.LENGTH_LONG).show());}catch(Exception e){runOnUiThread(()->Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show());}});}return;}
        if(requestCode==34){if(resultCode==RESULT_OK&&data!=null&&data.getData()!=null)try{Uri uri=data.getData();getContentResolver().takePersistableUriPermission(uri,data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION));getSharedPreferences(SavedProfiles.PREFS,0).edit().putString("tree",uri.toString()).apply();Toast.makeText(this,"Save Profile Directory Selected",Toast.LENGTH_LONG).show();}catch(Exception e){Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show();}if(LiveOverlayService.active){startService(new Intent(this,LiveOverlayService.class).setAction("show"));finish();}return;}

        if(requestCode>=31&&requestCode<=33){
            if(resultCode!=RESULT_OK||data==null||data.getData()==null)return;Uri uri=data.getData();
            if(requestCode==31){try{getContentResolver().takePersistableUriPermission(uri,data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION));getSharedPreferences("cheat-library",0).edit().putString("tree",uri.toString()).apply();Toast.makeText(this,"Cheat Directory Selected. Reload the Cheats tab.",Toast.LENGTH_LONG).show();}catch(Exception e){Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show();}}
            else if(requestCode==32)new Thread(()->{try{int n=CheatLibrary.importDatabase(this,uri);runOnUiThread(()->Toast.makeText(this,"Imported "+n+" Cheat Files. Reload the Cheats tab.",Toast.LENGTH_LONG).show());}catch(Exception e){runOnUiThread(()->Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show());}},"Cheat database import").start();
            else pickerWorker.submit(()->{try{byte[] bytes=blankCheat.getBytes(StandardCharsets.UTF_8);try(OutputStream output=getContentResolver().openOutputStream(uri)){if(output==null)throw new IOException("Cannot create cheat file.");output.write(bytes);}CheatLibrary.archive(this,CheatLibrary.name(this,uri),bytes);runOnUiThread(()->Toast.makeText(this,"Blank Cheat File Created",Toast.LENGTH_LONG).show());}catch(Exception e){runOnUiThread(()->Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show());}});
            return;
        }
        if((requestCode==24||requestCode==26)&&resultCode==RESULT_OK&&data!=null&&data.getData()!=null){
            Uri uri=data.getData();String sourceName=requestCode==26?"live-memory-dump.bin":"retroshark-generated-cheat.txt";
            pickerWorker.submit(()->{try(InputStream in=new java.io.FileInputStream(new File(getFilesDir(),sourceName));OutputStream output=getContentResolver().openOutputStream(uri)){byte[] b=new byte[65536];int n;while((n=in.read(b))!=-1)output.write(b,0,n);}catch(Exception e){runOnUiThread(()->Toast.makeText(this,e.getMessage(),Toast.LENGTH_LONG).show());}});return;
        }
        if(requestCode==23&&pendingTarget!=null&&Settings.canDrawOverlays(this)){Intent target=pendingTarget;pendingTarget=null;attachTarget(target);return;}
        if (requestCode == IMPORT_CWCHEAT) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                Uri uri = data.getData();
                new Thread(() -> importCheats(uri), "CWCheat import").start();
            }
            return;
        }
        if (requestCode == IMPORT_LIST || requestCode == EXPORT_LIST || requestCode == IMPORT_BINARY || requestCode == EXPORT_BINARY
                || requestCode == IMPORT_PROFILE || requestCode == EXPORT_PROFILE
                || requestCode == IMPORT_LUA || requestCode == EXPORT_LUA
                || requestCode == EXPORT_CWCHEAT || requestCode == EXPORT_RANGE) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                Uri uri = data.getData();
                new Thread(() -> transferBinary(uri, requestCode), "RetroShark document").start();
            }
            return;
        }
        if ((requestCode != EXPORT_EDITOR && requestCode != EXPORT_OVERLAY)
                || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri=data.getData();int code=requestCode;
        pickerWorker.submit(()->{try {
            String report = exportSnapshot(Files.readAllBytes(snapshot(code).toPath()));
            try (OutputStream stream = getContentResolver().openOutputStream(uri, "wt")) {
                if (stream == null) throw new IOException("Export could not be opened");
                stream.write(report.getBytes(StandardCharsets.UTF_8));
            }
            runOnUiThread(()->Toast.makeText(this, "Demo data exported.", Toast.LENGTH_SHORT).show());
        } catch (IOException | SecurityException error) {
            runOnUiThread(()->Toast.makeText(this, "Could not export the demo data.", Toast.LENGTH_LONG).show());
        }});
    }

    private void transferBinary(Uri uri, int request) {
        Path temporary = null;
        String message;
        boolean isProfile = request == IMPORT_PROFILE || request == EXPORT_PROFILE;
        boolean isLua = request == IMPORT_LUA;
        boolean importing = request == IMPORT_LIST || request == IMPORT_BINARY || request == IMPORT_PROFILE || isLua;
        boolean isCw = request == EXPORT_CWCHEAT;
        boolean isRange = request == EXPORT_RANGE;
        boolean isPatch = request == EXPORT_LUA;
        File file = request == IMPORT_LIST ? new File(getFilesDir(),"list-import.ds")
                : request == EXPORT_LIST ? new File(getFilesDir(),"list-export.ds") : isLua ? new File(getFilesDir(), "retroshark-script.lua")
                : isCw ? new File(getFilesDir(), "retroshark-export.ini") : isProfile ? profile()
                : isRange ? new File(getFilesDir(), "retroshark-range.bin")
                : isPatch ? new File(getFilesDir(), "retroshark-patch.lua") : workspace();
        try {
            if (importing) {
                temporary = Files.createTempFile(getFilesDir().toPath(), "binary-", ".tmp");
                int total = 0;
                try (InputStream source = getContentResolver().openInputStream(uri);
                     OutputStream target = Files.newOutputStream(temporary)) {
                    if (source == null) throw new IOException("The file could not be opened.");
                    byte[] chunk = new byte[8192];
                    for (int size; (size = source.read(chunk)) != -1;) {
                        total += size;
                        if (total > (isLua ? 65536 : 1024 * 1024)) {
                            throw new IOException(isLua ? "Lua scripts must be 64 KiB or smaller." : "Files must be 1 MiB or smaller.");
                        }
                        target.write(chunk, 0, size);
                    }
                }
                if (total == 0) throw new IOException("The selected file is empty.");
                if (isProfile) {
                    boolean found = false;
                    try (BufferedReader reader = Files.newBufferedReader(temporary, StandardCharsets.UTF_8)) {
                        for (String line; (line = reader.readLine()) != null;) {
                            if (line.replace("\uFEFF", "").trim().matches("cheats\\s*=.*")) found = true;
                        }
                    }
                    if (!found) throw new IOException("The profile has no RetroArch cheat count.");
                }
                Files.move(temporary, file.toPath(), StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
                if(isProfile)archiveImport(file,".cht");
                if (request == IMPORT_BINARY) {
                    Files.deleteIfExists(new File(getFilesDir(), "retroshark-work.marks").toPath());
                    Files.deleteIfExists(new File(getFilesDir(), "retroshark-work.entries").toPath());
                }
                message = request == IMPORT_LIST ? "List staged. Choose Load imported list in Saved entries." : isLua ? "Lua script imported. Open Hex editor, then Lua scripts."
                        : isProfile ? "Profile imported. Open Hex editor, then Profiles."
                        : "Working copy ready. Open editor, then Hex editor and Open binary.";
            } else {
                try (OutputStream destination = getContentResolver().openOutputStream(uri, "wt")) {
                    if (destination == null) throw new IOException("The export could not be opened.");
                    Files.copy(file.toPath(), destination);
                }
                message = request == EXPORT_LIST ? "Saved list exported." : isCw ? "CWCheat entry exported." : isProfile ? "RetroArch profile exported."
                        : isRange ? "Selected range exported."
                        : isPatch ? "Lua patch exported." : "Binary copy exported.";
            }
        } catch (IOException | SecurityException error) {
            message = error.getMessage() == null ? "The binary transfer failed." : error.getMessage();
        } finally {
            if (temporary != null) {
                try { Files.deleteIfExists(temporary); } catch (IOException ignored) { }
            }
        }
        String result = message;
        runOnUiThread(() -> Toast.makeText(this, result, Toast.LENGTH_LONG).show());
    }

    private void archiveImport(File file,String extension)throws IOException{
        try{byte[] content=Files.readAllBytes(file.toPath());StringBuilder id=new StringBuilder();for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(content))id.append(String.format("%02x",b&255));Path archive=getFilesDir().toPath().resolve("cheat-imports");Files.createDirectories(archive);Files.copy(file.toPath(),archive.resolve(id.substring(0,16)+extension),StandardCopyOption.REPLACE_EXISTING);}catch(java.security.NoSuchAlgorithmException e){throw new IOException(e);}
    }
    private void importCheats(Uri uri) {
        String message;
        Path temporary = null;
        try {
            Path folder = getFilesDir().toPath();
            temporary = Files.createTempFile(folder, "cwcheat-", ".tmp");
            int total = 0;
            try (InputStream source = getContentResolver().openInputStream(uri);
                 OutputStream target = Files.newOutputStream(temporary)) {
                if (source == null) throw new IOException("The file could not be opened.");
                byte[] chunk = new byte[8192];
                for (int size; (size = source.read(chunk)) != -1;) {
                    total += size;
                    if (total > MAX_CWCHEAT_BYTES) throw new IOException("CWCheat files must be 16 MiB or smaller.");
                    target.write(chunk, 0, size);
                }
            }
            if (total == 0) throw new IOException("The selected file is empty.");
            boolean hasEntry = false;
            try (BufferedReader reader = Files.newBufferedReader(temporary, StandardCharsets.UTF_8)) {
                for (String line; (line = reader.readLine()) != null;) {
                    String tag = line.replace("\uFEFF", "").trim();
                    if (tag.length() >= 3 && tag.startsWith("_C")
                            && tag.charAt(2) >= '0' && tag.charAt(2) <= '9'
                            && (tag.length() == 3 || Character.isWhitespace(tag.charAt(3)))) {
                        hasEntry = true;
                    }
                }
            }
            if (!hasEntry) throw new IOException("No CWCheat entries found in this UTF-8 file.");
            Files.move(temporary, folder.resolve("cwcheat-import.txt"), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            Path imported=folder.resolve("cwcheat-import.txt");byte[] content=Files.readAllBytes(imported);StringBuilder id=new StringBuilder();for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(content))id.append(String.format("%02x",b&255));Path archive=folder.resolve("cheat-imports");Files.createDirectories(archive);Files.copy(imported,archive.resolve(id.substring(0,16)+".txt"),StandardCopyOption.REPLACE_EXISTING);
            message = "Cheat file imported. Open the Cheats tab to review entries.";
        } catch (Exception error) {
            message = error.getMessage() == null ? "Could not import the CWCheat file." : error.getMessage();
        } finally {
            if (temporary != null) {
                try { Files.deleteIfExists(temporary); } catch (IOException ignored) { }
            }
        }
        String result = message;
        runOnUiThread(() -> Toast.makeText(this, result, Toast.LENGTH_LONG).show());
    }

    private static String exportSnapshot(byte[] bytes) throws IOException {
        final int values = 512;
        final int hexBytes = 256;
        if (bytes.length != 4 + values * 5 + hexBytes || bytes[0] != 'C' || bytes[1] != 'D'
                || bytes[2] != '0' || bytes[3] != '1') {
            throw new IOException("Unrecognized demo snapshot");
        }
        ByteBuffer input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        input.position(4);
        StringBuilder report = new StringBuilder("RetroShark demo values\noffset\tvalue\tsaved\tfrozen\n");
        for (int index = 0; index < values; index++) {
            int value = input.getInt();
            int flags = input.get();
            report.append(String.format(Locale.ROOT, "0x%04X\t%d\t%b\t%b\n",
                    index * 4, value, (flags & 1) != 0, (flags & 2) != 0));
        }
        report.append("\nHex buffer\n");
        for (int index = 0; index < hexBytes; index++) {
            if (index % 16 == 0) report.append(String.format(Locale.ROOT, "%02X:", index));
            report.append(String.format(Locale.ROOT, " %02X", input.get() & 0xff));
            if (index % 16 == 15) report.append('\n');
        }
        return report.toString();
    }

    private LinearLayout.LayoutParams fullButtonParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.setMargins(0, UiStyle.dp(this, 4), 0, UiStyle.dp(this, 4));
        return params;
    }

    private void updateScreenChoices(RadioGroup group, int checkedId) {
        for (int index = 0; index < group.getChildCount(); index++) {
            RadioButton choice = (RadioButton) group.getChildAt(index);
            boolean selected = choice.getId() == checkedId;
            choice.setBackground(UiStyle.rounded(this, selected ? UiStyle.SELECTED : UiStyle.TOOLBAR));
            choice.setTextColor(selected ? UiStyle.BLACK : UiStyle.WHITE);
        }
    }

    private void startOverlay(int displayId) {
        getSharedPreferences("overlay-screen",0).edit().putInt("display",displayId).apply();
        launchUnifiedPicker();
    }
}
