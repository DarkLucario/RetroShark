package com.retroshark.app;

import android.app.NativeActivity;

public final class EditorActivity extends NativeActivity {
    static { System.loadLibrary("retroshark"); }
    static native void submitInput(byte[] input);

    @Override public void onCreate(android.os.Bundle state) {
        java.io.File flag=new java.io.File(getFilesDir(),"retroshark-open-live");
        try {
            if(getIntent().getBooleanExtra("live",false)) java.nio.file.Files.write(flag.toPath(),new byte[]{1});
            else java.nio.file.Files.deleteIfExists(flag.toPath());
        } catch(java.io.IOException e) { throw new IllegalStateException(e); }
        super.onCreate(state);
    }
    public void editField(String current) {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            QueryInput.show(this, current, false, EditorActivity::submitInput);
        });
    }
}
