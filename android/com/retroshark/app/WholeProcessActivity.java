package com.retroshark.app;
import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
/** Compatibility route for older launcher/notification intents. */
public final class WholeProcessActivity extends Activity {
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        Intent target=new Intent(this,LiveOverlayService.class);
        if(getIntent().getExtras()!=null)target.putExtras(getIntent().getExtras());
        startForegroundService(target);finish();
    }
}
