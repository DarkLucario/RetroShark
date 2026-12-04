package com.retroshark.app;

import android.content.Context;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.FrameLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Vertical list with pull-down-to-refresh: drag down from the top and release past the threshold. */
final class PullRefresh extends FrameLayout {
    final ScrollView scroll;
    private final TextView hint;
    private final Runnable refresh;
    private final int slop, threshold, limit;

    PullRefresh(Context context, Runnable refresh) {
        super(context);
        this.refresh = refresh;
        slop = ViewConfiguration.get(context).getScaledTouchSlop();
        threshold = UiStyle.dp(context, 56);
        limit = UiStyle.dp(context, 84);
        hint = new TextView(context);
        hint.setTextColor(UiStyle.WHITE);
        hint.setTextSize(14);
        hint.setGravity(Gravity.CENTER);
        hint.setVisibility(View.INVISIBLE);
        addView(hint, new LayoutParams(-1, threshold, Gravity.TOP));
        scroll = new Pull(context);
        scroll.setClipToPadding(true);
        scroll.setClipChildren(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        addView(scroll, new LayoutParams(-1, -1));
    }

    private final class Pull extends ScrollView {
        private float startY;
        private boolean pulling;

        Pull(Context context) { super(context); }

        private boolean begins(MotionEvent e) {
            return getScrollY() == 0 && e.getRawY() - startY > slop;
        }

        @Override public boolean onInterceptTouchEvent(MotionEvent e) {
            int action = e.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) { startY = e.getRawY(); pulling = false; }
            else if (action == MotionEvent.ACTION_MOVE && begins(e)) { pulling = true; return true; }
            return super.onInterceptTouchEvent(e);
        }

        @Override public boolean onTouchEvent(MotionEvent e) {
            int action = e.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) { startY = e.getRawY(); pulling = false; }
            if (action == MotionEvent.ACTION_MOVE && (pulling || begins(e))) {
                pulling = true;
                float offset = Math.min(limit, Math.max(0, (e.getRawY() - startY) / 2f));
                setTranslationY(offset);
                hint.setVisibility(offset > 0 ? View.VISIBLE : View.INVISIBLE);
                hint.setText(offset >= threshold ? "Release to refresh" : "Pull to refresh");
                return true;
            }
            if ((action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) && pulling) {
                pulling = false;
                boolean fire = action == MotionEvent.ACTION_UP && getTranslationY() >= threshold;
                hint.setText(fire ? "Refreshing…" : "");
                animate().translationY(0).setDuration(160).withEndAction(() -> hint.setVisibility(View.INVISIBLE)).start();
                if (fire && refresh != null) refresh.run();
                return true;
            }
            return super.onTouchEvent(e);
        }
    }
}
