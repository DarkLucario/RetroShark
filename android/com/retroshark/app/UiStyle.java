package com.retroshark.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.widget.Button;

final class UiStyle {
    static int WINDOW = 0xff202020;
    static int KEY = 0xff3a3a3a;
    static int TOOLBAR = 0xff313131;
    static int SELECTED = 0xffdadad7;
    static int DIVIDER = 0xff414141;
    static int WHITE = 0xffffffff;
    static int BLACK = 0xff000000;
    static final float CORNER_RADIUS_DP = 5f;

    static final String[] THEME_NAMES = {
        "Charcoal", "OLED Black", "Teal Terminal", "Emerald",
        "Cobalt", "Electric Cyan", "Amber Gold", "Violet"
    };
    private static final int[][] PALETTES = {
        // WINDOW, TOOLBAR, KEY, SELECTED, DIVIDER, WHITE, BLACK
        {0xff202020, 0xff313131, 0xff3a3a3a, 0xffdadad7, 0xff414141, 0xffffffff, 0xff000000}, // Dark
        {0xff000000, 0xff0a0a0a, 0xff161616, 0xffe8e8e8, 0xff2a2a2a, 0xffffffff, 0xff000000}, // OLED Black
        {0xff0b0f14, 0xff121922, 0xff1b2634, 0xff4deeea, 0xff2a4054, 0xffe6f7ff, 0xff000000}, // NitePR
        {0xff1c2228, 0xff252e36, 0xff2f3b46, 0xff66bb6a, 0xff3b4a56, 0xfff1f5f9, 0xff000000}, // default slate
        {0xff1e222a, 0xff282e39, 0xff343c4a, 0xff5ca4f5, 0xff3f4a5c, 0xfff0f4f8, 0xff000000}, // Cheat Engine
        {0xff0c1624, 0xff122236, 0xff1a314d, 0xff00d4ff, 0xff1e4976, 0xffeff8ff, 0xff000000}, // GameShark
        {0xff14161e, 0xff1f222e, 0xff2b2f40, 0xfffbbf24, 0xff464030, 0xfffaf6eb, 0xff000000}, // CodeBreaker
        {0xff161326, 0xff211c38, 0xff2c264a, 0xff3b82f6, 0xff3d3566, 0xfff5f3ff, 0xff000000}  // Action Replay
    };

    private UiStyle() { }

    static int themeIndex(Context context) {
        int idx = context.getSharedPreferences("live-workspace", 0).getInt("theme", 0);
        return idx < 0 || idx >= PALETTES.length ? 0 : idx;
    }

    static void setTheme(Context context, int index) {
        int clamped = Math.max(0, Math.min(PALETTES.length - 1, index));
        context.getSharedPreferences("live-workspace", 0).edit().putInt("theme", clamped).apply();
        applyPalette(clamped);
    }

    static void applyTheme(Context context) {
        applyPalette(themeIndex(context));
    }

    private static void applyPalette(int index) {
        int[] p = PALETTES[index];
        WINDOW = p[0]; TOOLBAR = p[1]; KEY = p[2]; SELECTED = p[3];
        DIVIDER = p[4]; WHITE = p[5]; BLACK = p[6];
    }

    static int dp(Context context, float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static GradientDrawable rounded(Context context, int color) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(context, CORNER_RADIUS_DP));
        return drawable;
    }

    static GradientDrawable bordered(Context context, int fillColor, int borderColor, float strokeDp) {
        GradientDrawable drawable = rounded(context, fillColor);
        drawable.setStroke(Math.max(1, dp(context, strokeDp)), borderColor);
        return drawable;
    }

    /** Flat bar drawable with a 1dp border only on the specified inner sides. */
    static LayerDrawable edgeBar(Context context, int fillColor, int borderColor, boolean left, boolean top, boolean right, boolean bottom) {
        int stroke = Math.max(1, dp(context, 1));
        GradientDrawable border = new GradientDrawable();
        border.setColor(borderColor);
        GradientDrawable fill = new GradientDrawable();
        fill.setColor(fillColor);
        LayerDrawable layers = new LayerDrawable(new GradientDrawable[]{border, fill});
        layers.setLayerInset(1, left ? stroke : 0, top ? stroke : 0, right ? stroke : 0, bottom ? stroke : 0);
        return layers;
    }

    static ColorStateList radioTint() {
        return new ColorStateList(
                new int[][] { new int[] { android.R.attr.state_checked }, new int[0] },
                new int[] { SELECTED, DIVIDER });
    }

    static void select(Button button, boolean selected) {
        button.setSelected(selected);
        boolean highlighted = selected || button.hasFocus();
        button.setBackground(rounded(button.getContext(), highlighted ? SELECTED : TOOLBAR));
        button.setTextColor(highlighted ? BLACK : WHITE);
    }

    private static final int TAB_KEY = 0x7f0b0102;

    static int blend(int a, int b, float t) {
        int r = Math.round(((a >> 16) & 255) * t + ((b >> 16) & 255) * (1 - t));
        int g = Math.round(((a >> 8) & 255) * t + ((b >> 8) & 255) * (1 - t));
        int bl = Math.round((a & 255) * t + (b & 255) * (1 - t));
        return 0xff000000 | (r << 16) | (g << 8) | bl;
    }

    /** Active-tab marker: a tinted fill with an outline, distinct from the solid focus highlight. */
    static void selectTab(Button button, boolean active) {
        button.setTag(TAB_KEY, active);
        if (!(button.getOnFocusChangeListener() instanceof TabFocus)) button.setOnFocusChangeListener(new TabFocus());
        paintTab(button);
    }

    private static final class TabFocus implements android.view.View.OnFocusChangeListener {
        @Override public void onFocusChange(android.view.View view, boolean focused) { paintTab((Button) view); }
    }

    static void paintTab(Button button) {
        Context context = button.getContext();
        boolean active = Boolean.TRUE.equals(button.getTag(TAB_KEY));
        button.setSelected(false);
        if (button.hasFocus()) {
            button.setBackground(rounded(context, SELECTED));
            button.setTextColor(BLACK);
        } else if (active) {
            button.setBackground(bordered(context, blend(SELECTED, TOOLBAR, 0.22f), blend(SELECTED, TOOLBAR, 0.7f), 1.5f));
            button.setTextColor(WHITE);
        } else {
            button.setBackground(rounded(context, TOOLBAR));
            button.setTextColor(WHITE);
        }
        button.invalidate();
    }


    /**
     * Window Opacity 0–100%: a label, a slider and −/+ buttons (5% steps) for controller use. The value is committed
     * when the drag ends or a step button is pressed.
     */
    static android.widget.LinearLayout opacitySlider(Context context, int value, java.util.function.IntConsumer commit) {
        android.widget.LinearLayout box = new android.widget.LinearLayout(context);
        box.setOrientation(android.widget.LinearLayout.VERTICAL);
        box.setPadding(0, dp(context, 4), 0, dp(context, 4));
        android.widget.TextView label = new android.widget.TextView(context);
        label.setTextColor(WHITE);
        label.setTextSize(16);
        label.setPadding(dp(context, 12), 0, dp(context, 12), 0);
        box.addView(label);
        android.widget.LinearLayout line = new android.widget.LinearLayout(context);
        line.setGravity(android.view.Gravity.CENTER_VERTICAL);
        Button minus = new Button(context), plus = new Button(context);
        android.widget.SeekBar bar = new android.widget.SeekBar(context);
        bar.setMax(100);
        bar.setProgress(Math.max(0, Math.min(100, value)));
        bar.setKeyProgressIncrement(5);
        bar.setProgressTintList(ColorStateList.valueOf(SELECTED));
        bar.setThumbTintList(ColorStateList.valueOf(SELECTED));
        bar.setProgressBackgroundTintList(ColorStateList.valueOf(DIVIDER));
        bar.setPadding(dp(context, 16), dp(context, 8), dp(context, 16), dp(context, 8));
        bar.setFocusable(true);
        bar.setBackground(rounded(context, TOOLBAR));
        bar.setOnFocusChangeListener((v, focused) -> v.setBackground(focused ? bordered(context, TOOLBAR, SELECTED, 2f) : rounded(context, TOOLBAR)));
        Runnable show = () -> label.setText("Window Opacity: " + bar.getProgress() + "%" + (bar.getProgress() == 0 ? " · workspace hidden outside Settings" : ""));
        show.run();
        bar.setOnSeekBarChangeListener(new android.widget.SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(android.widget.SeekBar s, int progress, boolean fromUser) { show.run(); if (fromUser && !dragging) commit.accept(progress); }
            private boolean dragging;
            @Override public void onStartTrackingTouch(android.widget.SeekBar s) { dragging = true; }
            @Override public void onStopTrackingTouch(android.widget.SeekBar s) { dragging = false; commit.accept(s.getProgress()); }
        });
        for (Button step : new Button[]{minus, plus}) {
            styleButton(context, step);
            step.setText(step == minus ? "−" : "+");
            step.setMinWidth(0); step.setMinimumWidth(0); step.setPadding(0, 0, 0, 0);
            step.setContentDescription(step == minus ? "Decrease window opacity" : "Increase window opacity");
            int delta = step == minus ? -5 : 5;
            step.setOnClickListener(v -> { int next = Math.max(0, Math.min(100, bar.getProgress() + delta)); bar.setProgress(next); show.run(); commit.accept(next); });
        }
        int size = dp(context, 44);
        line.addView(minus, new android.widget.LinearLayout.LayoutParams(size, size));
        android.widget.LinearLayout.LayoutParams barSize = new android.widget.LinearLayout.LayoutParams(0, size, 1);
        barSize.leftMargin = dp(context, 4); barSize.rightMargin = dp(context, 4);
        line.addView(bar, barSize);
        line.addView(plus, new android.widget.LinearLayout.LayoutParams(size, size));
        box.addView(line);
        return box;
    }

    static void styleButton(Context context, Button button) {
        button.setDefaultFocusHighlightEnabled(false); button.setAllCaps(false);
        button.setTextColor(WHITE);
        button.setTextSize(16);
        button.setPadding(dp(context, 12), dp(context, 4), dp(context, 12), dp(context, 4));
        button.setBackground(rounded(context, TOOLBAR));
        button.setOnFocusChangeListener((view, focused) -> {
            button.setBackground(rounded(context, focused || button.isSelected() ? SELECTED : TOOLBAR));
            button.setTextColor(focused || button.isSelected() ? BLACK : WHITE);
        });
    }

    static void styleCompactButton(Context context, Button button) {
        styleButton(context, button);
        button.setPadding(0, 0, 0, 0);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setMinHeight(0);
        button.setMinimumHeight(0);
    }
}
