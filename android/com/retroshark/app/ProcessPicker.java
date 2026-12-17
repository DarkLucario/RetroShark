package com.retroshark.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.text.TextPaint;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;

/** Shared list and grid layout renderer for the app hook picker. */
final class ProcessPicker {
    interface Selection { void select(ProcessCatalog.Entry entry); }

    private static final String PREFS = "process-picker";
    private static final String KEY_GRID = "grid";

    private ProcessPicker() { }

    static boolean isGrid(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_GRID, true);
    }

    static boolean toggleGrid(Context context) {
        boolean next = !isGrid(context);
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_GRID, next).apply();
        return next;
    }

    /** Shows the icon of the view the button switches to (hamburger icon while the grid is shown). */
    static void styleToggleButton(Button button, boolean grid) {
        UiIcons.setIcon(button, grid ? UiIcons.MENU : UiIcons.GRID, grid ? "Switch to list view" : "Switch to grid view");
    }

    static boolean gamesEmulatorsOnly(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("gamesEmulatorsOnly", true);
    }

    static void setGamesEmulatorsOnly(Context context, boolean only) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("gamesEmulatorsOnly", only).apply();
    }

    static boolean hideSystem(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("hideSystem", false);
    }

    static void setHideSystem(Context context, boolean hide) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("hideSystem", hide).apply();
    }

    /** Overlay screen toggle: two stacked squares with the selected screen lit, like a DS. */
    static void styleScreenButton(Button button, boolean top) {
        UiIcons.setIcon(button, top ? UiIcons.SCREEN_TOP : UiIcons.SCREEN_BOTTOM, top ? "Overlay screen: Top (switch to Bottom)" : "Overlay screen: Bottom (switch to Top)");
    }

    /** Identity of a process list, so live refreshes re-render only when processes change. */
    static String signature(List<ProcessCatalog.Entry> entries) {
        StringBuilder out = new StringBuilder();
        for (ProcessCatalog.Entry e : entries) out.append(e.pid).append(':').append(e.token).append(':').append(e.name).append(':').append(e.gameTitle == null ? "" : e.gameTitle).append(';');
        return out.toString();
    }

    /** Re-focuses the tile or row for the given PID after a live re-render. */
    static void restoreFocus(LinearLayout container, String pid) {
        if (pid == null) return;
        View match = container.findViewWithTag("pid:" + pid);
        if (match != null) { match.setFocusableInTouchMode(true); match.requestFocus(); }
    }

    static String focusedPid(View focused) {
        Object tag = focused == null ? null : focused.getTag();
        return tag instanceof String && ((String) tag).startsWith("pid:") ? ((String) tag).substring(4) : null;
    }

    static int columns(Context context, int widthPx) {
        int tileMin = UiStyle.dp(context, 110);
        return Math.max(2, Math.min(5, tileMin > 0 ? widthPx / tileMin : 5));
    }

    static void render(
            Context context,
            LinearLayout container,
            List<ProcessCatalog.Entry> entries,
            boolean grid,
            int widthPx,
            Selection onSelect,
            List<View> trackControls) {
        container.removeAllViews();
        ArrayList<ProcessCatalog.Entry> emulators = new ArrayList<>();
        ArrayList<ProcessCatalog.Entry> games = new ArrayList<>();
        ArrayList<ProcessCatalog.Entry> installed = new ArrayList<>();
        ArrayList<ProcessCatalog.Entry> system = new ArrayList<>();
        String self = context.getPackageName(), selfPid = Integer.toString(android.os.Process.myPid());
        for (ProcessCatalog.Entry entry : entries) {
            // RetroShark never lists itself or a row without a usable PID/start token (it could only open "Invalid target identity").
            if (entry.pid == null || !entry.pid.matches("[0-9]+") || entry.token == null || !entry.token.matches("[0-9]+")
                    || selfPid.equals(entry.pid) || (entry.packageName != null && (entry.packageName.equals(self) || entry.packageName.startsWith(self + ":")))) continue;
            if (entry.category == ProcessCatalog.Entry.EMULATOR) emulators.add(entry);
            else if (entry.category == ProcessCatalog.Entry.GAME) games.add(entry);
            else if (entry.category == ProcessCatalog.Entry.INSTALLED) installed.add(entry);
            else system.add(entry);
        }
        renderSection(context, container, null, emulators, grid, widthPx, onSelect, trackControls);
        renderSection(context, container, null, games, grid, widthPx, onSelect, trackControls);
        if (!gamesEmulatorsOnly(context)) {
            renderSection(context, container, null, installed, grid, widthPx, onSelect, trackControls);
            if (!system.isEmpty() && !hideSystem(context)) {
                renderSection(context, container, null, system, grid, widthPx, onSelect, trackControls);
            }
        }
    }

    private static void renderSection(
            Context context,
            LinearLayout container,
            String heading,
            List<ProcessCatalog.Entry> items,
            boolean grid,
            int widthPx,
            Selection onSelect,
            List<View> trackControls) {
        if (items.isEmpty()) return;
        if (heading != null) {
            TextView label = new TextView(context);
            label.setText(heading);
            label.setTextColor(UiStyle.WHITE);
            label.setTextSize(15);
            LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(-1, -2);
            hp.topMargin = UiStyle.dp(context, 10);
            hp.bottomMargin = UiStyle.dp(context, 2);
            container.addView(label, hp);
        }
        if (!grid) {
            for (ProcessCatalog.Entry entry : items) {
                String top = (entry.name == null ? "" : entry.name) + " [" + (entry.architecture == null ? "" : entry.architecture) + "] [" + entry.pid + "] [" + (entry.kib / 1024) + " MiB RSS]";
                String bot = entry.gameTitle == null ? "" : entry.gameTitle;
                ProcessRowButton row = new ProcessRowButton(context, entry.icon, top, bot, entry.information());
                row.setTag("pid:" + entry.pid);
                row.setOnClickListener(v -> onSelect.select(entry));
                if (trackControls != null) trackControls.add(row);
                LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(-1, UiStyle.dp(context, 70));
                rp.topMargin = UiStyle.dp(context, 6);
                container.addView(row, rp);
            }
            return;
        }
        int cols = columns(context, widthPx);
        int gap = UiStyle.dp(context, 3);
        int tileHeight = UiStyle.dp(context, 118);
        for (int i = 0; i < items.size(); i += cols) {
            LinearLayout row = new LinearLayout(context);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            for (int c = 0; c < cols; c++) {
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, tileHeight, 1);
                lp.leftMargin = c == 0 ? 0 : gap;
                lp.rightMargin = c == cols - 1 ? 0 : gap;
                if (i + c < items.size()) {
                    ProcessCatalog.Entry entry = items.get(i + c);
                    TileButton tile = new TileButton(context, entry);
                    tile.setTag("pid:" + entry.pid);
                    tile.setOnClickListener(v -> onSelect.select(entry));
                    if (trackControls != null) trackControls.add(tile);
                    row.addView(tile, lp);
                } else {
                    row.addView(new View(context), lp);
                }
            }
            LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(-1, -2);
            rp.topMargin = UiStyle.dp(context, 6);
            container.addView(row, rp);
        }
    }

    private static final class TileButton extends Button {
        private final Drawable icon;
        private final String title;
        private final String gameTitle;
        private final String meta, pid;
        private final TextPaint textPaint = new TextPaint(Paint.ANTI_ALIAS_FLAG);

        TileButton(Context context, ProcessCatalog.Entry entry) {
            super(context);
            this.icon = entry.icon;
            this.title = entry.name == null ? "" : entry.name;
            this.gameTitle = entry.gameTitle == null ? "" : entry.gameTitle;
            this.pid = "PID " + entry.pid;
            this.meta = (entry.architecture == null ? "" : entry.architecture) + " · " + (entry.kib / 1024) + " MiB";
            UiStyle.styleButton(context, this);
            setText("");
            setPadding(0, 0, 0, 0);
            setMinWidth(0);
            setMinimumWidth(0);
            setMinHeight(0);
            setMinimumHeight(0);
            setContentDescription(entry.information());
            setTooltipText(entry.information());
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            Context context = getContext();
            int w = getWidth();
            if (w <= 0) return;

            boolean hasGame = !gameTitle.isEmpty();
            if (icon != null) {
                float limit = UiStyle.dp(context, hasGame ? 34 : 40);
                float iw = Math.max(1, icon.getIntrinsicWidth());
                float ih = Math.max(1, icon.getIntrinsicHeight());
                float scale = Math.min(limit / iw, limit / ih);
                iw *= scale;
                ih *= scale;
                Rect old = new Rect(icon.getBounds());
                int left = Math.round((w - iw) / 2f);
                int top = UiStyle.dp(context, hasGame ? 7 : 10);
                icon.setBounds(left, top, Math.round(left + iw), Math.round(top + ih));
                icon.draw(canvas);
                icon.setBounds(old);
            }

            float maxWidth = Math.max(0, w - UiStyle.dp(context, 14));
            boolean active = hasFocus() || isSelected();

            textPaint.setTypeface(Typeface.DEFAULT_BOLD);
            textPaint.setTextSize(UiStyle.dp(context, hasGame ? 11.5f : 13));
            textPaint.setColor(getCurrentTextColor());
            String ellipsizedTitle = TextUtils.ellipsize(title, textPaint, maxWidth, TextUtils.TruncateAt.END).toString();
            canvas.drawText(ellipsizedTitle, (w - textPaint.measureText(ellipsizedTitle)) / 2f, UiStyle.dp(context, hasGame ? 56 : 70), textPaint);

            if (hasGame) {
                textPaint.setTypeface(Typeface.DEFAULT);
                textPaint.setTextSize(UiStyle.dp(context, 10));
                textPaint.setColor(active ? 0xff222222 : 0xffe0e0e0);
                String ellipsizedGame = TextUtils.ellipsize(gameTitle, textPaint, maxWidth, TextUtils.TruncateAt.END).toString();
                canvas.drawText(ellipsizedGame, (w - textPaint.measureText(ellipsizedGame)) / 2f, UiStyle.dp(context, 72), textPaint);
            }

            textPaint.setTypeface(Typeface.DEFAULT);
            textPaint.setTextSize(UiStyle.dp(context, hasGame ? 9.5f : 11));
            textPaint.setColor(active ? 0xff333333 : 0xffe0e0e0);
            String ellipsizedPid = TextUtils.ellipsize(pid, textPaint, maxWidth, TextUtils.TruncateAt.END).toString();
            canvas.drawText(ellipsizedPid, (w - textPaint.measureText(ellipsizedPid)) / 2f, UiStyle.dp(context, hasGame ? 88 : 88), textPaint);

            textPaint.setTypeface(Typeface.DEFAULT);
            textPaint.setTextSize(UiStyle.dp(context, hasGame ? 9.5f : 10.5f));
            textPaint.setColor(active ? 0xff444444 : 0xffbdbdbd);
            String ellipsizedMeta = TextUtils.ellipsize(meta, textPaint, maxWidth, TextUtils.TruncateAt.END).toString();
            canvas.drawText(ellipsizedMeta, (w - textPaint.measureText(ellipsizedMeta)) / 2f, UiStyle.dp(context, hasGame ? 103 : 105), textPaint);
        }
    }
}
