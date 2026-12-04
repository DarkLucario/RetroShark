package com.retroshark.app;

import android.app.AlertDialog;
import android.content.Context;
import android.text.InputFilter;
import android.view.WindowManager;
import android.widget.EditText;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

final class QueryInput {
    static AlertDialog show(Context context, String current, boolean overlay, Consumer<byte[]> submit) {
        AlertDialog.Builder builder = new AlertDialog.Builder(context, android.R.style.Theme_Material_Dialog_Alert);
        EditText field = new EditText(builder.getContext());
        field.setTextColor(UiStyle.WHITE);
        field.setSelectAllOnFocus(true);
        field.setSingleLine(true);
        field.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_DONE
                | android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        field.setFilters(new InputFilter[]{new InputFilter.LengthFilter(512)});
        field.setText(current);
        field.selectAll();
        AlertDialog dialog = builder
                .setTitle("Enter value or query").setView(field)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Use input", (d,w) -> submit.accept(
                        field.getText().toString().getBytes(StandardCharsets.UTF_8))).create();
        if (overlay) dialog.getWindow().setType(WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY);
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE);
        dialog.setOnKeyListener((window, code, event) -> {
            if (code == android.view.KeyEvent.KEYCODE_BUTTON_B && event.getAction() == android.view.KeyEvent.ACTION_DOWN) {
                dialog.cancel(); return true;
            }
            return false;
        });
        dialog.setOnShowListener(d -> field.requestFocus());
        field.setOnEditorActionListener((input, action, event) -> {
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_DONE) return false;
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
            return true;
        });
        if (context instanceof WorkspaceWindow) ((WorkspaceWindow)context).showDialog(dialog); else dialog.show();
        dialog.getWindow().setBackgroundDrawable(UiStyle.rounded(context, UiStyle.WINDOW));
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(UiStyle.WHITE);
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(UiStyle.WHITE);
        return dialog;
    }
}
