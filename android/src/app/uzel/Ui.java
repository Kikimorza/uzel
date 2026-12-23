package app.uzel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/** Small helpers: the UI is built in code to keep the app dependency-free. */
final class Ui {
    static final int GREEN = Color.parseColor("#2E7D6B"), GREY = Color.parseColor("#6B7280"), BG = Color.parseColor("#F3F4F6");

    static int dp(Context c, int v) { return (int) (v * c.getResources().getDisplayMetrics().density + 0.5f); }

    /** Hides content from screenshots and the recent-apps screen. */
    static void secure(Activity a) { a.getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE); }

    static TextView text(Context c, String s, int sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    static LinearLayout bar(final Activity a, String title, String... actions) {
        LinearLayout b = new LinearLayout(a);
        b.setOrientation(LinearLayout.HORIZONTAL);
        b.setGravity(Gravity.CENTER_VERTICAL);
        b.setBackgroundColor(GREEN);
        b.setPadding(dp(a, 16), dp(a, 12), dp(a, 8), dp(a, 12));
        TextView t = text(a, title, 20, Color.WHITE, true);
        b.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        return b;
    }

    static TextView barButton(Context c, String label) {
        TextView t = text(c, label, 22, Color.WHITE, true);
        t.setPadding(dp(c, 14), dp(c, 4), dp(c, 14), dp(c, 4));
        return t;
    }

    static GradientDrawable bubble(int color, int r) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(r);
        return g;
    }

    static void toast(Context c, String s) { Toast.makeText(c, s, Toast.LENGTH_LONG).show(); }

    static void copy(Context c, String s) {
        ((ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("uzel", s));
        toast(c, "Скопировано");
    }

    interface Input { void done(String value); }

    static void ask(Context c, String title, String hint, boolean multiline, final Input in) {
        final EditText e = new EditText(c);
        e.setHint(hint);
        if (multiline) e.setMinLines(3);
        new AlertDialog.Builder(c).setTitle(title).setView(e)
                .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) { in.done(e.getText().toString()); }
                }).setNegativeButton("Отмена", null).show();
    }

    private Ui() {}
}
