package app.uzel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.Date;

import org.json.JSONArray;
import org.json.JSONObject;

public class ChatActivity extends Activity {
    private static final int PICK = 7;
    private String chat;
    private LinearLayout box;
    private ScrollView scroll;
    private final Runnable refresh = new Runnable() {
        public void run() { render(); }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Ui.secure(this);
        chat = getIntent().getStringExtra("chat");
        JSONObject c = App.m.chatCopy(chat);
        if (c == null) {
            finish();
            return;
        }
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Ui.BG);
        LinearLayout bar = Ui.bar(this, (chat.startsWith("g:") || App.m.isVerified(chat) ? "" : "⚠ ") + c.optString("title"));
        TextView lock = Ui.barButton(this, "🔒");
        bar.addView(lock);
        root.addView(bar);
        scroll = new ScrollView(this);
        box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(Ui.dp(this, 8), Ui.dp(this, 8), Ui.dp(this, 8), Ui.dp(this, 8));
        scroll.addView(box);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout in = new LinearLayout(this);
        in.setBackgroundColor(Color.WHITE);
        in.setGravity(Gravity.CENTER_VERTICAL);
        TextView clip = Ui.barButton(this, "📎");
        clip.setTextColor(Ui.GREY);
        final EditText e = new EditText(this);
        e.setHint("Сообщение");
        e.setMaxLines(5);
        TextView send = Ui.barButton(this, "➤");
        send.setTextColor(Ui.GREEN);
        in.addView(clip);
        in.addView(e, new LinearLayout.LayoutParams(0, -2, 1));
        in.addView(send);
        root.addView(in);
        setContentView(root);

        send.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String t = e.getText().toString().trim();
                if (t.length() == 0) return;
                e.setText("");
                App.m.sendText(chat, t, null);
            }
        });
        clip.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_GET_CONTENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(i, PICK);
            }
        });
        lock.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { safety(); }
        });
    }

    private void safety() {
        if (chat.startsWith("g:")) {
            Ui.toast(this, "Сообщения группы шифруются отдельно для каждого участника");
            return;
        }
        String s = "Сообщения защищены сквозным шифрованием: серверы видят только непрозрачные данные.\n\n"
                + (App.m.isVerified(chat) ? "Контакт добавлен по его коду.\n\n" : "")
                + "Чтобы убедиться, что между вами никого нет, сверьте этот номер голосом или лично:\n\n" + App.m.safetyCode(chat);
        new AlertDialog.Builder(this).setTitle("Код безопасности").setMessage(s).setPositiveButton("OK", null).show();
    }

    @Override
    protected void onActivityResult(int req, int res, final Intent data) {
        if (req != PICK || res != RESULT_OK || data == null) return;
        final Uri uri = data.getData();
        new Thread() {
            public void run() {
                try {
                    String name = "file";
                    long size = -1;
                    Cursor q = getContentResolver().query(uri, null, null, null, null);
                    if (q != null) {
                        if (q.moveToFirst()) {
                            name = q.getString(q.getColumnIndex(OpenableColumns.DISPLAY_NAME));
                            size = q.getLong(q.getColumnIndex(OpenableColumns.SIZE));
                        }
                        q.close();
                    }
                    final String fname = name;
                    final long fsize = size;
                    if (size > 4L << 20) {
                        InputStream in = getContentResolver().openInputStream(uri);
                        try {
                            App.m.sendBlob(chat, fname, fsize, App.net.upload(in, fsize));
                        } finally {
                            in.close();
                        }
                    } else {
                        InputStream in = getContentResolver().openInputStream(uri);
                        ByteArrayOutputStream o = new ByteArrayOutputStream();
                        byte[] buf = new byte[8192];
                        for (int n; (n = in.read(buf)) > 0; ) {
                            o.write(buf, 0, n);
                            if (o.size() > 4 << 20) throw new java.io.IOException("Файл больше 4 МБ: нужен свой сервер (премиум)");
                        }
                        in.close();
                        App.m.sendFile(chat, fname, o.toByteArray());
                    }
                } catch (final Exception ex) {
                    App.ui.post(new Runnable() {
                        public void run() { Ui.toast(ChatActivity.this, String.valueOf(ex.getMessage())); }
                    });
                }
            }
        }.start();
    }

    private void render() {
        JSONObject c = App.m.chatCopy(chat);
        if (c == null) return;
        App.m.markRead(chat);
        box.removeAllViews();
        JSONArray a = c.optJSONArray("msgs");
        String me = App.m.myId();
        boolean group = chat.startsWith("g:");
        SimpleDateFormat f = new SimpleDateFormat("HH:mm");
        for (int i = 0; i < a.length(); i++) {
            final JSONObject m = a.optJSONObject(i);
            boolean mine = me.equals(m.optString("from"));
            LinearLayout col = new LinearLayout(this);
            col.setOrientation(LinearLayout.VERTICAL);
            col.setPadding(Ui.dp(this, 12), Ui.dp(this, 8), Ui.dp(this, 12), Ui.dp(this, 6));
            col.setBackground(Ui.bubble(mine ? Color.parseColor("#D9F2E6") : Color.WHITE, Ui.dp(this, 14)));
            if (group && !mine) col.addView(Ui.text(this, App.m.contactName(m.optString("from")), 12, Ui.GREEN, true));
            JSONObject file = m.optJSONObject("file");
            if (file != null) {
                TextView t = Ui.text(this, "📎 " + file.optString("name") + "  ·  " + (file.optLong("size") / 1024) + " КБ", 15, Color.BLACK, false);
                t.setOnClickListener(new View.OnClickListener() {
                    public void onClick(View v) { openFile(m.optJSONObject("file")); }
                });
                col.addView(t);
            } else {
                col.addView(Ui.text(this, m.optString("body"), 16, Color.BLACK, false));
            }
            String meta = f.format(new Date(m.optLong("ts"))) + (m.optBoolean("edited") ? " · изм." : "")
                    + (mine ? (m.optInt("status") >= 2 ? "  ✓✓" : m.optInt("status") == 1 ? "  ✓" : "  …") : "");
            TextView mt = Ui.text(this, meta, 11, Ui.GREY, false);
            mt.setGravity(Gravity.END);
            col.addView(mt);
            col.setOnLongClickListener(new View.OnLongClickListener() {
                public boolean onLongClick(View v) { actions(m); return true; }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.gravity = mine ? Gravity.END : Gravity.START;
            lp.setMargins(Ui.dp(this, mine ? 48 : 0), Ui.dp(this, 3), Ui.dp(this, mine ? 0 : 48), Ui.dp(this, 3));
            box.addView(col, lp);
        }
        scroll.post(new Runnable() {
            public void run() { scroll.fullScroll(View.FOCUS_DOWN); }
        });
    }

    private void actions(final JSONObject m) {
        final boolean mine = App.m.myId().equals(m.optString("from")), text = m.optJSONObject("file") == null;
        java.util.ArrayList<String> items = new java.util.ArrayList<String>();
        if (text) items.add("Копировать");
        if (mine && text) items.add("Изменить");
        if (mine) items.add("Удалить у всех");
        items.add("Удалить у меня");
        final String[] arr = items.toArray(new String[0]);
        new AlertDialog.Builder(this).setItems(arr, new DialogInterface.OnClickListener() {
            public void onClick(DialogInterface d, int i) {
                String s = arr[i];
                final String mid = m.optString("mid");
                if (s.equals("Копировать")) Ui.copy(ChatActivity.this, m.optString("body"));
                else if (s.equals("Изменить")) Ui.ask(ChatActivity.this, "Изменить", m.optString("body"), true, new Ui.Input() {
                    public void done(String v) { if (v.trim().length() > 0) App.m.edit(chat, mid, v.trim()); }
                });
                else App.m.delete(chat, mid, s.equals("Удалить у всех"));
            }
        }).show();
    }

    private void openFile(final JSONObject file) {
        new Thread() {
            public void run() {
                try {
                    byte[] data;
                    if (file.has("blob")) {
                        ByteArrayOutputStream o = new ByteArrayOutputStream();
                        App.net.download(file.getJSONObject("blob"), o);
                        data = o.toByteArray();
                    } else {
                        data = App.m.fileData(file.getString("fid"));
                    }
                    if (data == null) throw new java.io.IOException("Файл недоступен");
                    // Saved to the app's own private downloads folder, then shared out.
                    File dir = new File(getExternalFilesDir(null), "received");
                    dir.mkdirs();
                    final File out = new File(dir, new File(file.optString("name", "file")).getName());
                    FileOutputStream fo = new FileOutputStream(out);
                    fo.write(data);
                    fo.close();
                    App.ui.post(new Runnable() {
                        public void run() { Ui.toast(ChatActivity.this, "Сохранено: " + out.getPath()); }
                    });
                } catch (final Throwable ex) {
                    App.ui.post(new Runnable() {
                        public void run() { Ui.toast(ChatActivity.this, "Не удалось: " + ex.getMessage()); }
                    });
                }
            }
        }.start();
    }

    @Override
    protected void onStart() {
        super.onStart();
        App.openChat = chat;
        App.observers.add(refresh);
        render();
    }

    @Override
    protected void onStop() {
        super.onStop();
        App.openChat = "";
        App.observers.remove(refresh);
    }
}
