package app.uzel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;

import org.json.JSONObject;

public class MainActivity extends Activity {
    private ListView list;
    private TextView empty, status;
    private List<JSONObject> chats;
    private final Runnable refresh = new Runnable() {
        public void run() { render(); }
    };
    private final Runnable tick = new Runnable() {
        public void run() {
            render();
            App.ui.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Ui.secure(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        LinearLayout bar = Ui.bar(this, "Uzel");
        TextView add = Ui.barButton(this, "＋"), cfg = Ui.barButton(this, "⚙");
        bar.addView(add);
        bar.addView(cfg);
        root.addView(bar);
        status = Ui.text(this, "", 12, Ui.GREY, false);
        status.setPadding(Ui.dp(this, 16), Ui.dp(this, 6), Ui.dp(this, 16), Ui.dp(this, 6));
        root.addView(status);
        empty = Ui.text(this, "Пока нет чатов.\nНажмите ＋, чтобы добавить контакт:\nобменяйтесь кодами контактов.", 16, Ui.GREY, false);
        empty.setGravity(android.view.Gravity.CENTER);
        empty.setPadding(Ui.dp(this, 24), Ui.dp(this, 48), Ui.dp(this, 24), 0);
        root.addView(empty);
        list = new ListView(this);
        list.setDivider(null);
        root.addView(list, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);

        add.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { addMenu(); }
        });
        cfg.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { startActivity(new Intent(MainActivity.this, SettingsActivity.class)); }
        });
        list.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            public void onItemClick(AdapterView<?> p, View v, int i, long id) {
                startActivity(new Intent(MainActivity.this, ChatActivity.class).putExtra("chat", chats.get(i).optString("id")));
            }
        });
        list.setAdapter(adapter);
        App.startService(this);
        if (App.m.myName().length() == 0) {
            Ui.ask(this, "Как вас зовут?", "Имя увидят ваши контакты", false, new Ui.Input() {
                public void done(String v) { App.m.setName(v.trim().length() == 0 ? "Без имени" : v.trim()); }
            });
        }
    }

    private void addMenu() {
        new AlertDialog.Builder(this).setItems(new String[] {"Добавить контакт по коду", "Создать группу", "Мой код контакта"},
                new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0) {
                            Ui.ask(MainActivity.this, "Код контакта", "Вставьте код, начинающийся с uzel:", true, new Ui.Input() {
                                public void done(String v) {
                                    try {
                                        startActivity(new Intent(MainActivity.this, ChatActivity.class).putExtra("chat", App.m.addContact(v)));
                                    } catch (IllegalArgumentException e) {
                                        Ui.toast(MainActivity.this, e.getMessage());
                                    }
                                }
                            });
                        } else if (which == 1) {
                            group();
                        } else {
                            startActivity(new Intent(MainActivity.this, SettingsActivity.class));
                        }
                    }
                }).show();
    }

    private void group() {
        final List<String> ids = App.m.contactIds();
        if (ids.isEmpty()) {
            Ui.toast(this, "Сначала добавьте контакты");
            return;
        }
        final String[] names = new String[ids.size()];
        final boolean[] on = new boolean[ids.size()];
        for (int i = 0; i < names.length; i++) names[i] = App.m.contactName(ids.get(i));
        new AlertDialog.Builder(this).setTitle("Участники")
                .setMultiChoiceItems(names, on, new DialogInterface.OnMultiChoiceClickListener() {
                    public void onClick(DialogInterface d, int i, boolean c) { on[i] = c; }
                })
                .setPositiveButton("Далее", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        final java.util.ArrayList<String> sel = new java.util.ArrayList<String>();
                        for (int i = 0; i < on.length; i++) if (on[i]) sel.add(ids.get(i));
                        if (sel.isEmpty()) return;
                        Ui.ask(MainActivity.this, "Название группы", "Название", false, new Ui.Input() {
                            public void done(String n) {
                                try {
                                    startActivity(new Intent(MainActivity.this, ChatActivity.class)
                                            .putExtra("chat", App.m.createGroup(n.trim().length() == 0 ? "Группа" : n.trim(), sel)));
                                } catch (IllegalArgumentException e) {
                                    Ui.toast(MainActivity.this, e.getMessage());
                                }
                            }
                        });
                    }
                }).setNegativeButton("Отмена", null).show();
    }

    private void render() {
        chats = App.m.chats();
        empty.setVisibility(chats.isEmpty() ? View.VISIBLE : View.GONE);
        adapter.notifyDataSetChanged();
        int n = App.net.connected();
        status.setText(n == 0 ? "Нет соединения с сервером — ищем ближайший…"
                : "Подключено серверов: " + n + (App.net.premium() ? " · ваш сервер: премиум" : ""));
        status.setTextColor(n == 0 ? Color.parseColor("#B45309") : Ui.GREY);
    }

    private final BaseAdapter adapter = new BaseAdapter() {
        public int getCount() { return chats == null ? 0 : chats.size(); }
        public Object getItem(int i) { return chats.get(i); }
        public long getItemId(int i) { return i; }
        public View getView(int i, View v, ViewGroup p) {
            JSONObject c = chats.get(i);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(Ui.dp(MainActivity.this, 16), Ui.dp(MainActivity.this, 12), Ui.dp(MainActivity.this, 16), Ui.dp(MainActivity.this, 12));
            LinearLayout top = new LinearLayout(MainActivity.this);
            top.addView(Ui.text(MainActivity.this, c.optString("title"), 17, Color.BLACK, true), new LinearLayout.LayoutParams(0, -2, 1));
            top.addView(Ui.text(MainActivity.this, new SimpleDateFormat("HH:mm").format(new Date(c.optLong("last"))), 12, Ui.GREY, false));
            row.addView(top);
            LinearLayout bottom = new LinearLayout(MainActivity.this);
            TextView pv = Ui.text(MainActivity.this, c.optString("preview"), 14, Ui.GREY, false);
            pv.setSingleLine(true);
            pv.setEllipsize(android.text.TextUtils.TruncateAt.END);
            bottom.addView(pv, new LinearLayout.LayoutParams(0, -2, 1));
            if (c.optInt("unread") > 0) {
                TextView u = Ui.text(MainActivity.this, " " + c.optInt("unread") + " ", 12, Color.WHITE, true);
                u.setBackground(Ui.bubble(Ui.GREEN, Ui.dp(MainActivity.this, 10)));
                bottom.addView(u);
            }
            row.addView(bottom);
            return row;
        }
    };

    @Override
    protected void onStart() {
        super.onStart();
        App.observers.add(refresh);
        App.ui.post(tick);
    }

    @Override
    protected void onStop() {
        super.onStop();
        App.observers.remove(refresh);
        App.ui.removeCallbacks(tick);
    }
}
