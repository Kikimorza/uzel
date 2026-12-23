package app.uzel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.List;

import org.json.JSONObject;

public class SettingsActivity extends Activity {
    private LinearLayout box;
    private final Runnable refresh = new Runnable() {
        public void run() { render(); }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Ui.secure(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.addView(Ui.bar(this, "Настройки"));
        ScrollView sv = new ScrollView(this);
        box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(Ui.dp(this, 16), Ui.dp(this, 8), Ui.dp(this, 16), Ui.dp(this, 24));
        sv.addView(box);
        root.addView(sv);
        setContentView(root);
    }

    private TextView head(String s) {
        TextView t = Ui.text(this, s, 13, Ui.GREEN, true);
        t.setPadding(0, Ui.dp(this, 20), 0, Ui.dp(this, 4));
        return t;
    }

    private TextView item(String s, View.OnClickListener l) {
        TextView t = Ui.text(this, s, 16, Color.BLACK, false);
        t.setPadding(0, Ui.dp(this, 10), 0, Ui.dp(this, 10));
        if (l != null) t.setOnClickListener(l);
        return t;
    }

    private void render() {
        box.removeAllViews();
        box.addView(head("ПРОФИЛЬ"));
        box.addView(item("Имя: " + App.m.myName() + "  (изменить)", new View.OnClickListener() {
            public void onClick(View v) {
                Ui.ask(SettingsActivity.this, "Имя", App.m.myName(), false, new Ui.Input() {
                    public void done(String s) { if (s.trim().length() > 0) App.m.setName(s.trim()); }
                });
            }
        }));
        box.addView(item("Скопировать мой код контакта", new View.OnClickListener() {
            public void onClick(View v) { Ui.copy(SettingsActivity.this, App.m.myCode()); }
        }));
        box.addView(item("Отправить мой код…", new View.OnClickListener() {
            public void onClick(View v) {
                startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_TEXT, App.m.myCode()), "Отправить код"));
            }
        }));
        box.addView(Ui.text(this, "Код можно отдать любым способом — он не секретен, но подписан вашим ключом, подделать его нельзя.", 12, Ui.GREY, false));

        box.addView(head("СОЕДИНЕНИЕ"));
        int n = App.net.connected();
        box.addView(item(n == 0 ? "Нет соединения. Ищем сервер в сети и по списку…"
                : "Подключено серверов: " + n + "\n" + (App.net.premium()
                ? "Ваш сервер достаточно мощный: премиум включён (файлы до 100 МБ, хранение 90 дней)."
                : "Режим обычного пользователя (файлы до 4 МБ, хранение 7 дней)."), null));

        box.addView(head("МОИ СЕРВЕРЫ"));
        List<JSONObject> homes = App.m.servers("homes");
        if (homes.isEmpty()) box.addView(Ui.text(this, "Свой сервер не подключён. Установите его на Ubuntu одной командой (см. README) и вставьте ссылку из консоли.", 13, Ui.GREY, false));
        for (final JSONObject s : homes) {
            box.addView(item(s.optString("a") + (s.has("t") ? "  · владелец" : "") + "   ✕", new View.OnClickListener() {
                public void onClick(View v) {
                    new AlertDialog.Builder(SettingsActivity.this).setMessage("Убрать сервер " + s.optString("a") + "?")
                            .setPositiveButton("Убрать", new DialogInterface.OnClickListener() {
                                public void onClick(DialogInterface d, int w) { App.m.removeServer(s.optString("fp")); }
                            }).setNegativeButton("Отмена", null).show();
                }
            }));
        }
        box.addView(item("＋ Добавить сервер по ссылке", new View.OnClickListener() {
            public void onClick(View v) {
                Ui.ask(SettingsActivity.this, "Ссылка сервера", "uzel://pair?…  или  адрес:порт#отпечаток", true, new Ui.Input() {
                    public void done(String s) {
                        try {
                            App.m.addServer(s);
                            App.net.kick();
                        } catch (IllegalArgumentException e) {
                            Ui.toast(SettingsActivity.this, e.getMessage());
                        }
                    }
                });
            }
        }));
        box.addView(item("Искать серверы в локальной сети", new View.OnClickListener() {
            public void onClick(View v) {
                new Thread() {
                    public void run() { App.net.discover(); App.net.kick(); }
                }.start();
                Ui.toast(SettingsActivity.this, "Ищем…");
            }
        }));
        box.addView(Ui.text(this, "Известных серверов: " + App.m.servers("known").size(), 12, Ui.GREY, false));
    }

    @Override
    protected void onStart() {
        super.onStart();
        App.observers.add(refresh);
        render();
    }

    @Override
    protected void onStop() {
        super.onStop();
        App.observers.remove(refresh);
    }
}
