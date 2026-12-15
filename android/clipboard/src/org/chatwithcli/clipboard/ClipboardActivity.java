package org.chatwithcli.clipboard;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public final class ClipboardActivity extends Activity {
    private TextView status;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(24 * getResources().getDisplayMetrics().density);
        form.setPadding(pad, pad, pad, pad);
        scroll.addView(form);
        setContentView(scroll);

        TextView title = new TextView(this);
        title.setTextSize(25);
        title.setText("CWC 剪贴板");
        form.addView(title);
        TextView note = new TextView(this);
        note.setText("配对后，每次点「接收一次」，再切回目标应用。90 秒内可由已授权的 CWC 写入一次。不会读取、粘贴或发送。");
        form.addView(note);
        status = new TextView(this);
        status.setText("当前：未开启接收");
        form.addView(status);
        button(form, "接收一次", () -> {
            try {
                startForegroundService(new Intent(this, ClipboardService.class));
                status.setText("已请求开始，最多接收一次；90 秒后自动结束。");
            } catch (RuntimeException e) {
                status.setText("无法开始接收，请查看 Android 权限和后台限制。");
            }
        });
        button(form, "取消接收", () -> {
            stopService(new Intent(this, ClipboardService.class));
            status.setText("当前：已取消");
        });
        TextView pairing = new TextView(this);
        pairing.setTextIsSelectable(true);
        button(form, "显示／隐藏配对码", () -> {
            if (pairing.length() != 0) {
                pairing.setText("");
                return;
            }
            buttonPairing(pairing);
        });
        button(form, "解除配对", () -> {
            stopService(new Intent(this, ClipboardService.class));
            ClipboardPair.forget(this);
            pairing.setText("");
            status.setText("已撤销旧配对码。");
        });
        form.addView(pairing);
    }

    private void buttonPairing(TextView pairing) {
        new Thread(() -> {
            try {
                final String code = ClipboardPair.load(this).code();
                runOnUiThread(() -> { if (!isFinishing()) pairing.setText(code); });
            } catch (Exception e) {
                runOnUiThread(() -> status.setText("无法创建本机配对码。"));
            }
        }, "cwc-clipboard-pair").start();
    }

    private void button(LinearLayout form, String label, Runnable action) {
        Button item = new Button(this);
        item.setText(label);
        item.setOnClickListener(v -> action.run());
        form.addView(item);
    }
}
