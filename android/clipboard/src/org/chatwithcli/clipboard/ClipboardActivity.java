package org.chatwithcli.clipboard;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public final class ClipboardActivity extends Activity {
    private TextView status;
    private int pairingRequest;
    private final Runnable refresh = new Runnable() {
        public void run() {
            status.setText(ClipboardService.status);
            status.postDelayed(this, 500);
        }
    };

    @Override protected void onResume() {
        super.onResume();
        status.post(refresh);
    }

    @Override protected void onPause() {
        status.removeCallbacks(refresh);
        super.onPause();
    }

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
        note.setText("首次配对：在本机 Termux 执行 cwc agent clipboard pair，将下方配对码粘贴到隐藏提示中，重新连接 Agent。配对码只给本机，勿发给他人。\n\n每次点「接收一次」，再切回目标应用。90 秒内允许已授权的 CWC 覆盖剪贴板一次。不会读取、粘贴或发送。");
        form.addView(note);
        status = new TextView(this);
        status.setText("当前：未开启接收");
        form.addView(status);
        button(form, "接收一次", () -> {
            try {
                startForegroundService(ClipboardService.armIntent(this));
            } catch (RuntimeException e) {
                ClipboardService.status = "无法开始接收，请查看 Android 权限和后台限制。";
            }
        });
        button(form, "取消接收", () -> {
            ClipboardService.cancel(this);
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
            ClipboardService.cancel(this);
            pairingRequest++;
            pairing.setText("");
            ClipboardService.status = ClipboardPair.forget(this)
                ? "已撤销旧配对码。可在 Termux 执行 cwc agent clipboard unpair。"
                : "已停止接收，无法确认撤销。请重试并检查本机存储。";
        });
        form.addView(pairing);
    }

    private void buttonPairing(TextView pairing) {
        final int request = ++pairingRequest;
        new Thread(() -> {
            try {
                final String code = ClipboardPair.load(this).code();
                runOnUiThread(() -> { if (request == pairingRequest && !isFinishing()) pairing.setText(code); });
            } catch (Exception e) {
                runOnUiThread(() -> { ClipboardService.status = "无法创建本机配对码。"; });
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
