package org.chatwithcli.clipboard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.Context;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class ClipboardService extends Service {
    private static final String CHANNEL = "cwc_clipboard";
    static final String STOP = "org.chatwithcli.clipboard.STOP";
    private static final int TIMEOUT = 90000;
    static volatile String status = "当前：未开启接收";
    // Invalidate queued writes immediately, even before Android schedules
    // onDestroy. The service and Activity run in this same application.
    private static volatile long generation;
    private long ticket;

    static Intent armIntent(Context context) {
        return new Intent(context, ClipboardService.class).putExtra("generation", generation);
    }

    static void cancel(Context context) {
        generation++;
        status = "当前：已取消";
        context.stopService(new Intent(context, ClipboardService.class));
    }

    private boolean live() {
        return armed && ticket == generation && SystemClock.elapsedRealtime() < expires;
    }
    private static final int LIMIT = 65536;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean started;
    private volatile boolean armed;
    private volatile SSLServerSocket listener;
    private volatile SSLSocket client;
    private volatile long expires;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || STOP.equals(intent.getAction()) || intent.getLongExtra("generation", -1) != generation) {
            status = "当前：已取消";
            disarm();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (started) return START_NOT_STICKY;
        started = true;
        ticket = generation;
        status = "正在准备本机接收…";
        NotificationManager notices = getSystemService(NotificationManager.class);
        notices.createNotificationChannel(new NotificationChannel(CHANNEL, "CWC 剪贴板", NotificationManager.IMPORTANCE_LOW));
        PendingIntent stop = PendingIntent.getService(this, 0,
            new Intent(this, ClipboardService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, ClipboardActivity.class), PendingIntent.FLAG_IMMUTABLE);
        Notification notice = new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_menu_edit)
            .setContentTitle("等待一次剪贴板写入")
            .setContentText("90 秒内接收一次。不会读取、粘贴或发送。")
            .setContentIntent(open)
            .addAction(new Notification.Action.Builder(null, "取消接收", stop).build()).build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
        } else {
            startForeground(1, notice);
        }
        expires = SystemClock.elapsedRealtime() + TIMEOUT;
        armed = true;
        ui.postDelayed(() -> {
            if (armed && ticket == generation) status = "接收已超时。";
            disarm();
            stopSelf();
        }, TIMEOUT);
        new Thread(this::receive, "cwc-clipboard-local").start();
        return START_NOT_STICKY;
    }

    private void receive() {
        try {
            ClipboardPair pair = ClipboardPair.load(this);
            try (SSLServerSocket server = (SSLServerSocket) pair.tls().getServerSocketFactory().createServerSocket()) {
                listener = server;
                if (!armed) return;
                server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127,0,0,1}), 38143), 2);
                if (!live()) return;
                status = "等待已配对的 Agent 写入一次，最多 90 秒。";
                for (int attempts = 0; live() && attempts < 12; attempts++) {
                    int remaining = (int) (expires - SystemClock.elapsedRealtime());
                    if (remaining <= 0) break;
                    server.setSoTimeout(remaining);
                    try (SSLSocket connection = (SSLSocket) server.accept()) {
                        client = connection;
                        if (!armed) return;
                        connection.setSoTimeout(Math.min(remaining, 3500));
                        if (oneRequest(connection, pair.secret)) return;
                    } catch (Exception ignored) {
                        // Never log a request, credential, clipboard value, or exception with data.
                    } finally {
                        client = null;
                    }
                }
            } finally {
                Arrays.fill(pair.secret, (byte) 0);
            }
        } catch (Exception ignored) {
            if (live()) status = "无法启动接收，请检查本机端口和系统限制。";
        } finally {
            if (armed && ticket == generation && status.startsWith("等待")) {
                status = "接收已结束，未确认写入。";
            }
            stopSelf();
        }
    }

    private boolean oneRequest(SSLSocket connection, byte[] secret) throws Exception {
        DataInputStream in = new DataInputStream(connection.getInputStream());
        DataOutputStream out = new DataOutputStream(connection.getOutputStream());
        if (in.readInt() != 0x43574331) return false; // CWC1
        byte[] token = new byte[32];
        boolean authenticated;
        try {
            in.readFully(token);
            authenticated = MessageDigest.isEqual(token, secret);
        } finally {
            Arrays.fill(token, (byte) 0);
        }
        if (!authenticated) return false;
        int n = in.readInt();
        if (n <= 0 || n > LIMIT) return false;
        byte[] bytes = new byte[n];
        final String text;
        try {
            in.readFully(bytes);
            text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        if (text.indexOf('\0') >= 0) return false;
        CountDownLatch finished = new CountDownLatch(1);
        AtomicBoolean accepted = new AtomicBoolean(false);
        ui.post(() -> {
            try {
                if (!live()) return;
                armed = false;
                ClipboardManager clipboard = getSystemService(ClipboardManager.class);
                ClipData clip = ClipData.newPlainText("CWC", text);
                if (Build.VERSION.SDK_INT >= 33) {
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    clip.getDescription().setExtras(extras);
                }
                // Public, write-only API. Do not query or verify old/new content.
                clipboard.setPrimaryClip(clip);
                accepted.set(true);
                status = "已请求系统写入。请到目标应用手动粘贴确认。";
            } catch (RuntimeException ignored) {
                status = "系统拒绝了写入，请检查设备策略。";
            } finally {
                finished.countDown();
            }
        });
        if (!finished.await(2, TimeUnit.SECONDS)) {
            armed = false;
            return true;
        }
        out.writeByte(accepted.get() ? 1 : 0);
        out.flush();
        return true;
    }

    private void disarm() {
        armed = false;
        ui.removeCallbacksAndMessages(null);
        SSLSocket activeClient = client;
        SSLServerSocket activeListener = listener;
        try { if (activeClient != null) activeClient.close(); } catch (Exception ignored) {}
        try { if (activeListener != null) activeListener.close(); } catch (Exception ignored) {}
    }

    @Override public void onDestroy() { disarm(); super.onDestroy(); }
    @Override public IBinder onBind(Intent intent) { return null; }
}
