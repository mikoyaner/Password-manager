package com.pwdmgr;

import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.FrameLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** 临时 debug-only E 组测试：Ui.runHeavy 跨旋转投递。 */
public class DebugHeavySelfTestActivity extends AppCompatActivity {
    private static final AtomicReference<HeavyTestState> STATE = new AtomicReference<>();

    private static class HeavyTestState {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<AppCompatActivity> cbHost = new AtomicReference<>();
        AtomicReference<String> cbResult = new AtomicReference<>();
        AtomicReference<Exception> cbErr = new AtomicReference<>();
        AppCompatActivity original;
    }

    private void log(String line) {
        android.util.Log.e("PwmgrSelfTest", line);
        try {
            File dir = getExternalFilesDir(null);
            if (dir != null) {
                try (FileOutputStream fos = new FileOutputStream(new File(dir, "selftest.log"), true)) {
                    fos.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                    fos.getFD().sync();
                }
            }
        } catch (Exception ignore) {}
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        FrameLayout fl = new FrameLayout(this);
        TextView tv = new TextView(this);
        tv.setText("自检 E：旋转与重任务回调投递…");
        tv.setPadding(40, 40, 40, 40);
        fl.addView(tv);
        setContentView(fl);

        HeavyTestState st = STATE.get();
        if (st == null) {
            st = new HeavyTestState();
            st.original = this;
            STATE.set(st);
            log("CASE_BEGIN E_UiRunHeavyAcrossRotation");

            final HeavyTestState fst = st;
            Ui.runHeavy(this, "自检重任务",
                    () -> { Thread.sleep(3500); return "HEAVY_OK"; },
                    (host, r) -> { fst.cbHost.set(host); fst.cbResult.set(r); fst.latch.countDown(); },
                    (host, e) -> { fst.cbHost.set(host); fst.cbErr.set(e); fst.latch.countDown(); });

            new Thread(() -> {
                int fail = DebugSelfTestActivity.logicFailures;
                try {
                    Thread.sleep(350);
                    final HeavyTestState runSt = fst;
                    new Handler(Looper.getMainLooper()).post(() ->
                            runSt.original.setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE));
                    boolean got = fst.latch.await(15, TimeUnit.SECONDS);
                    Thread.sleep(900);
                    AppCompatActivity cb = fst.cbHost.get();
                    if (!got) throw new AssertionError("timeout: runHeavy result dropped");
                    if (fst.cbErr.get() != null) throw new AssertionError("err callback: " + fst.cbErr.get());
                    if (!"HEAVY_OK".equals(fst.cbResult.get())) throw new AssertionError("result lost");
                    if (cb == null || cb == fst.original) throw new AssertionError("callback not delivered to recreated host");
                    if (cb.isFinishing() || cb.isDestroyed()) throw new AssertionError("callback host already destroyed");
                    for (androidx.fragment.app.Fragment f :
                            cb.getSupportFragmentManager().getFragments()) {
                        if (f instanceof Ui.HeavyTaskFragment) throw new AssertionError("progress fragment leaked");
                    }
                    log("PASS E_UiRunHeavyAcrossRotation (delivered to recreated Activity instance)");
                } catch (Throwable t) {
                    fail++;
                    log("FAIL E_UiRunHeavyAcrossRotation : " + t.getClass().getSimpleName() + " " + t.getMessage());
                }
                log("SELFTEST_ALL_DONE total_failures=" + fail);
                VaultHolder.setRekeying(false);
                try { VaultHolder.get().clearAll(); } catch (Exception ignore) {}
                final AppCompatActivity hostToFinish = fst.cbHost.get();
                new Handler(Looper.getMainLooper()).post(() -> {
                    if (hostToFinish != null) hostToFinish.finishAffinity();
                    Intent i = new Intent(DebugHeavySelfTestActivity.this, HomeActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                    // 用 ApplicationContext 发 Intent 避免引用已销毁 Activity 窗口
                    getApplicationContext().startActivity(i);
                });
            }, "debug-heavy-test").start();
        }
    }
}
