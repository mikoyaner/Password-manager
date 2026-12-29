package com.pwdmgr;

import android.content.Context;
import android.content.DialogInterface;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.Lifecycle;

import java.lang.ref.WeakReference;
import java.util.concurrent.Callable;

/** 界面小工具：弹窗保持打开、后台耗时操作、密码框显示切换。 */
public final class Ui {

    private Ui() {}

    /**
     * 让正按钮的点击逻辑完全由 action 控制：
     * 校验通过时 action 自行调用 d.dismiss()，失败时直接 return 即可。
     * 构造 AlertDialog 时正按钮 listener 传 null。
     */
    public static AlertDialog keepOpen(AlertDialog d, Runnable action) {
        d.setOnShowListener(x -> d.getButton(DialogInterface.BUTTON_POSITIVE)
                .setOnClickListener(v -> action.run()));
        return d;
    }

    public interface HeavyOk<T> { void onOk(AppCompatActivity host, T result); }
    public interface HeavyErr { void onErr(AppCompatActivity host, Exception err); }

    /** 后台执行耗时操作（Argon2id 派生 64 MB 内存），期间显示不可取消的进度弹窗。
     *
     *  审计 A13 修正：旧实现 Activity 旋转/销毁时直接 return——既不 dismiss 进度框，
     *  又把已成功结果丢掉（新建库已落盘却没建会话、解锁成功却没登记会话）。
     *  现在由 setRetainInstance(true) 的 Fragment 持有后台任务与结果：
     *  - 旧 Activity 销毁（onDetach）时立即 dismiss 进度框并解除旧界面引用；
     *  - 后台结果只等重建后的新 Activity 回到 RESUMED 再投递一次，回调用传入的 host（新实例）；
     *  - 若用户直接关闭退出（非配置重建），Fragment 不再被保留，结果不投递也不泄漏窗口。 */
    public static <T> void runHeavy(final AppCompatActivity act,
                                    final String message,
                                    final Callable<T> work,
                                    final HeavyOk<T> onOk,
                                    final HeavyErr onErr) {
        HeavyTaskFragment<T> f = new HeavyTaskFragment<>();
        f.setRetainInstance(true);   // 必须显式保留实例，旋转重建 Fragment 时字段与回调才不丢
        String tag = "ui_heavy_" + System.nanoTime();
        act.getSupportFragmentManager().beginTransaction().add(f, tag).commitNow();
        f.start(act, message, work, onOk, onErr);
    }

    @SuppressWarnings("deprecation")
    public static class HeavyTaskFragment<T> extends Fragment {
        private String message;
        private Callable<T> work;
        private HeavyOk<T> onOk;
        private HeavyErr onErr;
        private boolean started;
        private boolean finished;
        private boolean delivered;
        private T result;
        private Exception error;
        private AlertDialog progressDialog;
        private WeakReference<AppCompatActivity> hostRef = new WeakReference<>(null);
        private final Handler main = new Handler(Looper.getMainLooper());

        void start(AppCompatActivity act, String message, Callable<T> work,
                   HeavyOk<T> onOk, HeavyErr onErr) {
            this.message = message;
            this.work = work;
            this.onOk = onOk;
            this.onErr = onErr;
            this.hostRef = new WeakReference<>(act);
            showProgress(act);
            if (started) return;
            started = true;
            Thread t = new Thread(() -> {
                T r = null;
                Exception e = null;
                try {
                    r = this.work.call();
                } catch (Exception ex) {
                    e = ex;
                }
                final T fr = r;
                final Exception fe = e;
                main.post(() -> {
                    result = fr;
                    error = fe;
                    finished = true;
                    deliverIfPossible();
                });
            }, "pwdmgr-heavy");
            t.start();
        }

        private AppCompatActivity activeHost() {
            AppCompatActivity h = hostRef.get();
            return (h == null || h.isFinishing() || h.isDestroyed()) ? null : h;
        }

        private void showProgress(AppCompatActivity act) {
            dismissProgress();
            View content = LayoutInflater.from(act).inflate(R.layout.dialog_progress, null);
            ((TextView) content.findViewById(R.id.msg)).setText(message);
            progressDialog = new AlertDialog.Builder(act)
                    .setView(content).setCancelable(false).create();
            progressDialog.show();
        }

        private void dismissProgress() {
            if (progressDialog != null) {
                try {
                    if (progressDialog.isShowing()) progressDialog.dismiss();
                } catch (Exception ignore) {}
                progressDialog = null;
            }
        }

        @Override
        public void onAttach(Context ctx) {
            super.onAttach(ctx);
            if (ctx instanceof AppCompatActivity) hostRef = new WeakReference<>((AppCompatActivity) ctx);
        }

        @Override
        public void onResume() {
            super.onResume();
            AppCompatActivity h = activeHost();
            if (h == null) return;
            if (!finished) {
                showProgress(h);
            } else {
                deliverIfPossible();
            }
        }

        @Override
        public void onDetach() {
            dismissProgress();
            hostRef = new WeakReference<>(null);
            super.onDetach();
        }

        @Override
        public void onDestroy() {
            dismissProgress();
            super.onDestroy();
        }

        private void deliverIfPossible() {
            AppCompatActivity h = activeHost();
            if (!finished || delivered || !isResumed() || h == null
                    || !h.getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) return;
            delivered = true;
            dismissProgress();
            try {
                if (error != null) {
                    if (onErr != null) onErr.onErr(h, error);
                } else if (onOk != null) {
                    onOk.onOk(h, result);
                }
            } finally {
                try {
                    getParentFragmentManager().beginTransaction().remove(this).commitAllowingStateLoss();
                } catch (Exception ignore) {}
            }
        }
    }

    /** 切换密码输入框的显示/隐藏；返回切换后是否为明文显示。 */
    public static boolean togglePasswordVisible(EditText e) {
        boolean showing = isPasswordVisible(e);
        int sel = e.getSelectionStart();
        if (showing) {
            e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        } else {
            e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        }
        e.setSelection(sel < 0 ? e.length() : sel);
        return !showing;
    }

    /** 当前是否明文显示（用于切换眼睛图标）。 */
    public static boolean isPasswordVisible(EditText e) {
        return (e.getInputType() & InputType.TYPE_TEXT_VARIATION_PASSWORD) == 0;
    }
}
