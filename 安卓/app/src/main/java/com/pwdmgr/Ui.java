package com.pwdmgr;

import android.content.DialogInterface;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import java.util.concurrent.Callable;
import java.util.function.Consumer;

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

    /** 后台执行耗时操作（Argon2id 派生 64 MB 内存，手机上 0.5~2 s），期间显示不可取消的进度弹窗；
     *  结果/异常回到 UI 线程再回调。审计 A7：这些派生/解密此前跑在主线程，低端机上直接 ANR。
     *  审计 A13：Activity 在后台执行期间被销毁（旋转/划走）时不再回调，避免往已销毁的界面弹窗。 */
    public static <T> void runHeavy(final AppCompatActivity act,
                                    final String message,
                                    final Callable<T> work,
                                    final Consumer<T> onOk,
                                    final Consumer<Exception> onErr) {
        View content = LayoutInflater.from(act).inflate(R.layout.dialog_progress, null);
        ((TextView) content.findViewById(R.id.msg)).setText(message);
        final AlertDialog d = new AlertDialog.Builder(act)
                .setView(content)
                .setCancelable(false)
                .create();
        d.show();
        new Thread(() -> {
            T result = null;
            Exception err = null;
            try {
                result = work.call();
            } catch (Exception e) {
                err = e;
            }
            final T fr = result;
            final Exception fe = err;
            act.runOnUiThread(() -> {
                if (act.isFinishing() || act.isDestroyed()) return;
                try { d.dismiss(); } catch (Exception ignore) {}
                if (fe != null) {
                    if (onErr != null) onErr.accept(fe);
                } else if (onOk != null) {
                    onOk.accept(fr);
                }
            });
        }, "pwdmgr-heavy").start();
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
