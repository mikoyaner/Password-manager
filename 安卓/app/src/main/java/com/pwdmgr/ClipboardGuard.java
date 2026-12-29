package com.pwdmgr;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;

/** 记录"我们最后复制进剪贴板的值"，只清自己写的，别把用户后来复制的东西抹掉。
 *
 *  审计 A2：
 *  1. 写入时打上"敏感内容"标记（Android 13+ 的 EXTRA_IS_SENSITIVE），系统剪贴板预览
 *     会打码、不会把它当作可同步到云端的历史条目；
 *  2. 记下到期时间，回到前台时若已到期立即清——以前只靠一个 Handler 定时器，
 *     App 退到后台后定时器被冻结，密码会在剪贴板里一直留到下次进入主界面；
 *  3. 到期清理时无条件尝试清空剪贴板（之前先读再比对的读法在部分 ROM 上抛异常，
 *     导致永远清不掉），读得到就只清自己写的那份，读不到就直接清。 */
public final class ClipboardGuard {

    /** Android 13 起的系统常量值；compileSdk 34 可直接引用，但为兼容旧编译期这里写字面值。 */
    private static final String EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE";

    private static volatile String value;
    private static volatile long expireAt;     // 0 = 没有待清理的内容

    private ClipboardGuard() {}

    /** 复制并登记到期时间（clearSeconds <= 0 表示用户设置了"不清空"）。 */
    public static synchronized void set(Context c, String v, int clearSeconds) {
        value = v;
        expireAt = clearSeconds > 0 ? System.currentTimeMillis() + clearSeconds * 1000L : 0;
        try {
            ClipboardManager cm =
                    (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) return;
            ClipData cd = ClipData.newPlainText("pwdmgr", v);
            if (Build.VERSION.SDK_INT >= 33) {
                cd.getDescription().setExtras(new android.os.PersistableBundle());
                cd.getDescription().getExtras().putBoolean(EXTRA_IS_SENSITIVE, true);
            }
            cm.setPrimaryClip(cd);
        } catch (Exception ignore) {}
    }

    public static void set(String v) { set(null, v, 0); }

    /** 回到前台时调用：到了约定时间就清。 */
    public static synchronized void clearIfExpired(Context c) {
        long t = expireAt;
        if (t != 0 && System.currentTimeMillis() >= t) clearIfOurs(c);
    }

    public static synchronized void clearIfOurs(Context c) {
        String v = value;
        if (v == null || c == null) {
            value = null; expireAt = 0;
            return;
        }
        try {
            ClipboardManager cm =
                    (ClipboardManager) c.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) return;   // 保留跟踪，下次再试

            boolean readOk = false;
            ClipData cur = null;
            try {
                cur = cm.getPrimaryClip();
                readOk = true;
            } catch (Exception ignore) {
                readOk = false;       // 后台禁读：直接走下方覆盖清空
            }
            if (readOk && cur != null) {
                boolean ours = false;
                try {
                    if (cur.getItemCount() > 0) {
                        CharSequence t = cur.getItemAt(0).coerceToText(c);
                        ours = t != null && v.contentEquals(t);
                    }
                } catch (Exception ignore) {}
                if (!ours) {
                    // 明确读到了别人的新剪贴板内容：不抹掉用户的剪贴板，结束跟踪即可
                    value = null; expireAt = 0;
                    return;
                }
            }
            // cur == null（Android 10+ 后台读常返回 null，不等于剪贴板已空）或读异常：
            // 绝不能直接 return——直接写空剪贴板覆盖，成功后再清跟踪状态。
            cm.setPrimaryClip(ClipData.newPlainText("", ""));
            value = null;
            expireAt = 0;
        } catch (Exception e) {
            // 后台写剪贴板也被系统拒绝：保留跟踪并保持"已到期"状态，回前台 onResume 时补清
            expireAt = System.currentTimeMillis();
        }
    }
}
