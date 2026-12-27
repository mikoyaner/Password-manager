package com.pwdmgr;

import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Pattern;

/** 跨 UI 复用的小工具：用户名校验、云端/本地库展示标签。
 *  与服务器 main.py 的 _USERNAME_RE、_validate_username 必须逐字符一致，
 *  否则会出现"客户端放行、服务器 400"或反之的错位。 */
public final class Account {

    private Account() {}

    // ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,18}[a-zA-Z0-9]$ 且非全数字
    // 长度 3~20；首尾必须字母数字（防 ".x" / "x." 这类难看的名字与路径注入）；
    // 中段允许 . _ -，但连续两点 ".." 由下面显式拒绝——三条规则与服务器
    // main.py._validate_username、桌面 app.valid_username 必须完全一致
    private static final Pattern P = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9._-]{1,18}[a-zA-Z0-9]$");

    public static boolean validUsername(String u) {
        if (u == null) return false;
        if (!P.matcher(u).matches()) return false;
        if (u.contains("..")) return false;   // 服务器同样拒绝：漏了这条会白跑一次 400
        return !u.matches("\\d+");   // 拒绝全数字：全数字名字与手机号/短号难区分，易被社工冒用
    }

    /** 本地库列表标签：库 #vid · label · @account · N 条 · 未上传/已同步。
     *  数据全部来自 meta.json（明文元数据，不含任何秘密）；
     *  never_uploaded 默认取 true——缺键的老 meta 必须按"没同步过"处理，
     *  反过来默认 false 会让人以为云端有备份而实际没有。 */
    public static String localVaultLabel(JSONObject meta) {
        String vid = meta.optString("vid");
        String label = meta.isNull("label") ? "" : meta.optString("label", "");
        String acct = meta.optString("last_account", "");
        int n = meta.optInt("record_count", 0);
        boolean neverUploaded = meta.optBoolean("never_uploaded", true);
        StringBuilder sb = new StringBuilder();
        sb.append("库 #").append(vid);
        if (!label.isEmpty()) sb.append(" · ").append(label);
        if (!acct.isEmpty()) sb.append(" · @").append(acct);
        sb.append(" · ").append(n).append(" 条");
        sb.append(neverUploaded ? " · 未上传" : " · 已同步");
        return sb.toString();
    }

    /** 云端历史库项标签：上传时间 · label · 云端#vid。
     *  upload_time 是服务器时钟（客户端不可伪造的排序依据），
     *  与本地 pwd_time/modified_at 无关，因此列表按它新→旧排即为"最近上传优先"。 */
    public static String serverVaultLabel(JSONObject v) {
        long ut = v.optLong("upload_time", 0);
        String time = ut == 0 ? "?" : new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ut));
        String label = v.isNull("label") ? "" : v.optString("label", "");
        StringBuilder sb = new StringBuilder();
        sb.append(time);
        if (!label.isEmpty()) sb.append(" · ").append(label);
        sb.append(" · 云端 #").append(v.optInt("vid"));
        return sb.toString();
    }

    /** 毫秒时间戳格式化（展示用）。0 显示成破折号而不是 1970-01-01。 */
    public static String fmt(long ms) {
        if (ms == 0) return "—";
        return new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date(ms));
    }
}
