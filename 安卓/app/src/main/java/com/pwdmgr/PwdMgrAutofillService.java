package com.pwdmgr;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.text.TextUtils;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import org.json.JSONObject;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 自动填充服务（Android Autofill 框架）。
 * 仅在本机库已解锁（VaultHolder 内存态）时提供填充/捕获；库密码绝不落盘、绝不上云。
 * 注意：Chrome/Edge 等自带密码管理的浏览器不会把网页密码框交给第三方 autofill，属系统限制。
 */
public class PwdMgrAutofillService extends AutofillService {

    /** 可信浏览器包名白名单（审计 A1，P0）。
     *
     *  Android 允许任意应用对自己的 WebView 调 setWebDomain() 把"当前网站"声明成任意域名，
     * 结构里的 webDomain 并不是系统核验过的事实。若对任何应用都采信它，恶意应用只需
     * 声明 webDomain=github.com 并画一个假登录页，就能让本服务把 GitHub 的密码送到它手里。
     *  因此：只有白名单内浏览器包里的 WebView 节点，其 webDomain 才被采信；
     *  其它应用（含自带 WebView 登录页的普通 App）一律不采信域名，退回到更严格的
     *  "无网址记录 + 标题 = 应用名"匹配。代价是少数浏览器/内嵌网页不出现填充建议，
     *  用户仍可手动复制粘贴。 */
    private static final Set<String> TRUSTED_BROWSERS = new HashSet<>(Arrays.asList(
            "com.android.browser",                 // AOSP Browser
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
            "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fennec_fdroid",
            "org.mozilla.focus", "org.mozilla.klar", "org.mozilla.reference.browser",
            "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
            "com.duckduckgo.mobile.android", "com.duckduckgo.mobile.android.vpn",
            "com.microsoft.emmx", "com.microsoft.emmx.beta", "com.microsoft.emmx.canary",
            "com.opera.browser", "com.opera.mini.native", "com.opera.touch",
            "com.sec.android.app.sbrowser",        // Samsung Internet
            "com.vivaldi.browser", "com.kiwibrowser.browser", "com.stouty.privacy.browser",
            "com.google.android.apps.chrome", "com.ecosia.android", "com.naver.browser",
            "com.baidu.browser.inter", "com.UCMobile.intl", "com.UCMobile", "com.lemurbrowser.extensions.dev"));

    /** 审计报告 B5：单线程 executor 串行执行落库（避免并发保存/ANR）。 */
    private final java.util.concurrent.ExecutorService saveExecutor =
            java.util.concurrent.Executors.newSingleThreadExecutor();

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        List<FillContext> ctxs = request.getFillContexts();
        String pkg = lower(packageOf(ctxs.get(ctxs.size() - 1).getStructure()));
        // 不参与本应用自己的密码框：编辑记录时系统会反过来提示“保存到密码管理器”，
        // 形成重复保存/自我填充的弹窗（记录本来就是要写入本库的）
        if (getPackageName().equals(pkg)) {
            callback.onSuccess(null);
            return;
        }
        Parsed pf = parseAll(ctxs, pkg);

        if (pf.passwordId == null) { // 页面没有密码框，不参与
            callback.onSuccess(null);
            return;
        }

        VaultHolder h = VaultHolder.get();
        FillResponse.Builder resp = new FillResponse.Builder();

        if (!h.isUnlocked()) {
            // 未解锁：要求先认证（打开 App 解锁），不暴露任何凭据
            Intent unlock = new Intent(this, HomeActivity.class)
                    .putExtra("autofill_unlock", true)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            PendingIntent pi = PendingIntent.getActivity(this, 100, unlock,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            List<AutofillId> all = new ArrayList<>();
            if (pf.usernameId != null) all.add(pf.usernameId);
            all.add(pf.passwordId);
            resp.setAuthentication(all.toArray(new AutofillId[0]),
                    pi.getIntentSender(), presentation("打开密码管理器以解锁"));
            callback.onSuccess(resp.build());
            return;
        }

        try {
            String domain = pf.webDomain == null ? "" : pf.webDomain.toLowerCase(Locale.US);
            String appLabel = domain.isEmpty() ? appLabel(pkg) : null;
            Vault v = h.getVault();
            List<JSONObject> recs = v.activeRecords();
            int added = 0;
            for (JSONObject r : recs) {
                if (added >= 5) break;
                if ("apikey".equals(r.optString("type"))) continue;
                String pass = r.isNull("password") ? "" : r.optString("password");
                if (pass.isEmpty()) continue;
                if (!matches(r, domain, appLabel)) continue;
                String user = r.isNull("username") ? "" : r.optString("username");
                Dataset.Builder ds = new Dataset.Builder(
                        presentation(r.optString("title") + " · " + user));
                if (pf.usernameId != null)
                    ds.setValue(pf.usernameId, AutofillValue.forText(user));
                ds.setValue(pf.passwordId, AutofillValue.forText(pass));
                resp.addDataset(ds.build());
                added++;
            }

            // 捕获（保存）：声明数据类型为"用户名 + 密码"，系统据此给出正确的保存提示
            List<AutofillId> req = new ArrayList<>();
            req.add(pf.passwordId);
            if (pf.usernameId != null) req.add(pf.usernameId);
            SaveInfo.Builder sb = new SaveInfo.Builder(
                    SaveInfo.SAVE_DATA_TYPE_PASSWORD | SaveInfo.SAVE_DATA_TYPE_USERNAME,
                    req.toArray(new AutofillId[0]));
            if (pf.usernameId != null) sb.setOptionalIds(new AutofillId[]{pf.usernameId});
            sb.setDescription("是否保存这条凭据到密码管理器？");
            resp.setSaveInfo(sb.build());

            callback.onSuccess(resp.build());
        } catch (Exception e) {
            callback.onFailure("填充失败: " + e.getMessage());
        }
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        List<FillContext> ctxs = request.getFillContexts();
        String pkg = lower(packageOf(ctxs.get(ctxs.size() - 1).getStructure()));
        if (getPackageName().equals(pkg)) {
            callback.onSuccess();   // 忽略自身包：不重复保存
            return;
        }
        Parsed pf = parseAll(ctxs, pkg);
        String pass = pf.passwordValue;
        if (pf.passwordId == null || TextUtils.isEmpty(pass)) {
            callback.onFailure("未捕获到密码");
            return;
        }
        VaultHolder h = VaultHolder.get();
        if (!h.isUnlocked() || h.getVault() == null) {
            // 未解锁时没有主密钥可用；系统已问过是否保存，但这里无法加密落盘
            callback.onFailure("密码管理器未解锁");
            return;
        }
        // 只有可信域名才会被记录；非浏览器应用捕获到的凭据不带网址，标题用应用名
        String url = TextUtils.isEmpty(pf.webDomain) ? "" : "https://" + pf.webDomain;
        String title = !TextUtils.isEmpty(pf.webDomain) ? pf.webDomain
                : (appLabel(pkg) != null ? appLabel(pkg) : pkg);
        String user = pf.usernameValue == null ? "" : pf.usernameValue;
        // 审计报告 B5：落库放到单线程 executor（避免服务主线程 AES-GCM+全库重写
        // 造成 ANR），回调在落库**之后**诚实返回，不做"先成功后失败"
        final String fTitle = title;
        final String fUrl = url;
        final String fUser = user;
        final String fPass = pass;
        saveExecutor.execute(() -> {
            try {
                // 审计新3 残留：本 lambda 跑在 executor 线程，不受 UI 消息队列
                // 约束。若此刻正在改库密码（rekey），这里取到的是【旧】key/salt，
                // 落盘可能插在 rekey 写盘之后，把新密文覆盖成旧密钥加密的文件
                // → 一律拒绝，让用户稍后再触发一次保存即可。
                if (VaultHolder.isRekeying()) {
                    callback.onFailure("密码库正在改密，请稍后重试");
                    return;
                }
                // 审计报告 S1：同锁内一次取整份会话快照——executor 排队期间用户
                // 切库/换会话，也不会出现"A 库内容用 B 库密钥加密写进 B 库"的串库
                VaultHolder.Snapshot snap = h.snapshot();
                if (snap == null || snap.vault == null) {
                    callback.onFailure("密码管理器未解锁");
                    return;
                }
                Storage storage = new Storage(this);
                boolean dup;
                byte[] blob = null;
                long pwdTime = 0;
                long modifiedAt = 0;
                String label = null;
                int recCount = 0;
                // B4 残留修复：去重 + 新增 + 序列化 + 加密全部在 Vault 自己的
                // 监视器锁内（与 UI 线程的 add/update 互斥），锁外只写文件
                synchronized (snap.vault) {
                    dup = hasSameLogin(snap.vault, fUrl, fUser, fPass);
                    if (!dup) {
                        snap.vault.add(Vault.TYPE_LOGIN, fTitle,
                                fUrl.isEmpty() ? null : fUrl,
                                fUser.isEmpty() ? null : fUser,
                                fPass, null, "自动捕获");
                        blob = Crypto.encryptVault(snap.vault.toJson(),
                                                   snap.key, snap.salt);
                        pwdTime = snap.vault.pwdTime;
                        modifiedAt = snap.vault.modifiedAt;
                        label = snap.vault.label;
                        recCount = snap.vault.activeRecords().size();
                    }
                }
                if (dup) {
                    callback.onSuccess();   // 重复凭据：无事可做
                    return;
                }
                // 复核代数 + 写盘同样在 Vault 锁内（与 UI 线程的 persist / 改库密码写盘互斥）：
                // 锁外"复核 → 写盘"之间仍可能插进一次改库密码的写盘，随后这里用旧密钥
                // 密文把新文件覆盖掉（磁盘=旧密码、会话=新密码，下次新密码解不开）
                synchronized (snap.vault) {
                    // 写盘前确认该库仍是当前解锁的库（S1），且会话没有被整体换掉（A3：
                    // 排队期间若发生拉取覆盖/改库密码/重新解锁，手里的库内容和密钥都已过期，
                    // 只比对 vid 挡不住——那几种操作都不改 vid）
                    if (!h.isCurrent(snap)) {
                        callback.onFailure("密码库刚刚更新过，请重新触发自动保存");
                        return;
                    }
                    storage.saveVaultSnapshot(snap.vid, blob, pwdTime, modifiedAt,
                                              label, recCount, true);
                }
                storage.logSync(snap.vid, "自动捕获保存 " + fTitle + " / " + fUser);
                callback.onSuccess();
            } catch (Exception e) {
                callback.onFailure("保存失败: " + e.getMessage());
            }
        });
    }

    /** 同 URL + 同用户名 + 同密码视为重复，避免每次登录都新增一条。 */
    private static boolean hasSameLogin(Vault v, String url, String user, String pass) {
        try {
            for (JSONObject r : v.activeRecords()) {
                if (!Vault.TYPE_LOGIN.equals(r.optString("type"))) continue;
                String rp = r.isNull("password") ? "" : r.optString("password");
                String ru = r.isNull("username") ? "" : r.optString("username");
                String rurl = r.isNull("url") ? "" : r.optString("url");
                if (pass.equals(rp) && user.equals(ru) && url.equals(rurl)) return true;
            }
        } catch (Exception ignore) {}
        return false;
    }

    // ---- 结构解析 ----

    static class Parsed {
        AutofillId usernameId, passwordId;
        String usernameValue, passwordValue;
        String webDomain;
    }

    /** 遍历请求里的【全部】FillContext（审计 A9）：不少应用在聚焦输入框时会提交多份结构，
     *  输入框可能只出现在其中一份里；只看最后一份会漏掉字段，表现为"该出现填充建议时没有"。
     *  采用"最后一个含密码框的结构"，都没有则退回最后一份。 */
    private Parsed parseAll(List<FillContext> ctxs, String pkg) {
        boolean trustWeb = TRUSTED_BROWSERS.contains(pkg);
        Parsed chosen = null;
        Parsed last = null;
        for (FillContext c : ctxs) {
            if (c == null) continue;
            AssistStructure st = c.getStructure();
            if (st == null) continue;
            Parsed p = parse(st, trustWeb);
            last = p;
            if (p.passwordId != null) chosen = p;
        }
        return chosen != null ? chosen : (last != null ? last : new Parsed());
    }

    private Parsed parse(AssistStructure s, boolean trustWeb) {
        Parsed p = new Parsed();
        for (int w = 0; w < s.getWindowNodeCount(); w++) {
            AssistStructure.WindowNode win = s.getWindowNodeAt(w);
            if (win == null) continue;
            walk(win.getRootViewNode(), p, trustWeb);
        }
        return p;
    }

    private void walk(AssistStructure.ViewNode n, Parsed p, boolean trustWeb) {
        if (n == null) return;
        int imp = n.getImportantForAutofill();
        if (imp == View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) return;   // 连子树一起排除
        // A1：域名只采信可信浏览器包里的 WebView 节点（见 TRUSTED_BROWSERS 注释）
        if (trustWeb && p.webDomain == null && n.getWebDomain() != null
                && "android.webkit.WebView".contentEquals(n.getClassName())) {
            p.webDomain = n.getWebDomain();
        }
        AutofillId id = n.getAutofillId();
        if (id != null && imp != View.IMPORTANT_FOR_AUTOFILL_NO
                && imp != View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) {
            String hint = lower(n.getHint());
            String cls = lower(n.getClassName());
            boolean isPass = hasHint(n, View.AUTOFILL_HINT_PASSWORD)
                    || containsAny(hint, "password", "密码")
                    || containsAny(cls, "password");
            boolean isUser = !isPass && (hasHint(n, View.AUTOFILL_HINT_USERNAME)
                    || hasHint(n, View.AUTOFILL_HINT_EMAIL_ADDRESS)
                    || hasHint(n, View.AUTOFILL_HINT_NAME)
                    || containsAny(hint, "用户名", "邮箱", "账号", "user", "email", "account", "login"));
            if (isPass && p.passwordId == null) {
                p.passwordId = id;
                p.passwordValue = text(n);
            } else if (isUser && p.usernameId == null) {
                p.usernameId = id;
                p.usernameValue = text(n);
            }
        }
        for (int i = 0; i < n.getChildCount(); i++) walk(n.getChildAt(i), p, trustWeb);
    }

    /** 应用显示名（启动器里的名字）；查不到返回 null。用于非浏览器应用的"标题 = 应用名"匹配。 */
    private String appLabel(String pkg) {
        if (pkg == null || pkg.isEmpty()) return null;
        try {
            PackageManager pm = getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            CharSequence label = pm.getApplicationLabel(ai);
            return label == null ? null : label.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String packageOf(AssistStructure s) {
        try {
            if (s.getActivityComponent() != null) return s.getActivityComponent().getPackageName();
        } catch (Exception ignore) {}
        return "";
    }

    private static String text(AssistStructure.ViewNode n) {
        AutofillValue av = n.getAutofillValue();
        if (av != null && av.isText()) {
            CharSequence c = av.getTextValue();
            if (c != null) return c.toString();
        }
        CharSequence tv = n.getText();
        return tv == null ? null : tv.toString();
    }

    private static boolean hasHint(AssistStructure.ViewNode n, String target) {
        String[] hints = n.getAutofillHints();
        if (hints == null) return false;
        for (String h : hints) if (h != null && target.contentEquals(h)) return true;
        return false;
    }

    private static String lower(String s) { return s == null ? null : s.toLowerCase(Locale.US); }

    private static boolean containsAny(String hay, String... needles) {
        if (hay == null) return false;
        for (String x : needles) if (x != null && hay.contains(x)) return true;
        return false;
    }

    /**
     * 记录是否与当前网站 / 应用相关（审计 A1）。
     *
     *  有可信域名时：域名按 host 边界匹配（相等或子域），绝不用子串——否则
     *  example.com.evil.cn / notexample.com 这类仿冒域名也会拿到凭据；没有网址的记录只接受
     *  标题与主机名完全相同。
     *  没有可信域名时（非浏览器应用）：只接受"没有网址、且标题与应用显示名完全相同"的记录。
     *  旧逻辑用包名最后一段做标题子串匹配（com.evil.login → 任何标题含 login 的记录都会
     *  被端出），包名由对方应用自己定，等于让它自己挑记录，已删除。
     */
    private static boolean matches(JSONObject r, String domain, String appLabel) {
        String title = lower(r.optString("title"));
        String url = r.isNull("url") ? "" : r.optString("url").trim();   // A8：optString 对 null 返回 "null"
        String recHost = normalizeHost(hostOf(url));
        if (!domain.isEmpty()) {
            String site = normalizeHost(domain);
            if (!site.isEmpty() && !recHost.isEmpty() && hostMatches(site, recHost)) return true;
            return recHost.isEmpty() && url.isEmpty() && !site.isEmpty() && site.equals(title);
        }
        String label = lower(appLabel);
        return url.isEmpty() && label != null && !label.isEmpty() && label.equals(title);
    }

    /** a 与 b 是同一主机，或一方是另一方的子域。 */
    private static boolean hostMatches(String a, String b) {
        return a.equals(b) || a.endsWith("." + b) || b.endsWith("." + a);
    }

    private static String hostOf(String url) {
        if (url == null) return "";
        String u = url.trim().toLowerCase(Locale.US);
        int p = u.indexOf("://");
        if (p >= 0) u = u.substring(p + 3);
        int slash = u.indexOf('/');
        if (slash >= 0) u = u.substring(0, slash);
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        int at = u.lastIndexOf('@');   // 去掉 userinfo
        if (at >= 0) u = u.substring(at + 1);
        int colon = u.indexOf(':');    // 去端口
        if (colon >= 0) u = u.substring(0, colon);
        return u;
    }

    /** 去 www. 前缀，便于 example.com 与 www.example.com 互认。 */
    private static String normalizeHost(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(Locale.US);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.startsWith("www.")) h = h.substring(4);
        return h;
    }

    private RemoteViews presentation(String label) {
        RemoteViews rv = new RemoteViews(getPackageName(), R.layout.autofill_item);
        rv.setTextViewText(R.id.autofill_text, label);
        return rv;
    }
}
