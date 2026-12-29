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
        String pkg = packageOf(ctxs);
        Parsed pf = parseAll(ctxs, pkg);
        // 自身包只排除记录编辑页（防重复保存）与主密码解锁页；服务器登录框允许填充，
        // 但需已解锁且有用户名框（避免新建/解锁主密码框或锁态下弹自解锁死循环）。
        if (getPackageName().equals(pkg)) {
            AssistStructure st = lastStructure(ctxs);
            if (isSelfRecordOrMasterScreen(st) || pf.usernameId == null || !VaultHolder.get().isUnlocked()) {
                callback.onSuccess(null);
                return;
            }
        }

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
        String pkg = packageOf(ctxs);
        Parsed pf = parseAll(ctxs, pkg);
        if (getPackageName().equals(pkg)) {
            AssistStructure st = lastStructure(ctxs);
            if (isSelfRecordOrMasterScreen(st) || pf.usernameId == null) {
                callback.onSuccess();   // 记录编辑页/主密码框不捕获；服务器登录框正常保存
                return;
            }
        }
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
            String err = saveCapturedCredential(fTitle, fUrl, fUser, fPass, new Storage(this));
            if (err != null) callback.onFailure(err);
            else callback.onSuccess();
        });
    }

    /** 自动捕获落库核心（同步执行，返回 null 表示成功/重复，非 null 为面向用户的失败原因）。
     *  抽成包级方法便于设备测试直接注入写盘失败验证"内存回滚 + 磁盘不变"。 */
    String saveCapturedCredential(String fTitle, String fUrl, String fUser, String fPass,
                                  Storage storage) {
        VaultHolder h = VaultHolder.get();
        if (VaultHolder.isRekeying()) return "密码库正在改密，请稍后重试";
        VaultHolder.Snapshot snap = h.snapshot();
        if (snap == null || snap.vault == null) return "密码管理器未解锁";
        try {
            // 去重 + 改内存前复核 + 新增 + 序列化加密 + 写盘前复核 + 成对原子写盘
            // + 失败内存回滚，全部在同一把 Vault 监视器锁内（与 UI persist/改密互斥）。
            synchronized (snap.vault) {
                if (!h.isCurrent(snap) || VaultHolder.isRekeying()) {
                    return "密码库刚刚更新过，请重新触发自动保存";
                }
                if (hasSameLogin(snap.vault, fUrl, fUser, fPass)) return null;

                long prevModified = snap.vault.modifiedAt;
                long prevDirty = snap.vault.dirtySeq;
                String newId = snap.vault.add(Vault.TYPE_LOGIN, fTitle,
                        fUrl.isEmpty() ? null : fUrl,
                        fUser.isEmpty() ? null : fUser,
                        fPass, null, "自动捕获");
                try {
                    byte[] blob = Crypto.encryptVault(snap.vault.toJson(), snap.key, snap.salt);
                    long pwdTime = snap.vault.pwdTime;
                    long modifiedAt = snap.vault.modifiedAt;
                    String label = snap.vault.label;
                    int recCount = snap.vault.activeRecords().size();
                    if (!h.isCurrent(snap) || VaultHolder.isRekeying()) {
                        throw new IllegalStateException("密码库会话已更新，本次自动保存已回滚");
                    }
                    storage.saveVaultSnapshot(snap.vid, blob, pwdTime, modifiedAt,
                                              label, recCount, true);
                } catch (Exception e) {
                    snap.vault.rollback(newId, null, prevModified, prevDirty);
                    throw e;
                }
            }
            storage.logSync(snap.vid, "自动捕获保存 " + fTitle + " / " + fUser);
            return null;
        } catch (Exception e) {
            return "保存失败: " + e.getMessage();
        }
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

    /** 合并请求里的【全部】FillContext：用户名与密码分处两个结构时合并两者，
     *  而不是只挑最后一份结构。密码取最后一个含密码框的，用户名取最后一个含用户名框的；
     *  webDomain 优先取密码结构里的可信域名，缺了再从其它同包结构补。 */
    private Parsed parseAll(List<FillContext> ctxs, String pkg) {
        boolean trustWeb = TRUSTED_BROWSERS.contains(pkg);
        List<Parsed> parts = new ArrayList<>();
        for (FillContext c : ctxs) {
            if (c == null) continue;
            AssistStructure st = c.getStructure();
            if (st == null) continue;
            // 不同包名的结构绝不互相拼字段（防伪造 context 拼接他人表单）
            String sp = packageOf(st);
            if (pkg != null && !pkg.isEmpty() && !sp.isEmpty() && !pkg.equalsIgnoreCase(sp)) continue;
            parts.add(parse(st, trustWeb));
        }
        return mergeParsed(parts);
    }

    static Parsed mergeParsed(List<Parsed> parts) {
        Parsed merged = new Parsed();
        for (Parsed p : parts) {
            if (p == null) continue;
            if (p.passwordId != null) {
                merged.passwordId = p.passwordId;
                merged.passwordValue = p.passwordValue;
            }
            if (p.usernameId != null) {
                merged.usernameId = p.usernameId;
                merged.usernameValue = p.usernameValue;
            }
            if (p.webDomain != null && !p.webDomain.isEmpty()) {
                if (p.passwordId != null || merged.webDomain == null) merged.webDomain = p.webDomain;
            }
        }
        return merged;
    }

    /** webDomain 采信规则：仅可信浏览器包（trustWeb=true）且当前尚未记录域名时采信非空候选值；
     *  不限定节点 className（兼容 GeckoView / Chrome 虚拟节点）。 */
    static String acceptWebDomain(String current, String candidate, boolean trustWeb) {
        if (trustWeb && current == null && candidate != null && !candidate.trim().isEmpty()) {
            return candidate.trim();
        }
        return current;
    }

    Parsed parse(AssistStructure s, boolean trustWeb) {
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
        // A1：域名只采信白名单浏览器包里的节点（见 TRUSTED_BROWSERS 注释）。不再限定
        // className 必须等于 android.webkit.WebView——新版 Chrome 原生虚拟节点、Firefox
        // GeckoView 的 className 可能是 View/GeckoView 等，安全边界由"可信浏览器包名"保证。
        p.webDomain = acceptWebDomain(p.webDomain, n.getWebDomain(), trustWeb);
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
            if (s != null && s.getActivityComponent() != null) {
                return lower(s.getActivityComponent().getPackageName());
            }
        } catch (Exception ignore) {}
        return "";
    }

    private static String packageOf(List<FillContext> ctxs) {
        if (ctxs == null) return "";
        for (FillContext c : ctxs) {
            if (c == null) continue;
            String p = packageOf(c.getStructure());
            if (!p.isEmpty()) return p;
        }
        return "";
    }

    private static AssistStructure lastStructure(List<FillContext> ctxs) {
        if (ctxs == null) return null;
        for (int i = ctxs.size() - 1; i >= 0; i--) {
            FillContext c = ctxs.get(i);
            if (c != null && c.getStructure() != null) return c.getStructure();
        }
        return null;
    }

    /** 本 App 的记录编辑页和库主密码解锁页不触发密码捕获/填充；其余自身页面（服务器登录）允许。 */
    private static boolean isSelfRecordOrMasterScreen(AssistStructure s) {
        if (s == null) return false;
        try {
            if (s.getActivityComponent() != null) {
                String cls = s.getActivityComponent().getClassName();
                return cls.endsWith(".RecordEditActivity") || cls.endsWith(".UnlockActivity");
            }
        } catch (Exception ignore) {}
        return false;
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
