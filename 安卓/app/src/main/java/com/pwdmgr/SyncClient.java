package com.pwdmgr;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.util.Base64;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * 同步客户端 v2.3（规范 §7）。
 *
 * - HTTP Basic 认证（username + 用户密码/服务密码）；无 token、无 revision、无乐观锁。
 * - 云端多版本：PUT 每次新增一份；GET /vaults 列 ≤5 份；GET /vault/{vid} 下载指定一份；
 *   DELETE /vault/{vid} 删除指定一份、DELETE /vaults 清空全部（账号保留，v2.8.5）。
 * - 自签 HTTPS：信任链放行但【握手中】校验证书 SHA-256 指纹（pinning），不符握手即失败；
 *   连接后再复核一次，任何情况下不符都拒绝发送应用层数据。
 * - 整库覆盖式：不做客户端合并。
 * - 不跟随重定向（审计 A10）：Basic 凭据不会被转发到响应里给出的其它地址。
 */
public class SyncClient {

    public static class SyncException extends Exception {
        public SyncException(String m) { super(m); }
    }
    public static class AuthException extends SyncException {
        public AuthException(String m) { super(m); }
    }
    public static class PinException extends SyncException {
        public PinException(String m) { super(m); }
    }
    public static class UsernameTakenException extends SyncException {
        public UsernameTakenException(String m) { super(m); }
    }
    public static class ContactTakenException extends SyncException {
        public ContactTakenException(String m) { super(m); }
    }
    public static class NotFoundException extends SyncException {
        public NotFoundException(String m) { super(m); }
    }
    /** 服务器未部署该端点（v2.8.5 起的删除/清空云端库）：405 = 版本过旧，需先升级服务器。 */
    public static class ServerTooOldException extends SyncException {
        public ServerTooOldException(String m) { super(m); }
    }

    private final String base;
    private final String username;
    private String servicePwd;
    private final String certFingerprint; // 规范化后（小写、无冒号），可为 null/空

    public SyncClient(String serverUrl, String username, String servicePwd, String certFingerprint) {
        this.base = serverUrl.replaceAll("/+$", "");
        this.username = username;
        this.servicePwd = servicePwd;
        this.certFingerprint = normalizePin(certFingerprint);
    }

    /** 指纹规范化：去掉冒号/空白并转小写。不是 64 位十六进制则原样保留——
     *  这样后面比对必然失败 → 拒绝连接，绝不会因为"格式不对"而退化成放行。 */
    public static String normalizePin(String fp) {
        if (fp == null) return null;
        String s = fp.trim().replaceAll("[:\\s]", "").toLowerCase(Locale.US);
        return s.isEmpty() ? "" : s;
    }

    private String basicHeader() {
        String raw = username + ":" + servicePwd;
        return "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    // ---- HTTP 底层 ----
    private static class Resp {
        int status; String body;
        Resp(int s, String b) { status = s; body = b; }
        JSONObject json() throws Exception { return new JSONObject(body); }
    }

    private Resp request(String path, String method, String jsonBody, boolean auth) throws SyncException {
        if (base.isEmpty()) {
            throw new SyncException("尚未配置服务器地址：请先在设置中填写 https://host:port");
        }
        if (!base.startsWith("https://")) {
            // Basic 认证会把用户密码带上，明文 HTTP 一律拒绝
            throw new SyncException("出于安全考虑，服务器地址必须是 https://host:port");
        }
        HttpURLConnection conn = null;
        try {
            URL url = new URL(base + path);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(30000);
            conn.setReadTimeout(30000);
            // 审计 A10：禁止跟随重定向。 HttpURLConnection 默认对同协议 3xx 自动跟随，
            // 跟随时会把 Authorization 头一并带到新地址（不同主机时部分实现会剥掉，但
            // 同主机其它端口/路径不会）——一个被攻破或配置错误的服务器可以把用户密码
            // 原样转发给第三方。规范要求客户端只与配置的那一个 origin 通话。
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Content-Type", "application/json");
            if (auth) conn.setRequestProperty("Authorization", basicHeader());
            if (conn instanceof HttpsURLConnection) {
                configureTls((HttpsURLConnection) conn);
            }
            if (jsonBody != null) conn.setDoOutput(true);
            // 先 TLS 握手（指纹在 TrustManager 里校验），通过后才发送任何应用层数据
            conn.connect();
            if (conn instanceof HttpsURLConnection) {
                verifyFingerprint(conn);
            }
            if (jsonBody != null) {
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
                }
            }
            int status = conn.getResponseCode();
            if (status >= 300 && status < 400) {
                // 审计 A10：收到重定向一律视为错误，不跟随
                String loc = conn.getHeaderField("Location");
                throw new SyncException("服务器返回重定向 (" + status
                        + (loc == null ? "" : " → " + loc) + ")，已拒绝：凭据不会被转发到其它地址");
            }
            InputStream is = (status >= 200 && status < 400)
                    ? conn.getInputStream() : conn.getErrorStream();
            String body = is == null ? "" : readAll(is);
            return new Resp(status, body);
        } catch (SyncException e) {
            throw e;
        } catch (Exception e) {
            // 只有配置了指纹时才可能是 pin 失败；未配置指纹走系统信任链，
            // 那里的 CertificateException 是"证书不受信"，不能误报成指纹不匹配
            if (certFingerprint != null && !certFingerprint.isEmpty() && isPinFailure(e)) {
                throw new PinException("服务器证书指纹不匹配，可能存在中间人攻击，已拒绝连接");
            }
            throw new SyncException("无法连接服务器: " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String readAll(InputStream is) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) > 0) bo.write(buf, 0, n);
        return new String(bo.toByteArray(), StandardCharsets.UTF_8);
    }

    /** 异常链里是否带着我们抛出的指纹不匹配（握手阶段的 pin 失败会包在 SSLHandshakeException 里）。 */
    private static boolean isPinFailure(Throwable e) {
        int depth = 0;
        for (Throwable t = e; t != null && depth < 8; t = t.getCause(), depth++) {
            if (t instanceof PinException) return true;
            if (t instanceof CertificateException) return true;
        }
        return false;
    }

    /** 指纹比对：对证书链叶子证书做 SHA-256，与配置值逐位比较。 */
    private static void checkPin(Certificate[] certs, String pin) throws CertificateException {
        if (certs == null || certs.length == 0) throw new CertificateException("无服务器证书");
        try {
            byte[] der = certs[0].getEncoded();
            byte[] dig = java.security.MessageDigest.getInstance("SHA-256").digest(der);
            StringBuilder sb = new StringBuilder();
            for (byte b : dig) sb.append(String.format("%02x", b));
            String actual = sb.toString();
            if (!actual.equals(pin)) {
                throw new CertificateException("服务器证书指纹不匹配");
            }
        } catch (CertificateException e) {
            throw e;
        } catch (Exception e) {
            throw new CertificateException("证书校验失败: " + e.getMessage());
        }
    }

    /** 自签证书 pinning（审计 A15）：信任链放行，但把指纹校验放进 TrustManager——
     *  握手阶段就校验，不匹配则握手直接失败，连接根本建立不起来。
     *  此前是"先完全放行握手，连上后再比对"，比对虽然仍在发送任何应用数据之前，
     *  但依赖 HttpURLConnection 的延迟发送实现细节；放进握手里不依赖任何实现细节。
     *  未配置指纹时用系统默认信任（不经本方法）。 */
    private void configureTls(HttpsURLConnection conn) throws SyncException {
        if (certFingerprint == null || certFingerprint.isEmpty()) return;
        final String pin = certFingerprint;
        try {
            TrustManager[] trustAll = new TrustManager[]{ new X509TrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a)
                        throws CertificateException {
                    checkPin(c, pin);
                }
                public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                    return new java.security.cert.X509Certificate[0];
                }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, new java.security.SecureRandom());
            conn.setSSLSocketFactory(ctx.getSocketFactory());
            // 自签证书的 CN 未必等于访问用的 IP/域名，身份由指纹保证，不再按主机名校验
            conn.setHostnameVerifier((h, s) -> true);
        } catch (Exception e) {
            throw new SyncException("TLS 配置失败: " + e.getMessage());
        }
    }

    /** 连接建立后复核指纹（纵深防御；正常情况下握手阶段已经校验过）。 */
    private void verifyFingerprint(HttpURLConnection conn) throws SyncException {
        if (certFingerprint == null || certFingerprint.isEmpty()) return;
        if (!(conn instanceof HttpsURLConnection)) return;
        try {
            Certificate[] certs = ((HttpsURLConnection) conn).getServerCertificates();
            checkPin(certs, certFingerprint);
        } catch (Exception e) {
            throw new PinException("服务器证书指纹不匹配，可能存在中间人攻击，已拒绝连接");
        }
    }

    private static String extractErr(String body) {
        try {
            JSONObject o = new JSONObject(body);
            Object d = o.opt("detail");
            if (d instanceof JSONObject) return ((JSONObject) d).optString("error", "unknown");
            if (d instanceof String) return (String) d;
        } catch (Exception ignore) {}
        return "unknown";
    }

    // ---- 无认证端点 ----

    public JSONObject health() throws SyncException {
        Resp r = request("/health", "GET", null, false);
        if (r.status != 200) throw new SyncException("health 失败: " + r.status);
        try { return r.json(); } catch (Exception e) { throw new SyncException("health 响应解析失败"); }
    }

    /** GET /contact：找回密码联系方式（无认证）。返回 {admin_email, sms_hint}。 */
    public JSONObject contact() throws SyncException {
        Resp r = request("/contact", "GET", null, false);
        if (r.status != 200) throw new SyncException("GET /contact 失败 (" + r.status + ")");
        try { return r.json(); } catch (Exception e) { throw new SyncException("contact 解析失败: " + e.getMessage()); }
    }

    /**
     * POST /register：注册账号。ciphertext 为 null 时仅建账号（云端零份库）；
     * 非 null 时同时上传首版（pwdTime 必填）。返回 {created_at, first_vid}。
     */
    public JSONObject register(String servicePwd, String email, String phone,
                               Long pwdTime, String label, byte[] ciphertext) throws SyncException {
        try {
            JSONObject body = new JSONObject();
            body.put("username", username);
            body.put("service_pwd", servicePwd);
            body.put("email", email == null ? "" : email);
            body.put("phone", phone == null ? "" : phone);
            if (ciphertext != null) {
                body.put("pwd_time", pwdTime == null ? 0L : (long) pwdTime);
                body.put("label", label == null ? JSONObject.NULL : label);
                body.put("ciphertext", Base64.getEncoder().encodeToString(ciphertext));
            }
            Resp r = request("/register", "POST", body.toString(), false);
            if (r.status == 409) {
                String code = "";
                try {
                    JSONObject d = r.json().optJSONObject("detail");
                    if (d != null) code = d.optString("error", "");
                } catch (Exception ignore) {}
                if ("contact_taken".equals(code)) {
                    throw new ContactTakenException("该邮箱或手机号已被其他账号绑定");
                }
                throw new UsernameTakenException("用户名已被占用");
            }
            if (r.status != 200) throw new SyncException("注册失败 (" + r.status + "): " + extractErr(r.body));
            return r.json();
        } catch (SyncException e) {
            throw e;
        } catch (Exception e) {
            throw new SyncException("注册请求构造失败: " + e.getMessage());
        }
    }

    // ---- 需 Basic 认证端点 ----

    /** GET /vaults → 本账号名下 ≤5 份历史库元数据（新→旧，不含密文、不显示属主）。 */
    public JSONArray listVaults() throws SyncException {
        Resp r = request("/vaults", "GET", null, true);
        if (r.status == 401) throw new AuthException("用户名或用户密码错误");
        if (r.status != 200) throw new SyncException("GET /vaults 失败 (" + r.status + "): " + extractErr(r.body));
        try {
            return r.json().optJSONArray("vaults");
        } catch (Exception e) {
            throw new SyncException("GET /vaults 解析失败: " + e.getMessage());
        }
    }

    /** GET /vault/{vid} → {vid,pwd_time,label,upload_time,ciphertext(b64),ciphertext_sha256}。 */
    public JSONObject getVault(int vid) throws SyncException {
        Resp r = request("/vault/" + vid, "GET", null, true);
        if (r.status == 401) throw new AuthException("用户名或用户密码错误");
        if (r.status == 404) throw new NotFoundException("云端无该份密码库（或不属于本账号）");
        if (r.status != 200) throw new SyncException("GET /vault 失败 (" + r.status + "): " + extractErr(r.body));
        try { return r.json(); }
        catch (Exception e) { throw new SyncException("GET /vault 解析失败: " + e.getMessage()); }
    }

    /** PUT /vault：每次上传新增一份。返回 {vid, upload_time, ciphertext_sha256, kept}。 */
    public JSONObject putVault(long pwdTime, String label, byte[] ciphertext) throws SyncException {
        try {
            JSONObject body = new JSONObject();
            body.put("pwd_time", pwdTime);
            body.put("label", label == null ? JSONObject.NULL : label);
            body.put("ciphertext", Base64.getEncoder().encodeToString(ciphertext));
            Resp r = request("/vault", "PUT", body.toString(), true);
            if (r.status == 401) throw new AuthException("用户名或用户密码错误");
            if (r.status != 200) throw new SyncException("PUT /vault 失败 (" + r.status + "): " + extractErr(r.body));
            return r.json();
        } catch (SyncException e) {
            throw e;
        } catch (Exception e) {
            throw new SyncException("PUT 请求构造失败: " + e.getMessage());
        }
    }

    /** 改用户密码（服务密码）。当前密码由 Basic 认证证明。 */
    public JSONObject changeServicePwd(String newPwd) throws SyncException {
        try {
            JSONObject body = new JSONObject();
            body.put("new_pwd", newPwd);
            Resp r = request("/change_service_pwd", "POST", body.toString(), true);
            if (r.status == 401) throw new AuthException("旧用户密码错误");
            if (r.status != 200) throw new SyncException("改用户密码失败 (" + r.status + "): " + extractErr(r.body));
            this.servicePwd = newPwd; // 便于后续调用
            return r.json();
        } catch (SyncException e) {
            throw e;
        } catch (Exception e) {
            throw new SyncException("改用户密码请求构造失败: " + e.getMessage());
        }
    }

    /** DELETE /account：注销账号，级联删其全部云端库。 */
    public JSONObject deleteAccount() throws SyncException {
        try {
            Resp r = request("/account", "DELETE", "{\"confirm\":true}", true);
            if (r.status == 401) throw new AuthException("用户名或用户密码错误");
            if (r.status != 200) throw new SyncException("注销账户失败 (" + r.status + "): " + extractErr(r.body));
            return r.json();
        } catch (SyncException e) {
            throw e;
        } catch (Exception e) {
            throw new SyncException("注销请求构造失败: " + e.getMessage());
        }
    }

    /** DELETE /vault/{vid}（v2.8.5，规范 §7.4b）：删除本账号名下指定的一份云端库。返回 {ok, vid, kept}。
     *  不属本账号或不存在 → NotFoundException；服务器未部署该端点（405）→ ServerTooOldException。 */
    public JSONObject deleteVault(int vid) throws SyncException {
        Resp r = request("/vault/" + vid, "DELETE", null, true);
        if (r.status == 401) throw new AuthException("用户名或用户密码错误");
        if (r.status == 404) throw new NotFoundException("云端无该份密码库（可能刚被删除）");
        if (r.status == 405) throw new ServerTooOldException("服务器版本过旧，不支持删除云端密码库");
        if (r.status != 200) throw new SyncException("DELETE /vault 失败 (" + r.status + "): " + extractErr(r.body));
        try {
            return r.json();
        } catch (Exception e) {
            throw new SyncException("DELETE /vault 解析失败: " + e.getMessage());
        }
    }

    /** DELETE /vaults（v2.8.5，规范 §7.4c）：清空本账号全部云端库，账号保留。返回 {ok, deleted}。 */
    public JSONObject clearVaults() throws SyncException {
        Resp r = request("/vaults", "DELETE", "{\"confirm\":true}", true);
        if (r.status == 401) throw new AuthException("用户名或用户密码错误");
        // /vaults 路径老服务器只有 GET：方法不存在回 405；个别反代会改写成 404
        if (r.status == 404 || r.status == 405) {
            throw new ServerTooOldException("服务器版本过旧，不支持清空云端密码库");
        }
        if (r.status != 200) throw new SyncException("DELETE /vaults 失败 (" + r.status + "): " + extractErr(r.body));
        try {
            return r.json();
        } catch (Exception e) {
            throw new SyncException("DELETE /vaults 解析失败: " + e.getMessage());
        }
    }
}
