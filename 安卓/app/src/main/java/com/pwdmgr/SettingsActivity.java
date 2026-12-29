package com.pwdmgr;

import android.os.Bundle;
import android.content.Intent;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;

import org.json.JSONObject;

import java.io.File;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** 服务器设置 + 账号操作（改用户密码 / 注销）。不含令牌，服务密码走 SecretStore。 */
public class SettingsActivity extends AppCompatActivity {

    private Storage storage;
    private EditText url, fingerprint, clipSecs;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_settings);
        Toolbar toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);
        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle("设置");
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }
        toolbar.setNavigationOnClickListener(v -> finish());
        storage = new Storage(this);

        url = findViewById(R.id.server_url);
        fingerprint = findViewById(R.id.cert_fp);
        clipSecs = findViewById(R.id.clip_secs);

        url.setText(storage.getServerUrl());
        fingerprint.setText(storage.getCertFingerprint());
        clipSecs.setText(String.valueOf(storage.getClipboardClearSeconds()));

        Button save = findViewById(R.id.save);
        Button test = findViewById(R.id.test_conn);
        save.setOnClickListener(v -> saveConfig());
        test.setOnClickListener(v -> testConnection());
        findViewById(R.id.change_vault_pwd).setOnClickListener(v -> showChangeVaultPwd());
        findViewById(R.id.enable_autofill).setOnClickListener(v -> openAutofillPicker());
        findViewById(R.id.change_pwd).setOnClickListener(v -> showChangePwd());
        findViewById(R.id.delete_account).setOnClickListener(v -> showDeleteAccount());
    }

    // ---- 设为系统自动填充服务 ----
    private void openAutofillPicker() {
        try {
            android.content.ComponentName svc =
                    new android.content.ComponentName(getPackageName(), PwdMgrAutofillService.class.getName());
            Intent i = new Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE);
            i.setData(android.net.Uri.parse("package:" + svc.flattenToShortString()));
            startActivity(i);
        } catch (Exception e) {
            toast("此系统不支持自动填充设置，请在系统设置→密码与自动填充中手动选择");
        }
    }

    // ---- 改密码库密码（本机主密钥，仅覆盖当前 vid，服务器无感）----
    private void showChangeVaultPwd() {
        final VaultHolder holder = VaultHolder.get();
        if (!holder.isUnlocked()) {
            toast("请先在首页打开一个库");
            return;
        }
        final String vid = holder.getVid();
        EditText cur = input("当前密码库密码", true);
        EditText np1 = input("新密码库密码（至少 8 位）", true);
        EditText np2 = input("确认新密码库密码", true);
        LinearLayout box = verticalBox(cur, np1, np2);
        AlertDialog d = new AlertDialog.Builder(this)
                .setTitle("修改密码库密码 · 库 #" + vid).setView(box)
                .setMessage("仅在本机用新密码重新加密当前库，不会上传服务器。\n"
                        + "规范要求：改密前先导出一份明文 CSV 备份。")
                .setPositiveButton("修改", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String c = cur.getText().toString();
            String p1 = np1.getText().toString();
            String p2 = np2.getText().toString();
            if (holder.vaultOf(vid) == null) { toast("该库会话已关闭，请重新打开后再改密"); return; }
            if (!c.equals(holder.passwordOf(vid))) { toast("当前密码库密码错误"); return; }
            if (p1.length() < 8) { toast("新密码库密码至少 8 位"); return; }
            if (!p1.equals(p2)) { toast("两次输入的新密码不一致"); return; }
            if (VaultHolder.isRekeying()) { toast("已有改密任务正在进行，请稍候"); return; }
            if (!exportBeforePwdChange(holder, vid)) return;  // 导出失败则中止改密
            d.dismiss();
            changeVaultPwd(vid, holder, p1);
        });
        d.show();
    }

    /** 规范 §12.3：改密前必须成功导出一份 CSV，失败则禁止改密。 */
    private boolean exportBeforePwdChange(VaultHolder holder, String targetVid) {
        // 导出【目标 vid】的库（不能取 holder.getVault()——它随 currentVid 变化）
        Vault v = holder.vaultOf(targetVid);
        if (v == null) return false;
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            String name = "pwdmgr_before_pwd_change_"
                    + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date()) + ".csv";
            File dest = new File(dir, name);
            storage.exportCsv(v, dest);
            toast("改密前备份已导出：\n" + dest.getAbsolutePath());
            return true;
        } catch (Exception e) {
            toast("改密前导出备份失败，已中止：" + e.getMessage());
            return false;
        }
    }

    private void changeVaultPwd(String vid, VaultHolder holder, String newPwd) {
        // Vault 是 UI 线程与后台线程共享对象：label/pwdTime/touch 只能在 UI 线程改。
        // 审计 Q2/B4：序列化成功前【不】修改 v——此前先改内存再快照，派生/落盘
        // 失败时内存已变成"新时刻改过密"，下次 persist() 会把假时间戳写盘推云，
        // §5.3 的跨天判断也被污染。新 pwdTime/label 只写进快照 JSON。
        // 审计 R1+新3：写盘也必须在 UI 线程——上轮只把 setCredentials 挪进
        // runOnUiThread 仍不够（saveVaultSnapshot 留在后台，persist() 可插在
        // 它之后、切凭据之前，用旧 key 覆盖新密文）。现在"写盘 → 切凭据 →
        // 提交内存"整体放在 UI 线程消息里，与 persist() 天然互斥、无窗口；
        // 顺序是先写盘后切凭据，写盘失败时凭据与内存都不曾改动（原子写保证
        // 磁盘要么旧文件完好要么新文件完整），无需回滚凭据。
        // 后台线程只剩 newSalt/deriveKey/encryptVault——纯 CPU，不碰共享状态。
        // 审计新3 残留：executor 线程上的自动填充落库不受 UI 消息队列约束，
        // 故整个 rekey 期间立"改密进行中"门禁，非 UI 线程的落库一律拒绝（见
        // VaultHolder.isRekeying 与 PwdMgrAutofillService）。
        final VaultHolder.Snapshot targetSnap = holder.snapshot(vid);
        final Vault v = targetSnap == null ? null : targetSnap.vault;
        if (v == null) { toast("目标库会话不可用，请重新打开后再改密"); return; }
        long now = System.currentTimeMillis();
        String today = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date(now));
        String oldDay = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date(v.pwdTime));
        final long fNow = now;
        final String fLabel = today.equals(oldDay) ? v.label : "改密 " + today;  // §5.3：跨天才换 label
        // 审计 A3：门禁在【序列化之前】就立起来。此前是序列化完才置位，中间这段
        // 自动填充仍可落库——落进去的记录不在本次快照里，随后的 rekey 写盘会把它挤掉
        VaultHolder.setRekeying(true);
        final byte[] plain;
        final int recCount;
        try {
            synchronized (v) {
                // 审计 R2：顶层字段名知识在 Vault.toJsonWith 一处，不再手写 JSON 键
                plain = v.toJsonWith(fNow, fNow, fLabel);
                recCount = v.activeRecords().size();
            }
        } catch (Exception e) {
            VaultHolder.setRekeying(false);
            toast("序列化失败: " + e.getMessage());
            return;   // v 未被改动，无需回滚
        }
        toast("重新加密中…");
        new Thread(() -> {
            byte[] salt;
            byte[] key;
            byte[] blob;
            try {
                salt = Crypto.newSalt();
                key = Crypto.deriveKey(newPwd, salt,
                        Crypto.ARGON_M, Crypto.ARGON_T, Crypto.ARGON_P);
                blob = Crypto.encryptVault(plain, key, salt);
            } catch (Exception e) {
                VaultHolder.setRekeying(false);
                runOnUiThread(() -> { if (alive()) toast("修改失败: " + e.getMessage()); });
                return;   // v/凭据/磁盘都不曾改动
            }
            runOnUiThread(() -> {
                if (!alive()) { VaultHolder.setRekeying(false); return; }
                try {
                    synchronized (v) {
                        // 0. 先核对【目标 vid 会话】代数未变（rekeying 期间 unlock/resume 已拒绝，正常必为真）
                        if (!holder.isSessionCurrent(targetSnap)) {
                            throw new java.io.IOException("目标库会话已变化，本次改密未写盘，请重试");
                        }
                        // ① 成对原子写盘（vault.enc + meta.json）：任一步失败磁盘回滚为旧的成对文件，
                        //    此时凭据与内存都尚未动，注释承诺成立。
                        byte[] prevDiskBlob = storage.readVaultBytes(vid);
                        JSONObject prevMeta = storage.loadMeta(vid);
                        storage.saveVaultSnapshot(vid, blob, fNow, fNow, fLabel, recCount, true);
                        // ② 按显式 vid + 预期代数换目标会话凭据（绝不用 currentVid，绝不动其它库会话）
                        if (!holder.setCredentials(vid, targetSnap.gen, newPwd, key, salt)) {
                            storage.restoreDiskSnapshot(vid, prevDiskBlob, prevMeta);
                            throw new IllegalStateException("目标会话代数在写盘后发生变化，已恢复磁盘旧文件");
                        }
                        // ③ 内存对象提交新元数据——①②③同在 UI 线程一条消息里
                        v.pwdTime = fNow;
                        v.label = fLabel;
                        v.touch();
                    }
                    storage.logSync(vid, "改密码库密码 label=" + fLabel + " (未同步)");
                    toast("密码库密码已修改（记得重新推送以更新云端）");
                } catch (Exception e) {
                    // saveVaultSnapshot 原子写失败：磁盘旧文件完好，凭据与内存
                    // 都不曾改动（写盘在切凭据之前），无需回滚
                    toast("修改失败: " + e.getMessage());
                } finally {
                    VaultHolder.setRekeying(false);   // 门禁终点：解开放行落库
                }
            });
        }).start();
    }

    private void saveConfig() {
        String u = url.getText().toString().trim();
        if (!u.startsWith("https://") || u.length() <= "https://".length()) {
            toast("出于安全考虑只允许 https://host:port 形式的服务器地址");
            return;
        }
        // 审计 A14：指纹只接受"空"或"64 位十六进制"（冒号/空格分隔、大小写均可）。
        // 以前任何字符串都原样存下，到连接时才因比对失败而拒绝——用户在设置页
        // 看到的是"已保存"，要等到同步时才发现服务器连不上，且提示不知所云
        String fp = SyncClient.normalizePin(fingerprint.getText().toString().trim());
        if (fp != null && !fp.isEmpty() && !fp.matches("[0-9a-f]{64}")) {
            toast("证书指纹格式不对：应为 64 位十六进制（SHA-256），可带冒号分隔");
            return;
        }
        storage.setServerUrl(u);
        storage.setCertFingerprint(fp == null ? "" : fp);
        int secs;
        try { secs = Integer.parseInt(clipSecs.getText().toString().trim()); }
        catch (Exception e) { secs = 30; }
        storage.setClipboardClearSeconds(Math.max(0, secs));
        toast("设置已保存");
        finish();
    }

    private void testConnection() {
        String u = url.getText().toString().trim();
        String fp = fingerprint.getText().toString().trim();
        if (u.isEmpty()) { toast("请先填写服务器地址"); return; }
        toast("测试中…");
        new Thread(() -> {
            try {
                SyncClient c = new SyncClient(u, "health-check", "x", fp.isEmpty() ? null : fp);
                JSONObject h = c.health();
                boolean ok = "ok".equals(h.optString("status"));
                runOnUiThread(() -> { if (alive()) toast(ok ? "连接成功 · 服务器可达" : "响应异常"); });
            } catch (SyncClient.PinException e) {
                runOnUiThread(() -> { if (alive()) toast("证书指纹不匹配：" + e.getMessage()); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("连接失败: " + e.getMessage()); });
            }
        }).start();
    }

    // ---- 改用户密码 ----
    private void showChangePwd() {
        EditText account = input("用户名", false);
        EditText oldPwd = input("当前用户密码", true);
        EditText newPwd = input("新用户密码", true);
        EditText newPwd2 = input("确认新用户密码", true);
        LinearLayout box = verticalBox(account, oldPwd, newPwd, newPwd2);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("修改用户密码").setView(box)
                .setPositiveButton("修改", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String u = account.getText().toString().trim();
            String op = oldPwd.getText().toString();
            String np = newPwd.getText().toString();
            if (!Account.validUsername(u)) { toast("用户名不合规"); return; }
            if (np.length() < 8) { toast("新用户密码至少 8 位"); return; }
            if (!np.equals(newPwd2.getText().toString())) { toast("两次输入的新密码不一致"); return; }
            d.dismiss();
            changePwd(u, op, np);
        });
        d.show();
    }

    private void changePwd(String account, String oldPwd, String newPwd) {
        toast("提交中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, oldPwd);
                c.changeServicePwd(newPwd);
                // 服务器端已改密成功：本机 Keystore 写失败绝不能报成"修改失败"误导用户拿旧密码重登
                boolean localOk = storage.getRememberServicePwd()
                        ? SecretStore.saveServicePwd(this, account, newPwd)
                        : SecretStore.deleteServicePwd(this, account);
                storage.setLastAccount(account);
                runOnUiThread(() -> {
                    if (alive()) toast(localOk ? "用户密码已修改"
                            : "服务器密码已修改成功，但本机“记住密码”写入失败，请手动记住新密码");
                });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) toast("当前用户密码错误"); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("修改失败: " + e.getMessage()); });
            }
        }).start();
    }

    // ---- 注销账号 ----
    private void showDeleteAccount() {
        new AlertDialog.Builder(this).setTitle("注销服务器账号")
                .setMessage("这将永久删除该账号在服务器上的全部云端库（不可恢复）。\n本地库不受影响。\n\n确认继续？")
                .setPositiveButton("继续", (d, w) -> askDeleteCreds())
                .setNegativeButton("取消", null).show();
    }

    private void askDeleteCreds() {
        EditText account = input("用户名", false);
        EditText pwd = input("用户密码", true);
        account.setText(storage.getLastAccount());
        if (!storage.getLastAccount().isEmpty()) {
            String saved = SecretStore.loadServicePwd(this, storage.getLastAccount());
            if (saved != null) pwd.setText(saved);
        }
        LinearLayout box = verticalBox(account, pwd);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("确认注销").setView(box)
                .setPositiveButton("注销", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String u = account.getText().toString().trim();
            String p = pwd.getText().toString();
            if (!Account.validUsername(u)) { toast("用户名不合规"); return; }
            if (p.isEmpty()) { toast("请输入用户密码"); return; }
            d.dismiss();
            deleteAccount(u, p);
        });
        d.show();
    }

    private void deleteAccount(String account, String pwd) {
        toast("提交中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, pwd);
                c.deleteAccount();
                boolean credCleared = SecretStore.deleteServicePwd(this, account);
                runOnUiThread(() -> {
                    if (!alive()) return;
                    toast(credCleared ? "账号已注销，云端库已全部删除"
                            : "账号已注销，但本机记住的旧密码清理失败，请忽略该账号残留凭据");
                });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) toast("用户名或用户密码错误"); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("注销失败: " + e.getMessage()); });
            }
        }).start();
    }

    private SyncClient newClient(String account, String servicePwd) {
        String fp = storage.getCertFingerprint();
        return new SyncClient(storage.getServerUrl(), account, servicePwd, fp.isEmpty() ? null : fp);
    }

    /** 审计 A13：后台线程回到 UI 线程前先判界面还在不在。 */
    private boolean alive() { return !isFinishing() && !isDestroyed(); }

    private EditText input(String hint, boolean password) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(password ? InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                : InputType.TYPE_CLASS_TEXT);
        return e;
    }

    private LinearLayout verticalBox(View... views) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);
        for (View v : views) box.addView(v);
        return box;
    }

    private void toast(String m) { Toast.makeText(this, m, Toast.LENGTH_SHORT).show(); }
}
