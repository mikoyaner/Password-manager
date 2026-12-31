package com.pwdmgr;

import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Base64;

/**
 * 首页（v2.3）：三个入口 —— 打开本地库 / 新建本地库 / 登录服务器拉取，外加本地库列表。
 * 镜像电脑端首页。替代旧 UnlockActivity 成为 LAUNCHER 入口。
 */
public class HomeActivity extends AppCompatActivity {

    private Storage storage;
    private LinearLayout vaultList;
    private TextView vaultCount;
    private View vaultEmpty;   // 布局里是空态卡片容器（LinearLayout），不是 TextView
    private boolean autofillUnlock;   // 由自动填充的认证 PendingIntent 拉起

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_home);
        storage = new Storage(this);
        autofillUnlock = getIntent() != null
                && getIntent().getBooleanExtra("autofill_unlock", false);
        vaultList = findViewById(R.id.vault_list);
        vaultCount = findViewById(R.id.vault_count);
        vaultEmpty = findViewById(R.id.vault_empty);

        findViewById(R.id.open_local).setOnClickListener(v -> pickLocalVault());
        findViewById(R.id.new_local).setOnClickListener(v -> newLocalVault());
        findViewById(R.id.pull_cloud).setOnClickListener(v -> startPullCloud());
        findViewById(R.id.refresh).setOnClickListener(v -> {
            refreshVaultList();
            toast("已刷新");
        });
        findViewById(R.id.menu_settings).setOnClickListener(v ->
                startActivity(new Intent(this, SettingsActivity.class)));
    }

    // ---- 本地库列表 ----
    private void refreshVaultList() {
        ArrayList<JSONObject> metas = storage.listVaults();
        vaultList.removeAllViews();
        for (JSONObject m : metas) {
            final String vid = m.optString("vid");
            View it = LayoutInflater.from(this).inflate(R.layout.item_vault, vaultList, false);
            String label = m.isNull("label") ? "" : m.optString("label", "");
            String acct = m.optString("last_account", "");
            ((TextView) it.findViewById(R.id.v_title)).setText("库 #" + vid + (label.isEmpty() ? "" : " · " + label));
            boolean neverUploaded = m.optBoolean("never_uploaded", true);
            String sub = (acct.isEmpty() ? "未关联账号" : "@" + acct)
                    + " · " + m.optInt("record_count", 0) + " 条"
                    + (neverUploaded ? " · 未上传" : " · 已同步");
            ((TextView) it.findViewById(R.id.v_sub)).setText(sub);
            it.findViewById(R.id.v_badge).setVisibility(
                    VaultHolder.get().isUnlocked(vid) ? View.VISIBLE : View.GONE);
            it.setOnClickListener(v -> openExisting(vid));
            // 右侧"⋯"：删除本地库（只删本机文件，不动云端）
            it.findViewById(R.id.v_more).setOnClickListener(v ->
                    confirmDeleteVault(vid, Account.localVaultLabel(m)));
            vaultList.addView(it);
        }
        vaultCount.setText(metas.isEmpty() ? "" : metas.size() + " 个");
        vaultEmpty.setVisibility(metas.isEmpty() ? View.VISIBLE : View.GONE);
    }

    private void pickLocalVault() {
        ArrayList<JSONObject> metas = storage.listVaults();
        if (metas.isEmpty()) { toast("本机还没有密码库，请先新建或从服务器拉取"); return; }
        String[] labels = new String[metas.size()];
        for (int i = 0; i < metas.size(); i++) labels[i] = Account.localVaultLabel(metas.get(i));
        new AlertDialog.Builder(this).setTitle("打开本地库")
                .setItems(labels, (d, which) -> openExisting(metas.get(which).optString("vid")))
                .setNegativeButton("取消", null).show();
    }

    private void openExisting(String vid) {
        storage.setLastVid(vid);
        // 本进程已解锁过该库 → 直接设为当前进入，免再输密码。
        if (VaultHolder.get().resume(vid)) {
            enterMain();
            return;
        }
        Intent i = new Intent(this, UnlockActivity.class);
        i.putExtra("vid", vid);
        i.putExtra("autofill_unlock", autofillUnlock);
        startActivity(i);
    }

    /** 进入主界面；若是自动填充的认证流程，关闭本页以让系统重新发起填充。 */
    private void enterMain() {
        startActivity(new Intent(this, MainActivity.class));
        if (autofillUnlock) finish();
    }

    /** 删除：永久删除本机 vaults/<vid>/，云端与其它库不受影响。 */
    private void confirmDeleteVault(String vid, String label) {
        boolean isCurrent = vid.equals(VaultHolder.get().getVid());
        String extra = isCurrent ? "\n\n该库当前处于解锁状态，删除后会立即回到首页。" : "";
        new AlertDialog.Builder(this).setTitle("删除本地库 #" + vid)
                .setMessage("将永久删除本机的「" + label + "」，含 vault.enc / meta / 日志。\n"
                        + "只删本机文件，不影响云端账号与云端历史库。" + extra
                        + "\n\n确定删除？")
                .setPositiveButton("删除", (d, w) -> {
                    // 审计 A5：先丢弃会话再删文件——顺序反了的话，删除期间自动填充仍可能
                    // 拿着旧会话把 vault.enc 重新写出来；删除失败也要如实提示
                    VaultHolder.get().drop(vid);
                    try {
                        storage.deleteVault(vid);
                    } catch (Exception e) {
                        toast("删除失败: " + e.getMessage());
                        refreshVaultList();
                        return;
                    }
                    if (vid.equals(storage.getLastVid())) storage.setLastVid("");
                    refreshVaultList();
                    toast("已删除本地库 #" + vid);
                })
                .setNegativeButton("取消", null).show();
    }

    // ---- 新建本地库 ----
    private void newLocalVault() {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_password, null);
        EditText pw = dlg.findViewById(R.id.pw);
        EditText pw2 = dlg.findViewById(R.id.pw2);
        AlertDialog d = new AlertDialog.Builder(this)
                .setTitle("新建本地库").setView(dlg)
                .setPositiveButton("创建", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String p = pw.getText().toString();
            if (p.length() < 8) { toast("密码库密码至少 8 位"); return; }
            if (!p.equals(pw2.getText().toString())) { toast("两次输入不一致"); return; }
            final String fP = p;
            // 审计 A7：派生 + 加密放到后台线程
            Ui.runHeavy(this, "正在创建密码库…", () -> storage.createVault(fP, storage.getLastAccount()),
                    (host, nv) -> {
                        HomeActivity self = (HomeActivity) host;
                        if (!VaultHolder.get().unlock(nv.vid, nv.vault, fP, nv.key, nv.salt)) {
                            self.toast("密码库正在改密，请稍后打开新库 #" + nv.vid);
                            return;
                        }
                        self.storage.setLastVid(nv.vid);
                        try { d.dismiss(); } catch (Exception ignore) {}
                        self.enterMain();
                    }, (host, e) -> ((HomeActivity) host).toast("创建失败: " + e.getMessage()));
        });
        d.show();
    }

    // ---- 登录服务器拉取（落地为新 vid）----
    private void startPullCloud() {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_login, null);
        EditText acct = dlg.findViewById(R.id.account);
        EditText spwd = dlg.findViewById(R.id.service_pwd);
        CheckBox remember = dlg.findViewById(R.id.remember);
        String lastAcct = storage.getLastAccount();
        boolean rem = storage.getRememberServicePwd();
        acct.setText(lastAcct);
        remember.setChecked(rem);
        if (rem && !lastAcct.isEmpty()) {
            String saved = SecretStore.loadServicePwd(this, lastAcct);
            if (saved != null) spwd.setText(saved);
        }
        AlertDialog d = new AlertDialog.Builder(this)
                .setTitle("登录服务器")
                .setView(dlg)
                .setNeutralButton("注册账号", (dd, w) -> showRegister())
                .setPositiveButton("登录", null)
                .setNegativeButton("取消", null).create();
        dlg.findViewById(R.id.forgot).setOnClickListener(v -> ForgotPwd.show(this, storage));
        Ui.keepOpen(d, () -> {
            String u = acct.getText().toString().trim();
            String p = spwd.getText().toString();
            boolean rm = remember.isChecked();
            if (!Account.validUsername(u)) {
                toast("用户名不合规（字母数字，可含 . _ -，3-20 位，不能全数字）"); return;
            }
            if (p.isEmpty()) { toast("请输入用户密码"); return; }
            storage.setRememberServicePwd(rm);
            d.dismiss();
            loginAndList(u, p, rm);
        });
        d.show();
    }

    /** 认证并列出云端库；成功后弹选库对话框。 */
    private void loginAndList(String account, String servicePwd, boolean remember) {
        toast("登录中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, servicePwd);
                JSONArray vaults = c.listVaults();
                boolean credOk = remember
                        ? SecretStore.saveServicePwd(this, account, servicePwd)
                        : SecretStore.deleteServicePwd(this, account);
                storage.setLastAccount(account);
                runOnUiThread(() -> {
                    if (!alive()) return;
                    if (!credOk) toast("登录成功，但本机“记住密码”写入失败，下次需重输");
                    int k = vaults == null ? 0 : vaults.length();
                    if (k == 0) {
                        new AlertDialog.Builder(this).setTitle("登录成功")
                                .setMessage("账号 " + account + " 云端暂无密码库。\n"
                                        + "可先「新建本地库」再在同步里推送。")
                                .setPositiveButton("好", null).show();
                        return;
                    }
                    pickCloudVault(account, servicePwd, vaults);
                });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) toast("用户名或用户密码错误"); });
            } catch (SyncClient.PinException e) {
                runOnUiThread(() -> { if (alive()) toast(e.getMessage()); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("连接失败: " + e.getMessage()); });
            }
        }).start();
    }

    private void pickCloudVault(String account, String servicePwd, JSONArray vaults) {
        final ArrayList<JSONObject> items = new ArrayList<>();
        String[] labels = new String[vaults.length()];
        for (int i = 0; i < vaults.length(); i++) {
            JSONObject v = vaults.optJSONObject(i);
            items.add(v);
            labels[i] = Account.serverVaultLabel(v);
        }
        new AlertDialog.Builder(this).setTitle("选择云端库（共 " + vaults.length() + " 份，最新在前）")
                .setItems(labels, (d, which) -> {
                    JSONObject chosen = items.get(which);
                    int cloudVid = chosen.optInt("vid");
                    downloadAndDecrypt(account, servicePwd, cloudVid);
                })
                // 规范 §8.2-5：删除某一份 / 清空云端（账号保留，不动本地库内容）
                .setNeutralButton("删除 / 清空…", (d, w) -> CloudVaultManager.show(
                        this, newClient(account, servicePwd), account, vaults,
                        (line, log, latest) -> onCloudVaultsChanged(account, log, latest)))
                .setNegativeButton("取消", null).show();
    }

    /** 云端删除/清空后的本地联动（UI 线程）：审计行写进 last_account 为该账号的本地库同步日志；
     *  若云端已不含最新一份，这些库里仍标"已同步"的改标回未同步（只动 never_uploaded 一个字段）。 */
    private void onCloudVaultsChanged(String account, String logLine, boolean latestRemoved) {
        try {
            for (JSONObject m : storage.listVaults()) {
                String vid = m.optString("vid", "");
                if (vid.isEmpty() || !account.equals(m.optString("last_account", ""))) continue;
                storage.logSync(vid, logLine);
                if (latestRemoved && !m.optBoolean("never_uploaded", true)) {
                    JSONObject meta = storage.loadMeta(vid);
                    if (meta == null) continue;
                    meta.put("never_uploaded", true);
                    storage.saveMeta(vid, meta);
                }
            }
        } catch (Exception e) {
            toast("同步状态写入失败: " + e.getMessage());
        }
        refreshVaultList();
    }

    /** 下载指定云端份，再询问密码库密码解密，成功则落地为新本地 vid。 */
    private void downloadAndDecrypt(String account, String servicePwd, int cloudVid) {
        toast("下载中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, servicePwd);
                JSONObject entry = c.getVault(cloudVid);
                byte[] bytes = Base64.getDecoder().decode(entry.getString("ciphertext"));
                runOnUiThread(() -> { if (alive()) askVaultPasswordForCloud(bytes, account, cloudVid); });
            } catch (SyncClient.NotFoundException e) {
                runOnUiThread(() -> { if (alive()) toast("云端无该份或不属于本账号"); });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) toast("用户密码错误"); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("下载失败: " + e.getMessage()); });
            }
        }).start();
    }

    private void askVaultPasswordForCloud(byte[] vaultEncBytes, String account, int cloudVid) {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_password, null);
        dlg.findViewById(R.id.pw2_label).setVisibility(View.GONE);
        dlg.findViewById(R.id.pw2).setVisibility(View.GONE);
        TextView desc = dlg.findViewById(R.id.desc);
        desc.setText("请输入该云端库的密码库密码以解密。它用于本机加密，服务器不保存。");
        EditText pw = dlg.findViewById(R.id.pw);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("解密云端库").setView(dlg)
                .setPositiveButton("解密", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String p = pw.getText().toString();
            if (p.isEmpty()) { toast("请输入密码库密码"); return; }
            // 审计 A7：Argon2 派生 + 解密放到后台线程
            Ui.runHeavy(this, "正在解密云端库…", () -> {
                Crypto.Opened opened = Crypto.openVault(vaultEncBytes, p);
                Vault parsed = Vault.fromJson(opened.plaintext);
                String vid = storage.landNewVaultFromBytes(vaultEncBytes, parsed, account);
                storage.logSync(vid, "登录拉取 ok @" + account + " 云端#" + cloudVid);
                return new Object[]{vid, parsed, opened};
            }, (host, r) -> {
                HomeActivity self = (HomeActivity) host;
                String vid = (String) r[0];
                Vault parsed = (Vault) r[1];
                Crypto.Opened opened = (Crypto.Opened) r[2];
                if (!VaultHolder.get().unlock(vid, parsed, p, opened.key, opened.salt)) {
                    self.toast("密码库正在改密，请稍后从本地列表打开库 #" + vid);
                    return;
                }
                self.storage.setLastVid(vid);
                self.storage.setLastAccount(account);
                try { d.dismiss(); } catch (Exception ignore) {}
                self.enterMain();
            }, (host, e) -> {
                if (e instanceof Crypto.UnlockException) ((HomeActivity) host).toast("密码库密码错误或数据损坏");
                else ((HomeActivity) host).toast("解密失败: " + e.getMessage());
            });
        });
        d.show();
    }

    // ---- 注册账号（仅建服务器账号，云端零份库）----
    private void showRegister() {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_register, null);
        EditText acct = dlg.findViewById(R.id.account);
        EditText p1 = dlg.findViewById(R.id.service_pwd);
        EditText p2 = dlg.findViewById(R.id.service_pwd2);
        EditText phone = dlg.findViewById(R.id.phone);
        EditText email = dlg.findViewById(R.id.email);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("注册服务器账号").setView(dlg)
                .setPositiveButton("注册", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String u = acct.getText().toString().trim();
            String p = p1.getText().toString();
            if (!Account.validUsername(u)) { toast("用户名不合规"); return; }
            if (p.length() < 8) { toast("用户密码至少 8 位"); return; }
            if (!p.equals(p2.getText().toString())) { toast("两次密码不一致"); return; }
            String ph = phone.getText().toString().trim();
            String em = email.getText().toString().trim();
            if (ph.isEmpty() && em.isEmpty()) { toast("手机号与邮箱至少填一项"); return; }
            d.dismiss();
            doRegister(u, p, ph, em);
        });
        d.show();
    }

    private void doRegister(String account, String servicePwd, String phone, String email) {
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, servicePwd);
                c.register(servicePwd, email, phone, null, null, null);
                storage.setLastAccount(account);
                runOnUiThread(() -> {
                    if (!alive()) return;
                    toast("注册成功，请登录拉取");
                    startPullCloud();
                });
            } catch (SyncClient.UsernameTakenException e) {
                runOnUiThread(() -> { if (alive()) toast("用户名已被占用"); });
            } catch (SyncClient.ContactTakenException e) {
                runOnUiThread(() -> { if (alive()) toast("邮箱或手机号已被其他账号绑定"); });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) toast("注册失败: " + e.getMessage()); });
            }
        }).start();
    }

    private SyncClient newClient(String account, String servicePwd) {
        String fp = storage.getCertFingerprint();
        return new SyncClient(storage.getServerUrl(), account, servicePwd, fp.isEmpty() ? null : fp);
    }

    /** 审计 A13：后台线程回到 UI 线程前先判界面还在不在。 */
    private boolean alive() { return !isFinishing() && !isDestroyed(); }

    @Override
    protected void onResume() {
        super.onResume();
        // 审计 A2：回到前台先看上一次复制的内容是否已到清理时间（后台期间定时器不走）
        ClipboardGuard.clearIfExpired(this);
        refreshVaultList();
    }

    private void toast(String m) { Toast.makeText(this, m, Toast.LENGTH_SHORT).show(); }
}
