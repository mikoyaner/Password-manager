package com.pwdmgr;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;
import androidx.core.content.ContextCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/** 主界面（单栏）：搜索 + 卡片列表 + 详情弹窗 + 同步（推拉）。所有加解密在本地，密码库密码仅内存。
 *  电脑端是"列表 + 右侧详情"双栏；手机屏窄，详情改为弹窗，复制/显示/打开/编辑/删除都在弹窗里。 */
public class MainActivity extends AppCompatActivity {

    private static final String MASK = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";

    private Storage storage;
    private Toolbar toolbar;
    private ListView list;
    private TextView status, syncChip, countChip, emptyText;
    private View empty;
    private EditText search;
    private RecordAdapter adapter;

    private final List<JSONObject> shown = new ArrayList<>();

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable clipClearRunnable;
    private final Runnable statusHide = () -> status.setVisibility(View.GONE);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        storage = new Storage(this);

        toolbar = findViewById(R.id.toolbar);
        toolbar.inflateMenu(R.menu.main_menu);
        toolbar.setOnMenuItemClickListener(item -> {
            int id = item.getItemId();
            if (id == R.id.menu_settings) { startActivity(new Intent(this, SettingsActivity.class)); return true; }
            if (id == R.id.menu_export) { exportCsv(); return true; }
            if (id == R.id.menu_switch) { switchVault(); return true; }
            return false;
        });
        list = findViewById(R.id.list);
        status = findViewById(R.id.status);
        syncChip = findViewById(R.id.chip_sync);
        countChip = findViewById(R.id.chip_count);
        empty = findViewById(R.id.empty);
        emptyText = findViewById(R.id.empty_text);
        search = findViewById(R.id.search);
        adapter = new RecordAdapter();
        list.setAdapter(adapter);

        findViewById(R.id.add).setOnClickListener(v -> addRecord());
        findViewById(R.id.sync).setOnClickListener(v -> startSync());

        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int c, int d) {}
            public void onTextChanged(CharSequence s, int a, int c, int d) {}
            public void afterTextChanged(Editable e) { refreshList(); }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        VaultHolder h = VaultHolder.get();
        if (!h.isUnlocked()) {
            startActivity(new Intent(this, HomeActivity.class));
            finish();
            return;
        }
        // 审计 A2：回到前台先看上一次复制的内容是否已到清理时间（后台期间定时器不走）
        ClipboardGuard.clearIfExpired(this);
        refreshList();
    }

    @Override
    protected void onDestroy() {
        if (clipClearRunnable != null) handler.removeCallbacks(clipClearRunnable);
        handler.removeCallbacks(statusHide);
        super.onDestroy();
    }

    private String vid() { return VaultHolder.get().getVid(); }
    private Vault vault() { return VaultHolder.get().getVault(); }
    private String password() { return VaultHolder.get().getPassword(); }

    /** 审计 A13：后台线程回到 UI 线程前先判界面还在不在。 */
    private boolean alive() { return !isFinishing() && !isDestroyed(); }

    /** 顶部一行瞬时状态（登录中/推送中/拉取失败…），几秒后自动收起。 */
    private void setStatus(String s) {
        handler.removeCallbacks(statusHide);
        status.setText(s);
        status.setVisibility(View.VISIBLE);
        handler.postDelayed(statusHide, 6000);
    }

    private static String str(JSONObject r, String k) {
        if (r == null || r.isNull(k)) return "";
        String v = r.optString(k, "");
        return v == null ? "" : v;
    }

    // ---- 列表 ----
    private void refreshList() {
        if (vault() == null) return;
        shown.clear();
        try {
            String kw = search.getText().toString();
            List<JSONObject> recs = (kw == null || kw.trim().isEmpty())
                    ? vault().activeRecords() : vault().search(kw);
            shown.addAll(recs);
        } catch (Exception e) {
            toast("加载失败: " + e.getMessage()); return;
        }
        adapter.notifyDataSetChanged();
        updateHeader();
        empty.setVisibility(shown.isEmpty() ? View.VISIBLE : View.GONE);
        if (shown.isEmpty()) {
            String kw = search.getText().toString().trim();
            emptyText.setText(kw.isEmpty()
                    ? "还没有记录\n点右下角的 + 新增第一条"
                    : "没有找到匹配「" + kw + "」的记录");
        }
    }

    private void updateHeader() {
        String label = vault().label == null ? "" : vault().label;
        toolbar.setTitle("库 #" + vid() + (label.isEmpty() ? "" : " · " + label));
        boolean never = storage.loadMeta(vid()).optBoolean("never_uploaded", true);
        syncChip.setText(never ? "未同步" : "已同步");
        syncChip.setBackgroundResource(never ? R.drawable.bg_badge_warn : R.drawable.bg_badge_primary);
        syncChip.setTextColor(col(never ? R.color.warn : R.color.primary));
        countChip.setText("共 " + shown.size() + " 条记录");
    }

    private final class RecordAdapter extends BaseAdapter {
        @Override public int getCount() { return shown.size(); }
        @Override public Object getItem(int i) { return shown.get(i); }
        @Override public long getItemId(int i) { return i; }

        @Override
        public View getView(int pos, View cv, ViewGroup parent) {
            ViewHolder h;
            if (cv == null) {
                cv = LayoutInflater.from(MainActivity.this).inflate(R.layout.item_record, parent, false);
                h = new ViewHolder(cv);
                cv.setTag(h);
            } else {
                h = (ViewHolder) cv.getTag();
            }
            final JSONObject r = shown.get(pos);
            final boolean isKey = "apikey".equals(r.optString("type"));
            final String rid = r.optString("id");
            String url = str(r, "url"), user = str(r, "username");
            h.title.setText(str(r, "title"));
            h.subtitle.setText(isKey ? "API Key"
                    : (!url.isEmpty() ? url : (!user.isEmpty() ? user : "网站登录")));
            h.badge.setVisibility(isKey ? View.VISIBLE : View.GONE);
            h.iconBg.setBackground(circle(isKey ? R.color.key_soft : R.color.primary_soft));
            h.icon.setImageResource(isKey ? R.drawable.ic_key : R.drawable.ic_language);
            h.icon.setColorFilter(col(isKey ? R.color.key : R.color.primary));
            h.copy.setContentDescription(isKey ? "复制 API Key" : "复制密码");
            h.copy.setOnClickListener(v -> copyField(rid, isKey ? "apikey" : "password"));
            h.card.setOnClickListener(v -> showDetail(rid));
            return cv;
        }
    }

    private static final class ViewHolder {
        final View card, badge, iconBg;
        final TextView title, subtitle;
        final ImageView icon;
        final ImageButton copy;
        ViewHolder(View v) {
            card = v.findViewById(R.id.r_card);
            title = v.findViewById(R.id.r_title);
            subtitle = v.findViewById(R.id.r_sub);
            badge = v.findViewById(R.id.r_badge);
            iconBg = v.findViewById(R.id.r_icon_bg);
            icon = v.findViewById(R.id.r_icon);
            copy = v.findViewById(R.id.r_copy);
        }
    }

    private int dp(int d) { return Math.round(d * getResources().getDisplayMetrics().density); }

    private int col(int resId) { return ContextCompat.getColor(this, resId); }

    private GradientDrawable circle(int colorRes) {
        GradientDrawable d = (GradientDrawable) ContextCompat.getDrawable(this, R.drawable.bg_circle).mutate();
        d.setTint(col(colorRes));
        return d;
    }

    // ---- 详情弹窗 ----
    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private TextView text(String s, float sp, int colorRes, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(col(colorRes));
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return t;
    }

    /** 一行字段：上标签、下值，右侧一个操作按钮（复制 / 打开网址）。
     *  secretViews 非空表示这是秘密字段：值打码显示，真实值放在 tag 里供"显示"切换。 */
    private LinearLayout fieldRow(String label, String value, int iconRes, String desc,
                                  View.OnClickListener onClick, List<TextView> secretViews) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(10), dp(4), dp(10));
        row.setBackgroundResource(R.drawable.bg_input);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rp.topMargin = dp(8);
        row.setLayoutParams(rp);

        LinearLayout c = column();
        c.addView(text(label, 12, R.color.muted, false));
        TextView val = text(value.isEmpty() ? "—" : value, 15, R.color.text, false);
        if (secretViews != null) {
            val.setTag(value);
            val.setText(MASK);
            secretViews.add(val);
        } else {
            val.setTextIsSelectable(true);
        }
        val.setPadding(0, dp(2), 0, 0);
        c.addView(val);
        row.addView(c, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        ImageButton b = new ImageButton(MainActivity.this, null, androidx.appcompat.R.attr.borderlessButtonStyle);
        b.setImageResource(iconRes);
        b.setContentDescription(desc);
        b.setColorFilter(col(value.isEmpty() ? R.color.disabled : R.color.primary));
        b.setEnabled(!value.isEmpty());
        b.setOnClickListener(onClick);
        row.addView(b, new LinearLayout.LayoutParams(dp(48), dp(48)));
        return row;
    }

    private void showDetail(final String id) {
        final JSONObject rec = vault() == null ? null : vault().get(id);
        if (rec == null) { toast("记录不存在"); refreshList(); return; }
        final boolean isKey = "apikey".equals(rec.optString("type"));
        LinearLayout box = column();
        box.setPadding(dp(20), dp(8), dp(20), dp(4));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout circ = new FrameLayout(this);
        circ.setBackground(circle(isKey ? R.color.key_soft : R.color.primary_soft));
        ImageView iv = new ImageView(this);
        iv.setImageResource(isKey ? R.drawable.ic_key : R.drawable.ic_language);
        iv.setColorFilter(col(isKey ? R.color.key : R.color.primary));
        circ.addView(iv, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
        head.addView(circ, new LinearLayout.LayoutParams(dp(48), dp(48)));
        LinearLayout tb = column();
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tp.leftMargin = dp(12);
        tb.addView(text(str(rec, "title"), 18, R.color.text, true));
        tb.addView(text(isKey ? "API Key" : "网站登录", 12, R.color.muted, false));
        head.addView(tb, tp);
        box.addView(head);

        final List<TextView> secrets = new ArrayList<>();
        if (!isKey) {
            final String url = str(rec, "url");
            box.addView(fieldRow("网址", url, R.drawable.ic_open, "打开网址",
                    v -> openUrl(url), null));
            box.addView(fieldRow("用户名", str(rec, "username"), R.drawable.ic_copy, "复制用户名",
                    v -> copyField(id, "username"), null));
            box.addView(fieldRow("密码", str(rec, "password"), R.drawable.ic_copy, "复制密码",
                    v -> copyField(id, "password"), secrets));
        } else {
            box.addView(fieldRow("API Key", str(rec, "apikey"), R.drawable.ic_copy, "复制 API Key",
                    v -> copyField(id, "apikey"), secrets));
        }
        String note = str(rec, "note");
        if (!note.isEmpty()) {
            TextView nl = text("备注", 12, R.color.muted, false);
            nl.setPadding(0, dp(14), 0, 0);
            box.addView(nl);
            TextView nv = text(note, 14, R.color.text, false);
            nv.setTextIsSelectable(true);
            box.addView(nv);
        }
        long updated = rec.optLong("updated_at", 0);
        if (updated != 0) {
            TextView meta = text("最近修改 " + Account.fmt(updated), 12, R.color.muted, false);
            meta.setPadding(0, dp(14), 0, 0);
            box.addView(meta);
        }

        final AlertDialog d = new AlertDialog.Builder(this)
                .setView(box)
                .setPositiveButton("编辑", (dd, w) -> editRecord(id))
                .setNeutralButton(isKey ? "显示 Key" : "显示密码", null)
                .setNegativeButton("删除", (dd, w) -> deleteRecord(id))
                .create();
        d.setOnShowListener(x -> {
            d.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(col(R.color.danger));
            final Button reveal = d.getButton(AlertDialog.BUTTON_NEUTRAL);
            reveal.setVisibility(secrets.isEmpty() ? View.GONE : View.VISIBLE);
            final String showText = isKey ? "显示 Key" : "显示密码";
            final String hideText = isKey ? "隐藏 Key" : "隐藏密码";
            reveal.setOnClickListener(v -> {
                boolean toShow = showText.contentEquals(reveal.getText());
                for (TextView tv : secrets) tv.setText(toShow ? (String) tv.getTag() : MASK);
                reveal.setText(toShow ? hideText : showText);
            });
        });
        // 弹窗关掉即恢复打码（最近任务缩略图/下次打开弹窗里不留明文）
        d.setOnDismissListener(x -> { for (TextView tv : secrets) tv.setText(MASK); });
        d.show();
    }

    private void openUrl(String url) {
        if (url.isEmpty()) { toast("这条记录没有网址"); return; }
        // 只放行 http(s)：记录里的网址是用户自己填的文本，不能让它变成任意 Intent
        String u = url.toLowerCase(Locale.US);
        if (!u.startsWith("https://") && !u.startsWith("http://")) {
            toast("网址需以 http:// 或 https:// 开头");
            return;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url.trim())));
        } catch (ActivityNotFoundException e) {
            toast("没有可打开网址的应用");
        }
    }

    // ---- 增删改 ----
    private void addRecord() { startActivity(new Intent(this, RecordEditActivity.class)); }

    private void editRecord(String id) {
        if (id == null) return;
        Intent i = new Intent(this, RecordEditActivity.class);
        i.putExtra("id", id);
        startActivity(i);
    }

    private void deleteRecord(String id) {
        if (id == null) return;
        JSONObject rec = vault() == null ? null : vault().get(id);
        if (rec == null) return;
        String title = rec.optString("title");
        new AlertDialog.Builder(this)
                .setTitle("删除记录")
                .setMessage("确定删除「" + title + "」？\n删除会在下一次推送时同步到其它设备。")
                .setPositiveButton("删除", (d, w) -> doDelete(id))
                .setNegativeButton("取消", null).show();
    }

    /** 审计 A4：删除 = 先改内存（墓碑）再落盘。此前落盘失败时内存里的墓碑留着，
     *  界面提示"删除失败"但下一次任何成功的保存都会把它写进去；也没有会话门禁，
     *  会话刚被清时改了内存却无 key 落盘。现在：先过门禁，失败回滚内存。 */
    private void doDelete(String id) {
        VaultHolder h = VaultHolder.get();
        Vault v = vault();
        if (v == null) return;
        if (VaultHolder.isRekeying()) { toast("密码库正在改密，请稍候再删除"); return; }
        VaultHolder.KeySalt ks = h.getKeySalt();
        if (ks == null) { toast("会话已锁定，请重新解锁后重试"); return; }
        // 改内存 + 落盘 + 失败回滚同在 Vault 锁内，避免自动填充在回滚前把墓碑写盘
        synchronized (v) {
            JSONObject prev = v.copyOf(id);
            long prevModified = v.modifiedAt;
            long prevDirty = v.dirtySeq;
            try {
                v.delete(id);
                storage.saveVault(h.getVid(), v, ks.key, ks.salt, true);
            } catch (Exception e) {
                v.rollback(id, prev, prevModified, prevDirty);
                toast("删除失败: " + e.getMessage());
            }
        }
        refreshList();
    }

    // ---- 复制 + 定时清空剪贴板 ----
    private static String fieldName(String f) {
        switch (f) {
            case "username": return "用户名";
            case "password": return "密码";
            case "apikey": return "API Key";
            default: return f;
        }
    }

    private void copyField(String id, String field) {
        JSONObject rec = vault() == null ? null : vault().get(id);
        String val = rec == null ? "" : str(rec, field);
        if (val.isEmpty()) { toast("没有可复制的" + fieldName(field)); return; }
        int secs = storage.getClipboardClearSeconds();
        // 审计 A2：敏感标记 + 登记到期时间，见 ClipboardGuard
        ClipboardGuard.set(this, val, secs);
        if (clipClearRunnable != null) handler.removeCallbacks(clipClearRunnable);
        clipClearRunnable = () -> ClipboardGuard.clearIfOurs(MainActivity.this);
        if (secs > 0) handler.postDelayed(clipClearRunnable, secs * 1000L);
        toast(secs > 0 ? "已复制" + fieldName(field) + "，" + secs + " 秒后自动清空剪贴板"
                : "已复制" + fieldName(field));
    }

    // ---- 同步：登录 → 动作（推送/拉取） ----
    private void startSync() {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_login, null);
        EditText acct = dlg.findViewById(R.id.account);
        EditText spwd = dlg.findViewById(R.id.service_pwd);
        CheckBox remember = dlg.findViewById(R.id.remember);
        JSONObject meta = storage.loadMeta(vid());
        String lastAcct = meta.isNull("last_account") ? "" : meta.optString("last_account", "");
        if (lastAcct.isEmpty()) lastAcct = storage.getLastAccount();
        acct.setText(lastAcct);
        boolean rem = storage.getRememberServicePwd();
        remember.setChecked(rem);
        if (rem && !lastAcct.isEmpty()) {
            String saved = SecretStore.loadServicePwd(this, lastAcct);
            if (saved != null) spwd.setText(saved);
        }
        AlertDialog d = new AlertDialog.Builder(this).setTitle("同步 · 当前库 #" + vid())
                .setView(dlg)
                .setNeutralButton("注册账号", (dd, w) -> showRegister())
                .setPositiveButton("登录", null)
                .setNegativeButton("取消", null).create();
        dlg.findViewById(R.id.forgot).setOnClickListener(v -> ForgotPwd.show(this, storage));
        Ui.keepOpen(d, () -> {
            String u = acct.getText().toString().trim();
            String p = spwd.getText().toString();
            boolean rm = remember.isChecked();
            if (!Account.validUsername(u)) { toast("用户名不合规"); return; }
            if (p.isEmpty()) { toast("请输入用户密码"); return; }
            storage.setRememberServicePwd(rm);
            d.dismiss();
            loginAndChooseAction(u, p, rm);
        });
        d.show();
    }

    private void loginAndChooseAction(String account, String servicePwd, boolean remember) {
        setStatus("登录中…");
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
                    setStatus("已登录 @" + account + " · 云端 " + k + " 份");
                    chooseAction(account, servicePwd, vaults, k);
                });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) { setStatus("登录失败"); toast("用户名或用户密码错误"); } });
            } catch (SyncClient.PinException e) {
                runOnUiThread(() -> { if (alive()) { setStatus("连接被拒"); toast(e.getMessage()); } });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) { setStatus("登录失败"); toast("连接失败: " + e.getMessage()); } });
            }
        }).start();
    }

    private void chooseAction(String account, String servicePwd, JSONArray cloudVaults, int k) {
        String[] actions = {"推送到服务器（云端新增一份）", "从服务器拉取（选一份覆盖本地）",
                "管理云端库（删除某一份 / 清空）"};
        new AlertDialog.Builder(this).setTitle("选择同步动作")
                .setItems(actions, (d, which) -> {
                    if (which == 0) confirmPush(account, servicePwd);
                    else if (which == 1) pullFromServer(account, servicePwd, cloudVaults, k);
                    else manageCloud(account, servicePwd, cloudVaults);
                })
                .setNegativeButton("取消", null).show();
    }

    /** 规范 §8.2-5：云端库管理（删除某一份 / 清空，账号保留，不动本地库内容）。 */
    private void manageCloud(String account, String servicePwd, JSONArray cloudVaults) {
        CloudVaultManager.show(this, newClient(account, servicePwd), account, cloudVaults,
                (line, log, latest) -> onCloudVaultsChanged(account, line, log, latest));
    }

    /** 云端删除/清空后的本地联动（UI 线程）：审计行写进当前库同步日志；若云端已不含最新一份，
     *  且当前库 last_account 就是本次登录账号，则把它标回未同步（只动 never_uploaded 一个字段）。 */
    private void onCloudVaultsChanged(String account, String statusLine, String logLine,
                                      boolean latestRemoved) {
        String vid0 = vid();
        if (vid0 == null || vid0.isEmpty()) return;
        boolean relinked = false;
        try {
            storage.logSync(vid0, logLine);
            if (latestRemoved) {
                JSONObject meta = storage.loadMeta(vid0);
                if (meta != null && account.equals(meta.optString("last_account", ""))
                        && !meta.optBoolean("never_uploaded", true)) {
                    meta.put("never_uploaded", true);
                    storage.saveMeta(vid0, meta);
                    relinked = true;
                }
            }
        } catch (Exception e) {
            toast("同步状态写入失败: " + e.getMessage());
        }
        if (vid0.equals(vid())) {
            updateHeader();
            setStatus(relinked ? "云端最新一份已删除 · 本地库需重新推送" : statusLine);
        }
    }

    // ---- 推送 ----
    private void confirmPush(String account, String servicePwd) {
        if (storage.loadMeta(vid()).optBoolean("never_uploaded", true)) {
            new AlertDialog.Builder(this).setTitle("确认推送")
                    .setMessage("当前库 #" + vid() + " 有尚未上传的改动。将把它推送到 @" + account
                            + " 名下，云端新增一份（每账号最多 5 份，最旧的自动淘汰）。")
                    .setPositiveButton("推送", (d, w) -> doPush(account, servicePwd))
                    .setNegativeButton("取消", null).show();
        } else {
            doPush(account, servicePwd);
        }
    }

    private void doPush(String account, String servicePwd) {
        // 正在改库密码时不允许推送：本方法的后台线程会写 vault.enc（快照落盘），
        // 与 rekey 的写盘竞争会留下旧密钥加密的文件
        if (VaultHolder.isRekeying()) {
            toast("密码库正在改密，请改动完成后再推送");
            return;
        }
        final VaultHolder h = VaultHolder.get();
        // 一次性原子取整份会话快照（vid+vault+key+salt+gen），防止中途切库导致把
        // meta/密文写到别的 vid，或 key/salt 在两次调用之间被改密错配
        final VaultHolder.Snapshot snap = h.snapshot();
        if (snap == null) { toast("会话已锁定，请重新解锁后再推送"); return; }
        final String vid0 = snap.vid;
        final Vault v0 = snap.vault;

        // UI 线程一次性完成序列化+加密快照；后台零共享可变状态
        final byte[] blob;
        final long pwdTime = v0.pwdTime;
        final String label = v0.label;
        final long modifiedAt = v0.modifiedAt;
        final int recCount;
        final long seq0 = v0.dirtySeq;   // 快门号：上传期间又改过就不盖章
        try {
            blob = Crypto.encryptVault(v0.toJson(), snap.key, snap.salt);
            recCount = v0.activeRecords().size();
        } catch (Exception e) {
            toast("序列化失败: " + e.getMessage());
            return;
        }
        setStatus("推送中…");
        new Thread(() -> {
            try {
                // 写快照前复核会话没被换掉（排队期间发生拉取覆盖/改密/重新解锁，手里的
                // 内容和密钥都已过期）。复核与写盘同在 Vault 锁内：否则自动填充的落库
                // 可能插在两者之间，随后本线程用旧快照把它刚写入的记录覆盖掉。
                synchronized (v0) {
                    if (!h.isCurrent(snap)) {
                        throw new SyncClient.SyncException("会话已更新，推送已取消，请重试");
                    }
                    // 关键防丢：序列化出 blob 之后、后台拿锁之前若用户又保存了记录（dirtySeq 变了），
                    // 本地 vault.enc 已是更新内容，绝不能用旧 blob 盖回本地；云端仍上传这份快照，
                    // 后续"已同步"盖章逻辑会因 dirtySeq != seq0 保持 never_uploaded=true 并提示再推一次。
                    if (v0.dirtySeq == seq0) {
                        storage.saveVaultSnapshot(vid0, blob, pwdTime, modifiedAt, label, recCount, true);
                    }
                }
                SyncClient c = newClient(account, servicePwd);
                JSONObject resp = c.putVault(pwdTime, label, blob);
                final int cloudVid = resp.optInt("vid");
                final long uploadTime = resp.optLong("upload_time");
                final int kept = resp.optInt("kept");
                runOnUiThread(() -> {
                    if (!alive()) return;
                    // 审计 A16：meta 与"已同步"盖章在 UI 线程合并。此前后台线程直接
                    // loadMeta → 改 → saveMeta，且无条件写 never_uploaded=false / modified_at：
                    // ① 与 UI 线程的其它 meta 写入互相覆盖；② 上传期间若发生了拉取覆盖 /
                    //    改密 / 重新解锁，云端那份其实已经过期，却仍被标成"已同步"。
                    // 现在：会话代数没变且期间无本地修改才盖章；否则只记账号。
                    boolean unchanged = false;
                    synchronized (v0) {
                        unchanged = v0.dirtySeq == seq0 && h.isCurrent(snap);
                        try {
                            JSONObject meta = storage.loadMeta(vid0);
                            meta.put("last_account", account);
                            if (unchanged) {
                                meta.put("never_uploaded", false);
                                if (uploadTime > 0) {
                                    meta.put("modified_at", uploadTime);
                                    v0.modifiedAt = uploadTime;   // 详情页"最近修改"同步刷新
                                }
                            }
                            storage.saveMeta(vid0, meta);
                        } catch (Exception e) {
                            unchanged = false;   // 没写成功就不能对用户声称已盖章同步
                            toast("推送成功，但本地同步状态写入失败: " + e.getMessage());
                        }
                    }
                    storage.setLastAccount(account);
                    storage.logSync(vid0, "推送 ok @" + account + " 云端#" + cloudVid
                            + " 保留" + kept + "/5" + (unchanged ? "" : " (期间有本地修改)"));
                    if (vid0.equals(vid())) refreshList();
                    setStatus(unchanged
                            ? "推送成功 · 云端新增第 " + cloudVid + " 份（现保留 " + kept + "/5 份）"
                            : "推送成功，但期间有新修改，云端是旧快照，请再推送一次");
                });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) { setStatus("推送失败"); toast("用户密码错误"); } });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) { setStatus("推送失败"); toast("推送失败: " + e.getMessage()); } });
            }
        }).start();
    }

    // ---- 拉取 ----
    private void pullFromServer(String account, String servicePwd, JSONArray cloudVaults, int k) {
        if (k == 0) { toast("云端暂无可拉取的库"); return; }
        final String vid0 = vid();
        final ArrayList<JSONObject> items = new ArrayList<>();
        String[] labels = new String[cloudVaults.length()];
        for (int i = 0; i < cloudVaults.length(); i++) {
            JSONObject v = cloudVaults.optJSONObject(i);
            items.add(v);
            labels[i] = Account.serverVaultLabel(v);
        }
        new AlertDialog.Builder(this).setTitle("选择云端库（最新在前）")
                .setItems(labels, (d, which) -> {
                    JSONObject chosen = items.get(which);
                    int cloudVid = chosen.optInt("vid");
                    boolean neverUploaded = storage.loadMeta(vid0).optBoolean("never_uploaded", true);
                    if (neverUploaded) {
                        new AlertDialog.Builder(this).setTitle("确认覆盖")
                                .setMessage("本地库 #" + vid0 + " 有尚未推送的改动，拉取将覆盖且不可恢复。继续？")
                                .setPositiveButton("覆盖", (dd, ww) ->
                                        downloadAndOverwrite(account, servicePwd, cloudVid, vid0))
                                .setNegativeButton("取消", null).show();
                    } else {
                        downloadAndOverwrite(account, servicePwd, cloudVid, vid0);
                    }
                })
                // 规范 §8.2-5：同一列表里也能删除某一份 / 清空云端
                .setNeutralButton("删除 / 清空…", (d, w) -> manageCloud(account, servicePwd, cloudVaults))
                .setNegativeButton("取消", null).show();
    }

    private void downloadAndOverwrite(String account, String servicePwd, int cloudVid, String vid0) {
        final String pw0 = password();
        setStatus("下载中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, servicePwd);
                JSONObject entry = c.getVault(cloudVid);
                byte[] bytes = Base64.getDecoder().decode(entry.getString("ciphertext"));
                runOnUiThread(() -> {
                    if (!alive()) return;
                    tryOverwrite(vid0, account, bytes, cloudVid, pw0);
                });
            } catch (SyncClient.NotFoundException e) {
                runOnUiThread(() -> { if (alive()) { setStatus("拉取失败"); toast("云端无该份或不属于本账号"); } });
            } catch (SyncClient.AuthException e) {
                runOnUiThread(() -> { if (alive()) { setStatus("拉取失败"); toast("用户密码错误"); } });
            } catch (Exception e) {
                runOnUiThread(() -> { if (alive()) { setStatus("拉取失败"); toast("下载失败: " + e.getMessage()); } });
            }
        }).start();
    }

    /** 用给定密码库密码尝试解密并覆盖指定 vid；失败则询问其它密码。 */
    private void tryOverwrite(String vid0, String account, byte[] bytes, int cloudVid, String pw) {
        if (pw == null || pw.isEmpty()) { askPasswordToOverwrite(vid0, account, bytes, cloudVid); return; }
        // 审计 A7：Argon2 派生 + 解密放到后台线程
        Ui.runHeavy(this, "正在解密云端库…", () -> {
            Crypto.Opened opened = Crypto.openVault(bytes, pw);
            Vault parsed = Vault.fromJson(opened.plaintext);
            return new Object[]{parsed, opened};
        }, (host, r) -> ((MainActivity) host).applyOverwrite(
                vid0, account, bytes, (Vault) r[0], (Crypto.Opened) r[1], pw, cloudVid),
        (host, e) -> {
            MainActivity self = (MainActivity) host;
            if (e instanceof Crypto.UnlockException) self.askPasswordToOverwrite(vid0, account, bytes, cloudVid);
            else self.toast("解密失败: " + e.getMessage());
        });
    }

    private void askPasswordToOverwrite(String vid0, String account, byte[] bytes, int cloudVid) {
        View dlg = LayoutInflater.from(this).inflate(R.layout.dialog_password, null);
        dlg.findViewById(R.id.pw2_label).setVisibility(View.GONE);
        dlg.findViewById(R.id.pw2).setVisibility(View.GONE);
        ((TextView) dlg.findViewById(R.id.desc)).setText("当前密码库密码无法解密云端这份。请输入该云端库的密码库密码。");
        EditText pw = dlg.findViewById(R.id.pw);
        AlertDialog d = new AlertDialog.Builder(this).setTitle("输入密码库密码").setView(dlg)
                .setPositiveButton("解密", null)
                .setNegativeButton("取消", null).create();
        Ui.keepOpen(d, () -> {
            String p = pw.getText().toString();
            if (p.isEmpty()) { toast("请输入密码库密码"); return; }
            Ui.runHeavy(this, "正在解密云端库…", () -> {
                Crypto.Opened opened = Crypto.openVault(bytes, p);
                Vault parsed = Vault.fromJson(opened.plaintext);
                return new Object[]{parsed, opened};
            }, (host, r) -> {
                try { d.dismiss(); } catch (Exception ignore) {}
                ((MainActivity) host).applyOverwrite(
                        vid0, account, bytes, (Vault) r[0], (Crypto.Opened) r[1], p, cloudVid);
            }, (host, e) -> {
                if (e instanceof Crypto.UnlockException) ((MainActivity) host).toast("密码库密码错误或数据损坏");
                else ((MainActivity) host).toast("解密失败: " + e.getMessage());
            });
        });
        d.show();
    }

    private void applyOverwrite(String vid0, String account, byte[] bytes, Vault parsed,
                                Crypto.Opened opened, String pw, int cloudVid) {
        try {
            VaultHolder h = VaultHolder.get();
            Vault oldVault = h.vaultOf(vid0);
            // 覆盖写盘 + 切会话必须在原 Vault 锁内（与自动填充落库互斥）：
            // 否则自动填充可能先通过 isCurrent 复核、随后在本方法切凭据之后用旧密钥
            // 把磁盘覆盖回去（磁盘=旧密文、会话=新凭据，下次解锁失败）。
            if (oldVault != null) {
                synchronized (oldVault) { writeOverwrite(h, vid0, account, bytes, parsed, pw, opened, cloudVid); }
            } else {
                writeOverwrite(h, vid0, account, bytes, parsed, pw, opened, cloudVid);
            }
            boolean current = vid0.equals(VaultHolder.get().getVid());
            if (current) {
                refreshList();
                setStatus("拉取成功 · 已用云端 #" + cloudVid + " 覆盖本地库 #" + vid0);
            } else {
                toast("库 #" + vid0 + " 已用云端 #" + cloudVid + " 覆盖（当前库未变）");
            }
        } catch (Exception e) {
            toast("覆盖失败: " + e.getMessage());
        }
    }

    private void writeOverwrite(VaultHolder h, String vid0, String account, byte[] bytes,
                                Vault parsed, String pw, Crypto.Opened opened, int cloudVid)
            throws Exception {
        storage.overwriteFromBytes(vid0, bytes, parsed, account);
        storage.logSync(vid0, "拉取覆盖 ok @" + account + " 云端#" + cloudVid);
        // 若该库仍是解锁会话，替换其内容/凭据；不改变"当前库"指针
        h.updateSession(vid0, parsed, pw, opened.key, opened.salt);
    }

    // ---- 注册（同步场景下） ----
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
        setStatus("注册中…");
        new Thread(() -> {
            try {
                SyncClient c = newClient(account, servicePwd);
                c.register(servicePwd, email, phone, null, null, null);
                runOnUiThread(() -> { if (alive()) { setStatus(null); toast("注册成功，可登录后推拉"); } });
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

    // ---- CSV 导出 ----
    private void exportCsv() {
        int n;
        try { n = vault().activeRecords().size(); } catch (Exception e) { n = 0; }
        if (n == 0) { toast("当前没有可导出的记录"); return; }
        new AlertDialog.Builder(this)
                .setTitle("导出明文警告")
                .setMessage("将导出 " + n + " 条记录为 CSV，包含明文密码/API Key。\n"
                        + "导出文件不受加密保护，请用后及时删除。\n\n导出到 App 外部 Documents 目录。")
                .setPositiveButton("继续", (d, w) -> doExport())
                .setNegativeButton("取消", null).show();
    }

    private void doExport() {
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            File dest = new File(dir, Storage.defaultExportName());
            storage.exportCsv(vault(), dest);
            new AlertDialog.Builder(this).setTitle("已导出")
                    .setMessage("已导出到：\n" + dest.getAbsolutePath() + "\n\n请妥善保管并及时删除该明文文件。")
                    .setPositiveButton("好", null).show();
        } catch (Exception e) {
            toast("导出失败: " + e.getMessage());
        }
    }

    // ---- 切换库：回首页 ----
    private void switchVault() {
        if (clipClearRunnable != null) handler.removeCallbacks(clipClearRunnable);
        ClipboardGuard.clearIfOurs(this);
        // 只回首页换库，保留本进程已解锁会话（切回来免重输）；划走最近任务才清空。
        startActivity(new Intent(this, HomeActivity.class));
        finish();
    }

    private void toast(String m) { Toast.makeText(this, m, Toast.LENGTH_SHORT).show(); }
}
