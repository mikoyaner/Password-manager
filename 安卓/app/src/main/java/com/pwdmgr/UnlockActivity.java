package com.pwdmgr;

import android.content.Intent;
import android.os.Bundle;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONObject;

/** 解锁已有本地库（vid）。只输入密码库密码，绝不上传、不落盘。
 *
 * 流程：Intent 取 vid → 校验库存在（不存在直接退回首页，不给"半个界面"）→
 * 用 meta 的 label 拼提示语 → submit() 后台派生并解密 → 成功则登记会话
 * （VaultHolder.unlock 内部存 key/salt 副本）+ 记 lastVid + 进主界面。
 */
public class UnlockActivity extends AppCompatActivity {

    private Storage storage;
    private String vid;
    private EditText pw;
    private Button ok;
    private boolean busy;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_unlock);
        storage = new Storage(this);
        vid = getIntent().getStringExtra("vid");
        if (vid == null || !storage.vaultExists(vid)) {
            // 只判"文件在不在"，不判"能不能解"——能不能解必须拿到密码才知道
            toast("库不存在，请返回首页");
            startActivity(new Intent(this, HomeActivity.class));
            finish();
            return;
        }

        JSONObject meta = storage.loadMeta(vid);
        TextView hint = findViewById(R.id.hint);
        String label = meta.isNull("label") ? "" : meta.optString("label", "");
        hint.setText("库 #" + vid + (label.isEmpty() ? "" : " · " + label) + "\n请输入密码库密码解锁。");

        ImageButton back = findViewById(R.id.back);
        back.setOnClickListener(v -> finish());
        pw = findViewById(R.id.pw);
        ok = findViewById(R.id.ok);
        ok.setOnClickListener(v -> submit());
        ImageButton eye = findViewById(R.id.eye);
        eye.setOnClickListener(v -> eye.setImageResource(
                Ui.togglePasswordVisible(pw) ? R.drawable.ic_eye_off : R.drawable.ic_eye));
        pw.setOnEditorActionListener((v, actionId, e) -> {
            if (actionId == EditorInfo.IME_ACTION_DONE) { submit(); return true; }
            return false;
        });
    }

    /** 提交解锁。
     *  实现方式：loadVaultEx(vid, p) 内部做 Argon2id 派生 + AES-GCM 解密，
     *  一次性返回 (Vault, key, salt)——key/salt 直接交给会话复用，
     *  后续保存只换 nonce，不再重复跑 64MB 派生（这是保存能毫秒级的原因）。
     *  判据：GCM 认证失败 == 密码错误或文件被篡改，统一 UnlockException，
     *  所以这里不需要（也不该有）任何"密码对不对"的额外校验逻辑。
     *  autofill_unlock：系统自动填充要求认证时，finishAffinity() 连同首页一起
     *  关闭，好让系统在会话就绪后重新发起填充请求（否则原请求早已超时）。 */
    private void submit() {
        if (busy) return;
        String p = pw.getText().toString();
        if (p.isEmpty()) { toast("请输入密码库密码"); return; }
        busy = true;
        ok.setEnabled(false);
        final String fP = p;
        // 审计 A7：Argon2id 派生 + 解密放到后台线程，期间显示进度弹窗
        Ui.runHeavy(this, "正在解锁…", () -> storage.loadVaultEx(vid, fP), (host, opened) -> {
            UnlockActivity self = (UnlockActivity) host;
            self.busy = false;
            self.ok.setEnabled(true);
            if (!VaultHolder.get().unlock(vid, opened.vault, fP, opened.key, opened.salt)) {
                self.toast("密码库正在改密，请稍后重试解锁");
                return;
            }
            self.storage.setLastVid(vid);
            host.startActivity(new Intent(host, MainActivity.class));
            if (host.getIntent().getBooleanExtra("autofill_unlock", false)) {
                // 自动填充认证流程：连同首页一起关闭，让系统重新发起填充请求
                host.finishAffinity();
            } else {
                host.finish();
            }
        }, (host, e) -> {
            UnlockActivity self = (UnlockActivity) host;
            self.busy = false;
            self.ok.setEnabled(true);
            if (e instanceof Crypto.UnlockException) self.toast("密码库密码错误或数据损坏");
            else self.toast("打开失败: " + e.getMessage());
        });
    }

    private void toast(String m) { Toast.makeText(this, m, Toast.LENGTH_SHORT).show(); }
}
