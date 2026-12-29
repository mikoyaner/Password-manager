package com.pwdmgr;

import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Bundle;
import android.widget.FrameLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

/** 临时 debug-only 自检入口（测完删除，不进最终交付 APK）。 */
public class DebugSelfTestActivity extends AppCompatActivity {

    static volatile int logicFailures = 0;

    private void writeExternal(String line) {
        try {
            File dir = getExternalFilesDir(null);
            if (dir != null) {
                try (FileOutputStream fos = new FileOutputStream(new File(dir, "selftest.log"), true)) {
                    fos.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                    fos.getFD().sync();
                }
            }
        } catch (Exception ignore) {}
    }

    private void step(String line) {
        android.util.Log.e("PwmgrSelfTest", line);
        writeExternal(line);
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private interface Case { void run() throws Exception; }

    private void runCase(String name, Case c) {
        step("CASE_BEGIN " + name);
        try {
            c.run();
            step("PASS " + name);
        } catch (Throwable t) {
            logicFailures++;
            android.util.Log.e("PwmgrSelfTest", "FAIL " + name, t);
            writeExternal("FAIL " + name + " -> " + t);
            step("FAIL " + name + " : " + t.getClass().getSimpleName() + " " + t.getMessage());
        }
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        FrameLayout fl = new FrameLayout(this);
        TextView tv = new TextView(this);
        tv.setText("正在执行密码管理器自检 A-D…");
        int p = (int) (24 * getResources().getDisplayMetrics().density);
        tv.setPadding(p, p, p, p);
        fl.addView(tv);
        setContentView(fl);

        // 主线程提前准备真实 View 的 AutofillId（UI 控件操作必须在 UI 线程）
        initIds(this);

        new Thread(() -> {
            step("SELFTEST_START");
            Storage storage = new Storage(this);

            runCase("A_PairAtomicRollbackOnAndroid", () -> {
                File dir = new File(getCacheDir(), "pair_" + System.nanoTime());
                dir.mkdirs();
                try {
                    File v = new File(dir, "vault.enc");
                    File m = new File(dir, "meta.json");
                    byte[] v1 = "V1_OLD".getBytes(StandardCharsets.UTF_8);
                    byte[] m1 = "M1_OLD".getBytes(StandardCharsets.UTF_8);
                    Object lock = new Object();
                    FilePairCommitter.commit(lock, v, v1, m, m1);
                    boolean threw = false;
                    try {
                        FilePairCommitter.commit(lock, v, "V2_NEW".getBytes(StandardCharsets.UTF_8),
                                m, "M2_NEW".getBytes(StandardCharsets.UTF_8), (src, dst) -> {
                                    if ("meta.json".equals(dst.getName())) throw new IOException("second move fail");
                                    FilePairCommitter.NIO_MOVER.move(src, dst);
                                });
                    } catch (IOException expected) { threw = true; }
                    check(threw, "second move failure must throw");
                    check(Arrays.equals(Files.readAllBytes(v.toPath()), v1), "vault.enc not rolled back");
                    check(Arrays.equals(Files.readAllBytes(m.toPath()), m1), "meta.json modified");
                } finally {
                    File[] fs = dir.listFiles();
                    if (fs != null) for (File f : fs) f.delete();
                    dir.delete();
                }
            });

            runCase("B_RekeyGateAndTargetVidCredentials", () -> {
                Storage.NewVault a = storage.createVault("OldPassA111", "itest");
                Storage.NewVault bv = storage.createVault("PassB222222", "itest");
                VaultHolder h = VaultHolder.get();
                try {
                    VaultHolder.setRekeying(false);
                    h.clearAll();
                    check(h.unlock(a.vid, a.vault, "OldPassA111", a.key, a.salt), "unlock A");
                    long aGen = h.generation(a.vid);
                    VaultHolder.Snapshot snapA = h.snapshot(a.vid);
                    VaultHolder.setRekeying(true);
                    check(!h.unlock(bv.vid, bv.vault, "PassB222222", bv.key, bv.salt), "rekey unlock B not refused");
                    check(!h.resume(bv.vid), "rekey resume B not refused");
                    check(a.vid.equals(h.getVid()), "currentVid changed during rekey");
                    VaultHolder.setRekeying(false);
                    check(h.unlock(bv.vid, bv.vault, "PassB222222", bv.key, bv.salt), "unlock B after rekey");

                    byte[] newSalt = Crypto.newSalt();
                    byte[] newKey = Crypto.deriveKey("NewPassA999", newSalt, Crypto.ARGON_M, Crypto.ARGON_T, Crypto.ARGON_P);
                    byte[] blob = Crypto.encryptVault(a.vault.toJson(), newKey, newSalt);
                    storage.saveVaultSnapshot(a.vid, blob, a.vault.pwdTime, System.currentTimeMillis(),
                                              a.vault.label, a.vault.activeRecords().size(), true);
                    check(h.setCredentials(a.vid, aGen, "NewPassA999", newKey, newSalt), "setCredentials A failed");
                    check(bv.vid.equals(h.getVid()), "currentVid B hijacked by A rekey");
                    check("PassB222222".equals(h.passwordOf(bv.vid)), "B password changed");
                    check("NewPassA999".equals(h.passwordOf(a.vid)), "A password not updated");
                    check(!h.isSessionCurrent(snapA), "old A snapshot still current");
                    check(!h.setCredentials(a.vid, aGen, "Stale", newKey, newSalt), "stale gen accepted");
                    check(storage.loadVault(a.vid, "NewPassA999") != null, "new password cannot open A on disk");
                    boolean oldRejected = false;
                    try { storage.loadVault(a.vid, "OldPassA111"); } catch (Crypto.UnlockException e) { oldRejected = true; }
                    check(oldRejected, "old password still opens A");
                } finally {
                    VaultHolder.setRekeying(false);
                    h.drop(a.vid); h.drop(bv.vid);
                    try { storage.deleteVault(a.vid); } catch (Exception ignore) {}
                    try { storage.deleteVault(bv.vid); } catch (Exception ignore) {}
                }
            });

            runCase("C_AutofillWriteFailureRollbackAndNormalSave", () -> {
                Storage.NewVault c = storage.createVault("AutoPassC111", "itest");
                VaultHolder h = VaultHolder.get();
                try {
                    VaultHolder.setRekeying(false);
                    check(h.unlock(c.vid, c.vault, "AutoPassC111", c.key, c.salt), "unlock C");
                    Vault v = c.vault;
                    long baseDirty = v.dirtySeq, baseMod = v.modifiedAt;
                    int baseCount = v.activeRecords().size();
                    PwdMgrAutofillService svc = new PwdMgrAutofillService();

                    Storage failStore = new Storage(this) {
                        @Override
                        public void saveVaultSnapshot(String vid, byte[] encryptedBlob, long pwdTime,
                                                      long modifiedAt, String label, int recordCount,
                                                      boolean neverUploaded) throws Exception {
                            throw new IOException("injected write failure");
                        }
                    };
                    String err = svc.saveCapturedCredential("自动A", "https://a.example", "u1", "p1", failStore);
                    check(err != null, "write failure must return error");
                    check(v.activeRecords().size() == baseCount, "memory record leaked on write failure");
                    check(v.dirtySeq == baseDirty && v.modifiedAt == baseMod, "dirtySeq/modifiedAt not rolled back");
                    check(storage.loadVault(c.vid, "AutoPassC111").activeRecords().size() == baseCount, "disk polluted");

                    // 预先进入改密门禁：必须在动内存之前拒绝，内存与 dirtySeq 零变化
                    VaultHolder.setRekeying(true);
                    String err2 = svc.saveCapturedCredential("门禁B", "https://b.example", "u2", "p2", storage);
                    VaultHolder.setRekeying(false);
                    check(err2 != null, "rekey gate must refuse autofill");
                    check(v.activeRecords().size() == baseCount && v.dirtySeq == baseDirty, "rekey refusal changed memory");

                    String ok = svc.saveCapturedCredential("正常C", "https://c.example", "u3", "p3", storage);
                    check(ok == null && v.activeRecords().size() == baseCount + 1, "normal save failed: " + ok);
                    check(storage.loadVault(c.vid, "AutoPassC111").activeRecords().size() == baseCount + 1, "normal save not persisted");
                    String dup = svc.saveCapturedCredential("正常C", "https://c.example", "u3", "p3", storage);
                    check(dup == null && v.activeRecords().size() == baseCount + 1, "dedupe failed");
                } finally {
                    VaultHolder.setRekeying(false);
                    h.drop(c.vid);
                    try { storage.deleteVault(c.vid); } catch (Exception ignore) {}
                }
            });

            runCase("D_WebDomainRuleAndMultiContextMerge", () -> {
                check("example.com".equals(PwdMgrAutofillService.acceptWebDomain(null, " example.com ", true)),
                        "trusted non-WebView webDomain must be accepted");
                check(PwdMgrAutofillService.acceptWebDomain(null, "evil.example", false) == null,
                        "untrusted webDomain must be rejected");
                check("first.example".equals(PwdMgrAutofillService.acceptWebDomain("first.example", "second.example", true)),
                        "existing webDomain must not be overwritten");

                PwdMgrAutofillService.Parsed u = new PwdMgrAutofillService.Parsed();
                u.usernameId = testId1; u.usernameValue = "merged_user";
                PwdMgrAutofillService.Parsed passPart = new PwdMgrAutofillService.Parsed();
                passPart.passwordId = testId2; passPart.passwordValue = "merged_pass";
                PwdMgrAutofillService.Parsed m = PwdMgrAutofillService.mergeParsed(Arrays.asList(u, passPart));
                check(m.usernameId != null && "merged_user".equals(m.usernameValue)
                        && m.passwordId != null && "merged_pass".equals(m.passwordValue), "merge failed");
            });

            step("LOGIC_CASES_DONE failures=" + logicFailures);
            runOnUiThread(() -> {
                startActivity(new Intent(this, DebugHeavySelfTestActivity.class));
                finish();
            });
        }, "debug-selftest").start();
    }

    /** 用真实 View 的 getAutofillId() 提供 AutofillId（必须在主线程调用），零隐藏 API 反射。 */
    private static android.view.autofill.AutofillId testId1, testId2;
    private static void initIds(android.app.Activity act) {
        android.widget.EditText e1 = new android.widget.EditText(act);
        android.widget.EditText e2 = new android.widget.EditText(act);
        ((android.view.ViewGroup) act.findViewById(android.R.id.content)).addView(e1);
        ((android.view.ViewGroup) act.findViewById(android.R.id.content)).addView(e2);
        testId1 = e1.getAutofillId();
        testId2 = e2.getAutofillId();
        if (testId1 == null || testId2 == null) throw new IllegalStateException("View.getAutofillId 返回空");
    }
}
