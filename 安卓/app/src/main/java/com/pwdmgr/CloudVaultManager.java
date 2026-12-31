package com.pwdmgr;

import android.app.Activity;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 云端库管理（规范 §8.2-5，v2.8.5）：删除指定的某一份 / 清空全部（账号保留）。
 *
 * 只动云端：不改本地 vault.enc / meta 的任何字段。每次删除/清空前都二次确认；成功后重新
 * 拉取列表并重开本对话框，可以连续删到云端为空。网络调用都在后台线程，回 UI 线程后先
 * 判宿主是否还活着（与各 Activity 里 runOnUiThread + alive() 的约定一致）。
 *
 * onChanged 在每次成功删除/清空后于 UI 线程回调：statusLine 给状态栏/提示用，logLine 是写进
 * 本地同步日志的审计行（与桌面端 storage.log_sync 文案一致），latestRemoved = "云端已不含最新
 * 一份"（删了第 1 项或执行了清空），由调用方决定要不要把本地库标回未同步。
 */
final class CloudVaultManager {
    private CloudVaultManager() {}

    interface Listener {
        void onChanged(String statusLine, String logLine, boolean latestRemoved);
    }

    static void show(final Activity host, final SyncClient c, final String account,
                     final JSONArray vaults, final Listener listener) {
        final int k = vaults == null ? 0 : vaults.length();
        if (dead(host)) return;
        if (k == 0) {
            Toast.makeText(host, "云端已空（账号保留，之后仍可推送）", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] labels = new String[k];
        for (int i = 0; i < k; i++) {
            labels[i] = Account.serverVaultLabel(vaults.optJSONObject(i)) + (i == 0 ? "　【最新】" : "");
        }
        new AlertDialog.Builder(host)
                .setTitle("云端密码库（共 " + k + " 份，最新在前）· @" + account
                        + "\n点一份 = 删除它。删除/清空不影响本地密码库，且不可恢复")
                .setItems(labels, (d, which) -> confirmDelete(host, c, account, vaults, which, listener))
                .setNeutralButton("清空全部…", (d, w) -> confirmClear(host, c, account, k, listener))
                .setNegativeButton("关闭", null)
                .show();
    }

    private static void confirmDelete(final Activity host, final SyncClient c, final String account,
                                      final JSONArray vaults, final int which, final Listener listener) {
        final JSONObject v = vaults.optJSONObject(which);
        if (v == null || dead(host)) return;
        final int vid = v.optInt("vid");
        final boolean latest = which == 0;
        new AlertDialog.Builder(host).setTitle("删除这一份云端库？")
                .setMessage(Account.serverVaultLabel(v)
                        + "\n\n删除后不可恢复。云端其它份、账号和本地密码库都不受影响。"
                        + (latest ? "\n\n这是最新一份：删除后本地库需要重新推送。" : ""))
                .setPositiveButton("删除", (d, w) -> {
                    Toast.makeText(host, "正在删除…", Toast.LENGTH_SHORT).show();
                    new Thread(() -> {
                        try {
                            final JSONObject resp = c.deleteVault(vid);
                            host.runOnUiThread(() -> {
                                if (dead(host)) return;
                                Toast.makeText(host, "已删除云端 #" + vid + "（剩余 " + resp.optInt("kept") + " 份）",
                                        Toast.LENGTH_SHORT).show();
                                if (listener != null) {
                                    listener.onChanged("已删除云端第 " + vid + " 份（剩余 " + resp.optInt("kept") + " 份）",
                                            "删除云端份 @" + account + " 云端#" + vid + " 剩余" + resp.optInt("kept") + "份",
                                            latest);
                                }
                                reload(host, c, account, listener);
                            });
                        } catch (SyncClient.NotFoundException e) {
                            // 已经不在云端（例如另一台设备刚删过）：按成功收尾并刷新列表
                            host.runOnUiThread(() -> {
                                if (dead(host)) return;
                                Toast.makeText(host, "这一份已经不在云端了", Toast.LENGTH_SHORT).show();
                                reload(host, c, account, listener);
                            });
                        } catch (Exception e) {
                            report(host, e);
                        }
                    }, "pwdmgr-cloud-del").start();
                })
                .setNegativeButton("取消", null).show();
    }

    private static void confirmClear(final Activity host, final SyncClient c, final String account,
                                     final int count, final Listener listener) {
        if (dead(host)) return;
        new AlertDialog.Builder(host).setTitle("清空云端密码库？")
                .setMessage("确定删除账号 " + account + " 在云端的全部 " + count + " 份密码库？"
                        + "\n\n账号会保留，之后仍可推送；删除后不可恢复。本地密码库不受影响。"
                        + "\n\n清空后本地库需要重新推送。")
                .setPositiveButton("清空", (d, w) -> {
                    Toast.makeText(host, "正在清空…", Toast.LENGTH_SHORT).show();
                    new Thread(() -> {
                        try {
                            final JSONObject resp = c.clearVaults();
                            host.runOnUiThread(() -> {
                                if (dead(host)) return;
                                Toast.makeText(host, "云端已清空（删除 " + resp.optInt("deleted") + " 份），账号保留",
                                        Toast.LENGTH_LONG).show();
                                if (listener != null) {
                                    listener.onChanged("云端已清空（删除 " + resp.optInt("deleted") + " 份），账号保留",
                                            "清空云端份 @" + account + " 删除" + resp.optInt("deleted") + "份", true);
                                }
                                reload(host, c, account, listener);
                            });
                        } catch (Exception e) {
                            report(host, e);
                        }
                    }, "pwdmgr-cloud-clear").start();
                })
                .setNegativeButton("取消", null).show();
    }

    /** 重新拉取列表并重开对话框；云端已空时只提示。 */
    private static void reload(final Activity host, final SyncClient c, final String account,
                               final Listener listener) {
        new Thread(() -> {
            try {
                final JSONArray fresh = c.listVaults();
                host.runOnUiThread(() -> show(host, c, account, fresh, listener));
            } catch (Exception e) {
                report(host, e);
            }
        }, "pwdmgr-cloud-list").start();
    }

    private static boolean dead(Activity a) {
        return a == null || a.isFinishing() || a.isDestroyed();
    }

    private static void report(final Activity host, Exception e) {
        host.runOnUiThread(() -> {
            if (dead(host)) return;
            String msg;
            if (e instanceof SyncClient.AuthException) msg = "用户名或用户密码错误";
            else if (e instanceof SyncClient.ServerTooOldException) {
                msg = "服务器版本过旧，暂不支持删除云端密码库，请联系管理员升级服务器";
            } else if (e instanceof SyncClient.PinException) msg = e.getMessage();
            else msg = "操作失败: " + e.getMessage();
            Toast.makeText(host, msg, Toast.LENGTH_LONG).show();
        });
    }
}
