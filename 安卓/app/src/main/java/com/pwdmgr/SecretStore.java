package com.pwdmgr;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;

/**
 * 服务密码（用户密码）加密存储，替代桌面端系统凭据库(keyring)。
 * 主密钥走 AndroidKeyStore；仅在用户勾选「记住用户密码」时写入。
 * 密码库密码（主密钥）绝不进这里。
 */
public final class SecretStore {

    private static final String FILE = "pwdmgr_secrets";

    private SecretStore() {}

    private static SharedPreferences prefs(Context ctx) {
        try {
            MasterKey key = new MasterKey.Builder(ctx.getApplicationContext())
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();
            return EncryptedSharedPreferences.create(
                    ctx.getApplicationContext(), FILE, key,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);
        } catch (Exception e) {
            // 主密钥损坏等极端情况：退化为不存储（每次询问），绝不明文落盘
            return null;
        }
    }

    /** 写入记住的服务密码，返回是否真正持久化成功（commit 同步完成；失败返回 false 不抛异常）。
     *  调用方必须全部在后台线程调用，且远程操作已成功时不得把本地存储失败报成远程失败。 */
    public static boolean saveServicePwd(Context ctx, String user, String pwd) {
        if (user == null || user.isEmpty()) return false;
        try {
            SharedPreferences p = prefs(ctx);
            return p != null && p.edit().putString(user, pwd).commit();
        } catch (Exception e) {
            return false;
        }
    }

    public static String loadServicePwd(Context ctx, String user) {
        if (user == null || user.isEmpty()) return null;
        try {
            // 审计 A12：EncryptedSharedPreferences 在密钥轮换/损坏时 getInt 会抛，
            // 以前这里没有 try，首页"登录服务器"弹窗直接崩。
            SharedPreferences p = prefs(ctx);
            return p == null ? null : p.getString(user, null);
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean deleteServicePwd(Context ctx, String user) {
        if (user == null || user.isEmpty()) return true;
        try {
            SharedPreferences p = prefs(ctx);
            return p == null || p.edit().remove(user).commit();
        } catch (Exception e) {
            return false;
        }
    }
}
