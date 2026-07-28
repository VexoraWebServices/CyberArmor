package com.cyberarmor.stub;

import android.content.Context;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * D1 Assets Files Protection — runtime access to assets that CyberArmor encrypted at pack time.
 *
 * The packer encrypts each protected asset (AES-256-GCM, key derived from the DEX key) and
 * stores it at {@code assets/cyberarmor/enc/<original-relative-path>}. The original plaintext
 * asset is removed from the APK, so a static analyst sees only ciphertext.
 *
 * The app reads a protected asset by its ORIGINAL relative name — the same string it would pass
 * to {@code AssetManager.open} — e.g. {@code CyberArmorAssets.readBytes(ctx, "config/keys.json")}.
 */
public final class CyberArmorAssets {

    private CyberArmorAssets() {}

    /** @return decrypted asset bytes, or throws if the asset is not protected/available. */
    public static byte[] readBytes(Context ctx, String relativeName) throws Exception {
        byte[] key = StubApp.sAssetKey;
        if (key == null) throw new IllegalStateException("CyberArmor not initialized");

        byte[] cipherBytes;
        try (InputStream in = ctx.getAssets().open("cyberarmor/enc/" + relativeName)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            cipherBytes = bos.toByteArray();
        }

        byte[] iv = new byte[12];
        System.arraycopy(cipherBytes, 0, iv, 0, 12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(cipherBytes, 12, cipherBytes.length - 12);
    }

    /** Convenience stream form. */
    public static InputStream open(Context ctx, String relativeName) throws Exception {
        return new ByteArrayInputStream(readBytes(ctx, relativeName));
    }
}
