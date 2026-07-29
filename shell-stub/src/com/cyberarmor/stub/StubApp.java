package com.cyberarmor.stub;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.res.AssetManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.TextUtils;
import android.view.WindowManager;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import dalvik.system.InMemoryDexClassLoader;

/**
 * CyberArmor bootstrap Application + runtime self-protection (RASP) enforcer.
 *
 * Boot sequence:
 *   1. load libcyberarmor.so; read assets/cyberarmor.properties (guard flags).
 *   2. run enabled guards (debug/ptrace/root/emulator/reverse-tools, signature, integrity);
 *      any hard failure kills the process before decrypted code exists.
 *   3. decrypt DEX (KEK from native → DEK → payload), inject into the app classloader.
 *   4. re-create the app's original Application via ActivityThread.
 *   5. onCreate: apply FLAG_SECURE to all windows if screen-capture prevention is on.
 */
public final class StubApp extends Application {

    static { System.loadLibrary("cyberarmor"); }

    private static native boolean nativeAntiDebug();
    private static native boolean nativeIsRooted();
    private static native boolean nativeIsEmulator();
    private static native boolean nativeIsReverseToolPresent();
    private static native void nativeInstallAntiPtrace();
    private static native void nativeSuppressLogs();
    private static native byte[] nativeUnwrapDek(byte[] wrapped);
    private static native void nativeRegisterProtectedAsset(String name, byte[] plaintext);
    private static native boolean nativeInstallAssetHook();
    private static native void nativeRegisterProtectedSo(String name, byte[] plaintext);
    private static native boolean nativeInstallSoHook();

    /** Per-build unique fingerprint (C4); apps may read via StubApp.fingerprint(). */
    private static volatile String sFingerprint = "";
    public static String fingerprint() { return sFingerprint; }

    /** Key for D1 protected assets, set after DEK unwrap; used by CyberArmorAssets. */
    static volatile byte[] sAssetKey;
    /** The unwrapped DEX data key, kept to derive the cert-bound SO key (B1/B2). */
    private static volatile byte[] sDek;

    private Application realApp;
    private boolean screenCapturePrevention;
    private boolean antiHijacking;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        try {
            Properties g = readProperties(base, "cyberarmor.properties");
            sFingerprint = g.getProperty("cyberarmor.fingerprint", "");
            screenCapturePrevention = flag(g, "guard.screenCapturePrevention");
            antiHijacking = flag(g, "guard.antiHijacking");

            runGuards(base, g);

            byte[] payload = readAsset(base, g.getProperty("cyberarmor.payload", "cyberarmor.payload"));
            if (flag(g, "guard.fileIntegrityVerification")) {
                verifyIntegrity(payload, g.getProperty("guard.payloadSha256", ""));
            }

            List<byte[]> dexBlobs = decryptPayload(payload);
            injectDex(base, dexBlobs);

            // D1: make protected assets transparent — decrypt and install the AssetManager hook
            // before app code runs, so the app's own AssetManager.open() sees plaintext.
            installProtectedAssets(base, g);

            // B1/B2: decrypt the app's native libs and install the loader hook before app code
            // can call System.loadLibrary.
            installProtectedSo(base, g);

            // E8: silence logcat only after guard decisions are made (which may log).
            if (flag(g, "guard.logSuppression")) nativeSuppressLogs();

            String originalAppClass = g.getProperty("cyberarmor.originalApplication", "");
            if (originalAppClass != null && !originalAppClass.isEmpty()) {
                // Create + attach the real Application now, but defer the ActivityThread swap to
                // onCreate(): makeApplication() sets mApplication = this stub AFTER attachBaseContext
                // returns, so swapping here would be overwritten.
                realApp = createRealApp(base, originalAppClass);
            }
        } catch (Throwable t) {
            throw new RuntimeException("CyberArmor bootstrap failed", t);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        // Swap the stub for the real Application now that makeApplication() has finalized its
        // references — so getApplication()/getApplicationContext() return the real app (frameworks
        // like Hilt assert on this), then run the app's own onCreate.
        if (realApp != null) swapInRealApp(realApp);
        Application effective = (realApp != null) ? realApp : this;
        if (screenCapturePrevention || antiHijacking) applyWindowGuards(effective);
        if (realApp != null) realApp.onCreate();
    }

    // ---- guards (RASP) ------------------------------------------------------

    private void runGuards(Context ctx, Properties g) {
        // Detect a pre-attached debugger FIRST, while TracerPid is still clean — installing the
        // anti-ptrace watcher below sets TracerPid to our own child.
        if (flag(g, "guard.debuggingDetection") && nativeAntiDebug()) tamper("debugger"); // E1
        if (flag(g, "guard.antiPtrace")) nativeInstallAntiPtrace();          // B3
        if (flag(g, "guard.antiReverseTools") && nativeIsReverseToolPresent()) tamper("reverse-tool"); // B4
        if (flag(g, "guard.rootDetection") && nativeIsRooted()) tamper("root");          // E2
        if (flag(g, "guard.emulatorDetection") && nativeIsEmulator()) tamper("emulator"); // E3
        if (flag(g, "guard.doubleOpenDetection") && isDoubleOpen(ctx)) tamper("double-open"); // E4
        if (flag(g, "guard.accessibilityDetection")) detectAccessibility(ctx);           // E5
        if (flag(g, "guard.signatureVerification")) verifySignature(ctx, g.getProperty("guard.certSha256", "")); // C2/C1
    }

    // E4: dual-instance / app-clone containers run the app from a foreign data or apk path.
    private boolean isDoubleOpen(Context ctx) {
        try {
            String pkg = ctx.getPackageName();
            String dataDir = ctx.getApplicationInfo().dataDir;
            String sourceDir = ctx.getApplicationInfo().sourceDir;
            // Legitimate: /data/data/<pkg> or /data/user/<n>/<pkg>. Clones inject another pkg.
            if (dataDir != null && !dataDir.contains("/" + pkg)) return true;
            if (sourceDir != null && sourceDir.contains("/data/data/") && !sourceDir.contains(pkg)) return true;
        } catch (Throwable ignored) { }
        return false;
    }

    // E5: report enabled accessibility services (automation vector). Detection + log; a strict
    // deployment can escalate to tamper() via an allowlist policy.
    private void detectAccessibility(Context ctx) {
        try {
            String enabled = Settings.Secure.getString(
                    ctx.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (!TextUtils.isEmpty(enabled)) {
                android.util.Log.w("CyberArmor", "accessibility services active: " + enabled);
            }
        } catch (Throwable ignored) { }
    }

    // C2/C1: compare the runtime signing cert SHA-256 to the one baked in at pack time.
    private void verifySignature(Context ctx, String expectedHex) {
        if (expectedHex == null || expectedHex.isEmpty()) return;
        try {
            PackageManager pm = ctx.getPackageManager();
            String pkg = ctx.getPackageName();
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo.getApkContentsSigners();
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                sigs = pi.signatures;
            }
            for (Signature s : sigs) {
                if (sha256Hex(s.toByteArray()).equalsIgnoreCase(expectedHex)) return;
            }
        } catch (Throwable t) {
            tamper("signature-error");
        }
        tamper("signature-mismatch");
    }

    // C3: the decrypted-code payload must match its baked-in hash.
    private void verifyIntegrity(byte[] payload, String expectedHex) {
        if (expectedHex == null || expectedHex.isEmpty()) return;
        if (!sha256Hex(payload).equalsIgnoreCase(expectedHex)) tamper("payload-integrity");
    }

    private void tamper(String reason) {
        // Fail closed: never let original code run in a compromised environment.
        android.util.Log.w("CyberArmor", "guard triggered: " + reason);
        android.os.Process.killProcess(android.os.Process.myPid());
        System.exit(1);
    }

    // E7 screen-capture prevention (FLAG_SECURE) + E6 anti-hijacking (reject obscured touches,
    // which is how tapjacking/overlay attacks work), applied to every activity window.
    private void applyWindowGuards(Application app) {
        final boolean secure = screenCapturePrevention;
        final boolean hijack = antiHijacking;
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            @Override public void onActivityCreated(Activity a, Bundle b) {
                if (secure) {
                    a.getWindow().setFlags(
                            WindowManager.LayoutParams.FLAG_SECURE,
                            WindowManager.LayoutParams.FLAG_SECURE);
                }
                if (hijack) {
                    a.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
                }
            }
            @Override public void onActivityStarted(Activity a) {}
            @Override public void onActivityResumed(Activity a) {}
            @Override public void onActivityPaused(Activity a) {}
            @Override public void onActivityStopped(Activity a) {}
            @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
            @Override public void onActivityDestroyed(Activity a) {}
        });
    }

    // D1: decrypt each protected asset (assets/cyberarmor/enc/<name>) and hand the plaintext to
    // the native AssetManager hook so app calls to open(<name>) transparently get plaintext.
    private void installProtectedAssets(Context ctx, Properties g) {
        String list = g.getProperty("guard.protectedAssets", "");
        if (list.isEmpty() || sAssetKey == null) return;
        boolean any = false;
        for (String name : list.split(",")) {
            if (name.isEmpty()) continue;
            try {
                byte[] enc = readAsset(ctx, "cyberarmor/enc/" + name);
                byte[] plain = aesGcmDecrypt(sAssetKey, enc);
                nativeRegisterProtectedAsset(name, plain);
                any = true;
            } catch (Throwable t) {
                android.util.Log.w("CyberArmor", "protected asset failed: " + name);
            }
        }
        if (any) nativeInstallAssetHook();
    }

    // B1/B2: decrypt the app's own native libs (cert-bound key) and install the loader hook so
    // System.loadLibrary transparently loads them from memory. Reads the on-disk ciphertext from
    // the APK's own lib/<primary-abi>/ entries.
    private void installProtectedSo(Context ctx, Properties g) {
        String list = g.getProperty("guard.protectedSo", "");
        if (list.isEmpty() || sDek == null) return;
        try {
            byte[] soKey = deriveKey(sDek, "cyberarmor-so", getRuntimeCertSha256(ctx));
            String[] abis = Build.SUPPORTED_ABIS;
            String abi = (abis != null && abis.length > 0) ? abis[0] : "arm64-v8a";
            java.util.zip.ZipFile zip = new java.util.zip.ZipFile(ctx.getApplicationInfo().sourceDir);
            try {
                boolean any = false;
                for (String name : list.split(",")) {
                    if (name.isEmpty()) continue;
                    java.util.zip.ZipEntry e = zip.getEntry("lib/" + abi + "/" + name);
                    if (e == null) continue;
                    byte[] enc = readStream(zip.getInputStream(e));
                    nativeRegisterProtectedSo(name, aesGcmDecrypt(soKey, enc));
                    any = true;
                }
                if (any) nativeInstallSoHook();
            } finally {
                zip.close();
            }
        } catch (Throwable t) {
            android.util.Log.w("CyberArmor", "SO protection init failed");
        }
    }

    private static String getRuntimeCertSha256(Context ctx) {
        try {
            PackageManager pm = ctx.getPackageManager();
            String pkg = ctx.getPackageName();
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo.getApkContentsSigners();
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                sigs = pi.signatures;
            }
            if (sigs != null && sigs.length > 0) return sha256Hex(sigs[0].toByteArray());
        } catch (Throwable ignored) { }
        return "";
    }

    /** D2: per-app local-storage key derived from the (native-unwrapped) DEX key. Null until boot. */
    static byte[] storageKey() {
        byte[] dek = sDek;
        if (dek == null) return null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(dek);
            md.update("cyberarmor-storage".getBytes("US-ASCII"));
            return md.digest();
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] deriveKey(byte[] dek, String label, String certSha) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(dek);
        md.update(label.getBytes("US-ASCII"));
        md.update(certSha.getBytes("US-ASCII"));
        return md.digest();
    }

    private static byte[] readStream(InputStream in) throws Exception {
        try (InputStream s = in) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = s.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    // ---- decryption (mirror of packer-core DexPayload / AesGcm) --------------

    private static List<byte[]> decryptPayload(byte[] payload) throws Exception {
        DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(payload));
        byte[] magic = new byte[4]; in.readFully(magic);            // "CAP1"
        byte[] wrappedDek = new byte[in.readInt()]; in.readFully(wrappedDek);
        byte[] body = new byte[in.readInt()]; in.readFully(body);

        // The KEK stays inside the native shell (baked per build); it unwraps the DEK for us.
        byte[] dek = nativeUnwrapDek(wrappedDek);
        if (dek == null) throw new IllegalStateException("DEK unwrap failed");
        sDek = dek;
        // D1: derive the asset key the packer used = SHA-256(DEK || "cyberarmor-assets").
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(dek);
        md.update("cyberarmor-assets".getBytes("US-ASCII"));
        sAssetKey = md.digest();

        byte[] container = inflate(aesGcmDecrypt(dek, body));

        DataInputStream c = new DataInputStream(new java.io.ByteArrayInputStream(container));
        byte[] cmagic = new byte[4]; c.readFully(cmagic);           // "CADX"
        int count = c.readInt();
        List<byte[]> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] dex = new byte[c.readInt()]; c.readFully(dex);
            out.add(dex);
        }
        return out;
    }

    private static byte[] inflate(byte[] data) throws Exception {
        java.util.zip.Inflater inf = new java.util.zip.Inflater();
        inf.setInput(data);
        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length * 2);
        byte[] buf = new byte[65536];
        while (!inf.finished()) {
            int n = inf.inflate(buf);
            if (n == 0 && inf.needsInput()) break;
            out.write(buf, 0, n);
        }
        inf.end();
        return out.toByteArray();
    }

    private static byte[] aesGcmDecrypt(byte[] key, byte[] ivAndCt) throws Exception {
        byte[] iv = new byte[12];
        System.arraycopy(ivAndCt, 0, iv, 0, 12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(ivAndCt, 12, ivAndCt.length - 12);
    }

    // ---- classloader injection ---------------------------------------------

    private static void injectDex(Context ctx, List<byte[]> dexBlobs) throws Exception {
        ByteBuffer[] buffers = new ByteBuffer[dexBlobs.size()];
        for (int i = 0; i < dexBlobs.size(); i++) buffers[i] = ByteBuffer.wrap(dexBlobs.get(i));

        ClassLoader appLoader = ctx.getClassLoader();
        Object appPathList = pathList(appLoader);
        Field elementsField = appPathList.getClass().getDeclaredField("dexElements");
        elementsField.setAccessible(true);
        Object appElements = elementsField.get(appPathList);

        Object newElements;
        try {
            // API 27+: build in-memory dex Elements NOT owned by a separate classloader, so the
            // dex binds only to the app loader on first class load (avoids the ART error
            // "register dex file with multiple class loaders").
            Method make = Class.forName("dalvik.system.DexPathList")
                    .getDeclaredMethod("makeInMemoryDexElements", ByteBuffer[].class, List.class);
            make.setAccessible(true);
            newElements = make.invoke(null, buffers, new ArrayList<java.io.IOException>());
        } catch (NoSuchMethodException e) {
            // Older fallback: splice a helper loader's elements (single-loader restriction is laxer).
            InMemoryDexClassLoader decrypted = new InMemoryDexClassLoader(buffers, appLoader.getParent());
            newElements = dexElements(decrypted);
        }

        elementsField.set(appPathList, concat(appElements, newElements));
    }

    private static Object pathList(ClassLoader loader) throws Exception {
        Field f = Class.forName("dalvik.system.BaseDexClassLoader").getDeclaredField("pathList");
        f.setAccessible(true);
        return f.get(loader);
    }

    private static Object dexElements(ClassLoader loader) throws Exception {
        Object pathList = pathList(loader);
        Field f = pathList.getClass().getDeclaredField("dexElements");
        f.setAccessible(true);
        return f.get(pathList);
    }

    private static Object concat(Object a, Object b) {
        int la = Array.getLength(a), lb = Array.getLength(b);
        Object merged = Array.newInstance(a.getClass().getComponentType(), la + lb);
        System.arraycopy(a, 0, merged, 0, la);
        System.arraycopy(b, 0, merged, la, lb);
        return merged;
    }

    // ---- real Application re-creation via ActivityThread -------------------

    /** Instantiate the app's real Application and attach the base context (no swap yet). */
    private Application createRealApp(Context base, String className) throws Exception {
        Class<?> realClass = base.getClassLoader().loadClass(className);
        Application app = (Application) realClass.newInstance();
        Method attach = Application.class.getDeclaredMethod("attach", Context.class);
        attach.setAccessible(true);
        attach.invoke(app, base);
        return app;
    }

    /** Point every ActivityThread/LoadedApk reference at the real app so getApplication() resolves. */
    @SuppressWarnings("unchecked")
    private void swapInRealApp(Application app) {
        try {
            Object activityThread = currentActivityThread();
            Object loadedApk = field(field(activityThread, "mBoundApplication"), "info");
            setField(loadedApk, "mApplication", app);
            setField(activityThread, "mInitialApplication", app);

            // Activities resolve getApplication() from the LoadedApk cached in mPackages /
            // mResourcePackages — patch every cached instance for this package.
            for (String mapField : new String[] {"mPackages", "mResourcePackages"}) {
                try {
                    Map<?, ?> pkgs = (Map<?, ?>) field(activityThread, mapField);
                    for (Object ref : pkgs.values()) {
                        Object apk = (ref instanceof java.lang.ref.Reference)
                                ? ((java.lang.ref.Reference<?>) ref).get() : ref;
                        if (apk == null) continue;
                        Object current = field(apk, "mApplication");
                        if (current == this || current == null) setField(apk, "mApplication", app);
                    }
                } catch (Throwable ignored) { }
            }

            List<Application> all = (List<Application>) field(activityThread, "mAllApplications");
            all.remove(this);
            all.add(app);
        } catch (Throwable t) {
            throw new RuntimeException("CyberArmor app swap failed", t);
        }
    }

    private static Object currentActivityThread() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Method m = at.getMethod("currentActivityThread");
        return m.invoke(null);
    }

    private static Object field(Object obj, String name) throws Exception {
        Field f = findField(obj.getClass(), name);
        f.setAccessible(true);
        return f.get(obj);
    }

    private static void setField(Object obj, String name, Object value) throws Exception {
        Field f = findField(obj.getClass(), name);
        f.setAccessible(true);
        f.set(obj, value);
    }

    private static Field findField(Class<?> cls, String name) throws NoSuchFieldException {
        for (Class<?> c = cls; c != null; c = c.getSuperclass()) {
            try { return c.getDeclaredField(name); } catch (NoSuchFieldException ignored) { }
        }
        throw new NoSuchFieldException(name);
    }

    // ---- helpers ------------------------------------------------------------

    private static boolean flag(Properties p, String key) {
        return "true".equalsIgnoreCase(p.getProperty(key, "false"));
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte x : d) sb.append(Character.forDigit((x >> 4) & 0xF, 16))
                               .append(Character.forDigit(x & 0xF, 16));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static Properties readProperties(Context ctx, String name) throws Exception {
        Properties p = new Properties();
        try (InputStream in = ctx.getAssets().open(name)) { p.load(in); }
        return p;
    }

    private static byte[] readAsset(Context ctx, String name) throws Exception {
        AssetManager am = ctx.getAssets();
        try (InputStream in = am.open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }
}
