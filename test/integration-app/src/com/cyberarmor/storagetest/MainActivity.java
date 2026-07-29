package com.cyberarmor.storagetest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

import com.cyberarmor.stub.CyberArmorStorage;

/**
 * Minimal consumer app that exercises the CyberArmorStorage API from real app code — used to
 * prove the production integration end to end: after hardening, this Activity (in the encrypted,
 * injected DEX) must resolve com.cyberarmor.stub.CyberArmorStorage (provided by the shell) and
 * round-trip encrypted data. Look for "APP-CALL readback=SECRET-42 pref=alice" in logcat.
 */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            CyberArmorStorage.writeFile(this, "token.bin", "SECRET-42".getBytes("UTF-8"));
            byte[] r = CyberArmorStorage.readFile(this, "token.bin");
            CyberArmorStorage.prefs(this, "auth").putString("user", "alice").apply();
            String user = CyberArmorStorage.prefs(this, "auth").getString("user", null);
            Log.e("StorageTest", "APP-CALL readback=" + new String(r, "UTF-8") + " pref=" + user);
        } catch (Throwable t) {
            Log.e("StorageTest", "APP-CALL FAILED: " + t);
        }
    }
}
