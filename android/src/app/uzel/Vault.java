package app.uzel;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import app.uzel.core.Crypto;
import app.uzel.core.Messenger;

/**
 * Everything on disk is AES-GCM encrypted under a key that lives in the Android
 * Keystore (hardware-backed where available) and cannot be exported from the phone.
 */
final class Vault implements Messenger.Storage {
    private static final String ALIAS = "uzel-vault-v1";
    private final File dir, files;
    private final SecretKey key;

    Vault(Context c) {
        dir = new File(c.getFilesDir(), "vault");
        files = new File(dir, "f");
        files.mkdirs();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (!ks.containsAlias(ALIAS)) {
                KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256).build());
                g.generateKey();
            }
            key = (SecretKey) ks.getKey(ALIAS, null);
        } catch (Exception e) {
            throw new IllegalStateException("Keystore unavailable", e);
        }
    }

    private void write(File f, byte[] data) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = c.getIV(), ct = c.doFinal(data);
            File tmp = new File(f.getPath() + ".tmp");
            FileOutputStream o = new FileOutputStream(tmp);
            try {
                o.write(iv);
                o.write(ct);
                o.getFD().sync();
            } finally {
                o.close();
            }
            if (!tmp.renameTo(f)) throw new IOException("rename failed");
        } catch (Exception e) {
            throw new IllegalStateException("cannot write vault", e);
        }
    }

    private byte[] read(File f) {
        if (!f.exists()) return null;
        try {
            byte[] all = new byte[(int) f.length()];
            FileInputStream in = new FileInputStream(f);
            try {
                int at = 0;
                for (int n; at < all.length && (n = in.read(all, at, all.length - at)) > 0; ) at += n;
            } finally {
                in.close();
            }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, all, 0, 12));
            return c.doFinal(all, 12, all.length - 12);
        } catch (Exception e) {
            throw new IllegalStateException("vault unreadable (key lost or data damaged)", e);
        }
    }

    public byte[] load() { return read(new File(dir, "state")); }
    public void save(byte[] s) { write(new File(dir, "state"), s); }
    public void putFile(String id, byte[] d) { write(new File(files, id), d); }
    public byte[] getFile(String id) { return id.matches("[0-9a-f-]{1,80}") ? read(new File(files, id)) : null; }
    public void deleteFile(String id) { if (id.matches("[0-9a-f-]{1,80}")) new File(files, id).delete(); }
}
