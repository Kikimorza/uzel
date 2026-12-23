package app.uzel.core;

import java.nio.charset.Charset;
import java.security.SecureRandom;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;

/** Thin wrappers over Bouncy Castle. No primitive is implemented here by hand. */
public final class Crypto {
    public static final Charset UTF8 = Charset.forName("UTF-8");
    private static final SecureRandom RNG = new SecureRandom();

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static String hex(byte[] b) { return Hex.toHexString(b); }
    public static byte[] unhex(String s) { return Hex.decode(s); }
    public static String b64(byte[] b) { return Base64.toBase64String(b); }
    public static byte[] unb64(String s) { return Base64.decode(s); }
    public static byte[] utf(String s) { return s.getBytes(UTF8); }

    public static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, at, p.length);
            at += p.length;
        }
        return out;
    }

    public static byte[] sha256(byte[]... parts) {
        SHA256Digest d = new SHA256Digest();
        for (byte[] p : parts) d.update(p, 0, p.length);
        byte[] out = new byte[32];
        d.doFinal(out, 0);
        return out;
    }

    public static byte[] hkdf(byte[] ikm, byte[] salt, String info, int len) {
        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest());
        g.init(new HKDFParameters(ikm, salt, utf(info)));
        byte[] out = new byte[len];
        g.generateBytes(out, 0, len);
        return out;
    }

    public static byte[] xPublic(byte[] priv) {
        return new X25519PrivateKeyParameters(priv, 0).generatePublicKey().getEncoded();
    }

    public static byte[] dh(byte[] priv, byte[] pub) {
        X25519Agreement a = new X25519Agreement();
        a.init(new X25519PrivateKeyParameters(priv, 0));
        byte[] out = new byte[32];
        a.calculateAgreement(new X25519PublicKeyParameters(pub, 0), out, 0);
        return out;
    }

    public static byte[] edPublic(byte[] seed) {
        return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
    }

    public static byte[] sign(byte[] seed, byte[] msg) {
        Ed25519Signer s = new Ed25519Signer();
        s.init(true, new Ed25519PrivateKeyParameters(seed, 0));
        s.update(msg, 0, msg.length);
        return s.generateSignature();
    }

    public static boolean verify(byte[] pub, byte[] msg, byte[] sig) {
        try {
            Ed25519Signer s = new Ed25519Signer();
            s.init(false, new Ed25519PublicKeyParameters(pub, 0));
            s.update(msg, 0, msg.length);
            return s.verifySignature(sig);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** ChaCha20-Poly1305. The nonce is a counter and must never repeat under one key. */
    public static byte[] aead(boolean encrypt, byte[] key, long counter, byte[] aad, byte[] in) {
        byte[] nonce = new byte[12];
        for (int i = 0; i < 8; i++) nonce[11 - i] = (byte) (counter >>> (8 * i));
        ChaCha20Poly1305 c = new ChaCha20Poly1305();
        c.init(encrypt, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
        byte[] out = new byte[c.getOutputSize(in.length)];
        int n = c.processBytes(in, 0, in.length, out, 0);
        try {
            n += c.doFinal(out, n);
        } catch (org.bouncycastle.crypto.InvalidCipherTextException e) {
            throw new SecurityException("authentication failed");
        }
        if (n == out.length) return out;
        byte[] r = new byte[n];
        System.arraycopy(out, 0, r, 0, n);
        return r;
    }

    private Crypto() {}
}
