package app.uzel.core;

import static app.uzel.core.Crypto.*;

import java.util.Iterator;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * Double Ratchet as described by Signal. State lives in a JSONObject so it can be
 * persisted; decrypt works on a copy, so a forged message cannot damage it.
 */
final class Ratchet {
    private static final int MAX_SKIP = 1000;

    static JSONObject initiator(byte[] shared, byte[] remoteRatchet) throws JSONException {
        byte[] priv = random(32);
        byte[] k = hkdf(dh(priv, remoteRatchet), shared, "uzel-ratchet", 64);
        return new JSONObject().put("rk", b64(half(k, 0))).put("cks", b64(half(k, 32)))
                .put("dhs", b64(priv)).put("dhr", b64(remoteRatchet))
                .put("ns", 0).put("nr", 0).put("pn", 0).put("skip", new JSONObject());
    }

    static JSONObject responder(byte[] shared, byte[] ownRatchetPrivate) throws JSONException {
        return new JSONObject().put("rk", b64(shared)).put("dhs", b64(ownRatchetPrivate))
                .put("ns", 0).put("nr", 0).put("pn", 0).put("skip", new JSONObject());
    }

    private static byte[] half(byte[] k, int from) {
        byte[] out = new byte[32];
        System.arraycopy(k, from, out, 0, 32);
        return out;
    }

    /** Advances chain {@code name} and returns the message key. */
    private static byte[] step(JSONObject s, String name) throws JSONException {
        byte[] ck = unb64(s.getString(name));
        byte[] k = hkdf(ck, new byte[32], "uzel-chain", 64);
        s.put(name, b64(half(k, 0)));
        return half(k, 32);
    }

    private static byte[] aad(byte[] context, String dh, long pn, long n) {
        return cat(context, utf("|" + dh + "|" + pn + "|" + n));
    }

    static JSONObject encrypt(JSONObject s, byte[] context, byte[] plain) throws JSONException {
        String dhPub = b64(xPublic(unb64(s.getString("dhs"))));
        long n = s.getLong("ns"), pn = s.getLong("pn");
        byte[] mk = step(s, "cks");
        s.put("ns", n + 1);
        return new JSONObject().put("dh", dhPub).put("pn", pn).put("n", n)
                .put("c", b64(aead(true, mk, 0, aad(context, dhPub, pn, n), plain)));
    }

    /** Returns {plaintext, new state} packed: the caller replaces its state only on success. */
    static Result decrypt(JSONObject state, byte[] context, JSONObject m) throws JSONException {
        JSONObject s = new JSONObject(state.toString());
        String dh = m.getString("dh");
        long n = m.getLong("n"), pn = m.getLong("pn");
        byte[] ad = aad(context, dh, pn, n), ct = unb64(m.getString("c"));
        JSONObject skip = s.getJSONObject("skip");
        String id = dh + ":" + n;
        if (skip.has(id)) {
            byte[] plain = aead(false, unb64(skip.getString(id)), 0, ad, ct);
            skip.remove(id);
            return new Result(plain, s);
        }
        if (!dh.equals(s.optString("dhr"))) {
            if (s.has("ckr")) skipTo(s, pn);
            byte[] remote = unb64(dh);
            byte[] k = hkdf(dh(unb64(s.getString("dhs")), remote), unb64(s.getString("rk")), "uzel-ratchet", 64);
            s.put("rk", b64(half(k, 0))).put("ckr", b64(half(k, 32))).put("dhr", dh);
            byte[] priv = random(32);
            k = hkdf(dh(priv, remote), unb64(s.getString("rk")), "uzel-ratchet", 64);
            s.put("rk", b64(half(k, 0))).put("cks", b64(half(k, 32))).put("dhs", b64(priv));
            s.put("pn", s.getLong("ns")).put("ns", 0).put("nr", 0);
        }
        if (n < s.getLong("nr")) throw new SecurityException("replayed message");
        skipTo(s, n);
        byte[] mk = step(s, "ckr");
        s.put("nr", n + 1);
        return new Result(aead(false, mk, 0, ad, ct), s);
    }

    private static void skipTo(JSONObject s, long until) throws JSONException {
        long nr = s.getLong("nr");
        if (until - nr > MAX_SKIP) throw new SecurityException("too many skipped messages");
        JSONObject skip = s.getJSONObject("skip");
        while (nr < until) {
            skip.put(s.getString("dhr") + ":" + nr, b64(step(s, "ckr")));
            nr++;
        }
        s.put("nr", nr);
        for (Iterator<?> it = skip.keys(); it.hasNext() && skip.length() > MAX_SKIP; ) {
            it.next();
            it.remove();
        }
    }

    static final class Result {
        final byte[] plain;
        final JSONObject state;

        Result(byte[] plain, JSONObject state) {
            this.plain = plain;
            this.state = state;
        }
    }
}
