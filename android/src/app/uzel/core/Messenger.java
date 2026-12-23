package app.uzel.core;

import static app.uzel.core.Crypto.*;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Everything the app knows: keys, contacts, chats and the outbox. All of it stays
 * on this device; servers only ever see sealed envelopes.
 * All public methods are synchronized.
 */
public final class Messenger {
    public interface Storage {
        byte[] load();
        void save(byte[] state);
        void putFile(String id, byte[] data);
        byte[] getFile(String id);
        void deleteFile(String id);
    }

    public interface Listener {
        void changed();
        void incoming(String chat, String title, String preview);
        void outboxReady();
    }

    public static final int INLINE_LIMIT = 4 << 20;
    private static final int CHUNK = 32 * 1024;
    private static final int POW_BITS = 16;
    private static final int[] BUCKETS = {512, 1024, 4096, 16384, 65536, 92000};

    private final Storage storage;
    private final JSONObject st;
    private volatile Listener listener;

    public Messenger(Storage storage) {
        this.storage = storage;
        try {
            byte[] raw = storage.load();
            if (raw != null) {
                st = new JSONObject(new String(raw, UTF8));
            } else {
                st = new JSONObject().put("name", "").put("ed", b64(random(32))).put("x", b64(random(32)))
                        .put("homes", new JSONArray()).put("known", new JSONArray())
                        .put("contacts", new JSONObject()).put("chats", new JSONObject())
                        .put("outbox", new JSONArray()).put("partial", new JSONObject());
                save();
            }
        } catch (JSONException e) {
            throw new IllegalStateException("damaged state", e);
        }
    }

    public void setListener(Listener l) { listener = l; }

    private void save() { storage.save(utf(st.toString())); }

    private void changed() {
        save();
        if (listener != null) listener.changed();
    }

    // ---------- identity and contacts ----------

    private byte[] edSeed() throws JSONException { return unb64(st.getString("ed")); }
    private byte[] xPriv() throws JSONException { return unb64(st.getString("x")); }

    public synchronized String myId() {
        try { return hex(edPublic(edSeed())); } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    public synchronized String myName() { return st.optString("name"); }

    public synchronized void setName(String name) {
        try { st.put("name", clip(name, 64)); } catch (JSONException e) { throw new IllegalStateException(e); }
        changed();
    }

    static boolean validAddr(String a) {
        if (a == null || !a.matches("(\\[[0-9a-fA-F:.]{2,45}\\]|[A-Za-z0-9.-]{1,200}):[0-9]{1,5}")) return false;
        int port = Integer.parseInt(a.substring(a.lastIndexOf(':') + 1));
        return port >= 1 && port <= 65535;
    }

    private static JSONArray cleanHomes(JSONArray h) throws JSONException {
        JSONArray out = new JSONArray();
        for (int i = 0; h != null && i < h.length() && out.length() < 3; i++) {
            JSONObject s = h.optJSONObject(i);
            if (s != null && validAddr(s.optString("a")) && s.optString("fp").matches("[0-9a-f]{64}"))
                out.put(new JSONObject().put("a", s.getString("a")).put("fp", s.getString("fp")));
        }
        return out;
    }

    private static String clip(String s, int n) { return s.length() > n ? s.substring(0, n) : s; }

    private static byte[] cardMessage(String id, String k) { return utf("uzel-card-v1" + id + k); }

    private JSONObject myCard() throws JSONException {
        String k = b64(xPublic(xPriv()));
        JSONArray h = new JSONArray();
        JSONArray homes = st.getJSONArray("homes");
        for (int i = 0; i < homes.length() && i < 3; i++) {
            JSONObject s = homes.getJSONObject(i);
            h.put(new JSONObject().put("a", s.getString("a")).put("fp", s.getString("fp")));
        }
        return new JSONObject().put("n", myName()).put("i", myId()).put("k", k)
                .put("s", b64(sign(edSeed(), cardMessage(myId(), k)))).put("h", h);
    }

    /** The text the user hands to a friend (in person, QR, another chat). */
    public synchronized String myCode() {
        try { return "uzel:" + b64(utf(myCard().toString())); } catch (JSONException e) { throw new IllegalStateException(e); }
    }

    private static boolean validCard(JSONObject c) {
        try {
            String id = c.getString("i"), k = c.getString("k");
            return id.matches("[0-9a-f]{64}") && unb64(k).length == 32
                    && verify(unhex(id), cardMessage(id, k), unb64(c.getString("s")));
        } catch (Exception e) {
            return false;
        }
    }

    /** Returns the contact id. Throws if the code is damaged or forged. */
    public synchronized String addContact(String code) {
        try {
            String t = code.trim();
            if (!t.startsWith("uzel:")) throw new IllegalArgumentException("Это не код контакта");
            JSONObject c = Json.parse(new String(unb64(t.substring(5).replaceAll("\\s", "")), UTF8));
            if (!validCard(c)) throw new IllegalArgumentException("Код повреждён или подделан");
            if (c.getString("i").equals(myId())) throw new IllegalArgumentException("Это ваш собственный код");
            JSONObject contact = remember(c, true);
            contact.put("verified", true).put("name", clip(c.optString("n", "Без имени"), 64));
            chat(c.getString("i"), contact.getString("name"));
            changed();
            return c.getString("i");
        } catch (JSONException e) {
            throw new IllegalArgumentException("Код повреждён");
        }
    }

    /** Stores a contact learned from a signed card; never replaces a known key. */
    private JSONObject remember(JSONObject card, boolean fromOwner) throws JSONException {
        JSONObject contacts = st.getJSONObject("contacts");
        String id = card.getString("i");
        JSONObject c = contacts.optJSONObject(id);
        if (c == null) {
            card = new JSONObject(card.toString()).put("h", cleanHomes(card.optJSONArray("h")));
            c = new JSONObject().put("card", card).put("name", clip(card.optString("n", "Без имени"), 64))
                    .put("verified", false).put("sessions", new JSONObject()).put("seen", new JSONArray());
            contacts.put(id, c);
        } else if (card.getString("k").equals(c.getJSONObject("card").getString("k")) && card.has("h") && fromOwner) {
            // Home servers are unsigned: accept them only from the contact itself, never from third parties.
            c.getJSONObject("card").put("h", cleanHomes(card.optJSONArray("h")));
        }
        return c;
    }

    /** Number both sides can read aloud to confirm there is nobody in between. */
    public synchronized String safetyCode(String contactId) {
        try {
            String mine = myId() + b64(xPublic(xPriv()));
            String theirs = contactId + st.getJSONObject("contacts").getJSONObject(contactId).getJSONObject("card").getString("k");
            byte[] h = mine.compareTo(theirs) < 0 ? sha256(utf(mine + theirs)) : sha256(utf(theirs + mine));
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 30; i += 3) {
                long v = ((h[i] & 0xffL) << 16) | ((h[i + 1] & 0xffL) << 8) | (h[i + 2] & 0xffL);
                b.append(String.format("%05d ", v % 100000));
            }
            return b.toString().trim();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- servers ----------

    public synchronized List<JSONObject> servers(String list) {
        List<JSONObject> out = new ArrayList<JSONObject>();
        JSONArray a = st.optJSONArray(list);
        for (int i = 0; a != null && i < a.length(); i++) out.add(a.optJSONObject(i));
        return out;
    }

    /** Accepts uzel://pair?a=..&fp=..&t=.. (owner) or host:port#fingerprint. */
    public synchronized void addServer(String link) {
        String a = null, fp = null, token = null;
        String t = link.trim();
        if (t.startsWith("uzel://pair?")) {
            for (String kv : t.substring(12).split("&")) {
                if (kv.startsWith("a=")) a = kv.substring(2);
                if (kv.startsWith("fp=")) fp = kv.substring(3);
                if (kv.startsWith("t=")) token = kv.substring(2);
            }
        } else if (t.indexOf('#') > 0) {
            a = t.substring(0, t.indexOf('#'));
            fp = t.substring(t.indexOf('#') + 1);
        }
        if (!validAddr(a) || fp == null || !fp.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Неверная ссылка сервера");
        try {
            JSONArray old = st.getJSONArray("homes"), next = new JSONArray();
            next.put(new JSONObject().put("a", a).put("fp", fp).putOpt("t", token));
            for (int i = 0; i < old.length() && next.length() < 5; i++)
                if (!old.getJSONObject(i).getString("fp").equals(fp)) next.put(old.getJSONObject(i));
            st.put("homes", next);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        changed();
    }

    public synchronized void removeServer(String fp) {
        try {
            for (String list : new String[] {"homes", "known"}) {
                JSONArray old = st.getJSONArray(list), next = new JSONArray();
                for (int i = 0; i < old.length(); i++)
                    if (!old.getJSONObject(i).getString("fp").equals(fp)) next.put(old.getJSONObject(i));
                st.put(list, next);
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        changed();
    }

    /** Remembers a server found on the LAN or reported by another server. */
    public synchronized void learnServer(String a, String fp) {
        if (!validAddr(a) || !fp.matches("[0-9a-f]{64}")) return;
        try {
            JSONArray known = st.getJSONArray("known");
            for (int i = 0; i < known.length(); i++) {
                JSONObject s = known.getJSONObject(i);
                if (s.getString("fp").equals(fp)) {
                    if (!s.getString("a").equals(a)) {
                        s.put("a", a);
                        save();
                    }
                    return;
                }
            }
            JSONArray next = new JSONArray().put(new JSONObject().put("a", a).put("fp", fp));
            for (int i = 0; i < known.length() && next.length() < 40; i++) next.put(known.get(i));
            st.put("known", next);
            save();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- chats ----------

    private JSONObject chat(String id, String title) throws JSONException {
        JSONObject chats = st.getJSONObject("chats");
        JSONObject c = chats.optJSONObject(id);
        if (c == null) {
            c = new JSONObject().put("title", title).put("msgs", new JSONArray()).put("unread", 0).put("last", now());
            chats.put(id, c);
        }
        return c;
    }

    private static long now() { return System.currentTimeMillis(); }

    /** Chats as copies, newest first: {id,title,unread,last,preview}. */
    public synchronized List<JSONObject> chats() {
        List<JSONObject> out = new ArrayList<JSONObject>();
        try {
            JSONObject chats = st.getJSONObject("chats");
            for (Iterator<?> it = chats.keys(); it.hasNext(); ) {
                String id = (String) it.next();
                JSONObject c = chats.getJSONObject(id);
                JSONArray m = c.getJSONArray("msgs");
                String preview = m.length() == 0 ? "" : preview(m.getJSONObject(m.length() - 1));
                out.add(new JSONObject().put("id", id).put("title", c.getString("title"))
                        .put("unread", c.getInt("unread")).put("last", c.getLong("last")).put("preview", preview));
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        java.util.Collections.sort(out, new java.util.Comparator<JSONObject>() {
            public int compare(JSONObject a, JSONObject b) {
                return Long.valueOf(b.optLong("last")).compareTo(a.optLong("last"));
            }
        });
        return out;
    }

    private static String preview(JSONObject m) {
        JSONObject f = m.optJSONObject("file");
        return f != null ? "📎 " + f.optString("name") : m.optString("body");
    }

    /** A copy of one chat, or null. */
    public synchronized JSONObject chatCopy(String id) {
        try {
            JSONObject c = st.getJSONObject("chats").optJSONObject(id);
            return c == null ? null : new JSONObject(c.toString());
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized boolean isVerified(String contactId) {
        JSONObject c = st.optJSONObject("contacts").optJSONObject(contactId);
        return c != null && c.optBoolean("verified");
    }

    public synchronized String contactName(String id) {
        if (id.equals(myId())) return "Вы";
        JSONObject c = st.optJSONObject("contacts").optJSONObject(id);
        return c == null ? id.substring(0, 8) : c.optString("name");
    }

    public synchronized List<String> contactIds() {
        List<String> out = new ArrayList<String>();
        for (Iterator<?> it = st.optJSONObject("contacts").keys(); it.hasNext(); ) out.add((String) it.next());
        return out;
    }

    public synchronized void markRead(String id) {
        JSONObject c = st.optJSONObject("chats").optJSONObject(id);
        if (c != null && c.optInt("unread") > 0) {
            try { c.put("unread", 0); } catch (JSONException e) { throw new IllegalStateException(e); }
            changed();
        }
    }

    public synchronized String createGroup(String name, List<String> members) {
        try {
            String id = "g:" + myId() + "." + hex(random(8));
            JSONArray cards = new JSONArray().put(myCard());
            for (String m : members) cards.put(st.getJSONObject("contacts").getJSONObject(m).getJSONObject("card"));
            if (cards.length() > 50) throw new IllegalArgumentException("В группе не больше 50 человек");
            chat(id, clip(name, 64)).put("members", cards);
            send(id, new JSONObject().put("t", "group"), null);
            changed();
            return id;
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- sending ----------

    public synchronized void sendText(String chatId, String text, String replyTo) {
        try {
            JSONObject p = new JSONObject().put("t", "text").put("body", clip(text, 8000)).putOpt("reply", replyTo);
            String mid = hex(random(16));
            p.put("mid", mid);
            append(chatId, record(mid, myId(), p));
            send(chatId, p, mid);
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Small files travel inside the chat and need no premium. */
    public synchronized void sendFile(String chatId, String name, byte[] data) {
        if (data.length > INLINE_LIMIT) throw new IllegalArgumentException("Файл больше 4 МБ: нужен свой сервер (премиум)");
        try {
            String mid = hex(random(16)), fid = hex(random(16));
            storage.putFile(fid, data);
            JSONObject file = new JSONObject().put("name", clip(name, 128)).put("size", data.length).put("fid", fid);
            append(chatId, record(mid, myId(), new JSONObject()).put("file", file));
            int total = Math.max(1, (data.length + CHUNK - 1) / CHUNK);
            for (int i = 0; i < total; i++) {
                byte[] part = new byte[Math.min(CHUNK, data.length - i * CHUNK)];
                System.arraycopy(data, i * CHUNK, part, 0, part.length);
                JSONObject p = new JSONObject().put("t", "chunk").put("mid", mid).put("fid", fid)
                        .put("name", file.getString("name")).put("idx", i).put("total", total).put("data", b64(part));
                send(chatId, p, i == total - 1 ? mid : null);
            }
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A large file already uploaded, encrypted, to the sender's own server. */
    public synchronized void sendBlob(String chatId, String name, long size, JSONObject blob) {
        try {
            String mid = hex(random(16));
            JSONObject file = new JSONObject().put("name", clip(name, 128)).put("size", size).put("blob", blob);
            append(chatId, record(mid, myId(), new JSONObject()).put("file", file));
            send(chatId, new JSONObject().put("t", "blob").put("mid", mid).put("file", file), mid);
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized byte[] fileData(String fid) { return storage.getFile(fid); }

    public synchronized void edit(String chatId, String mid, String text) {
        try {
            JSONObject m = find(chatId, mid);
            if (m == null || !m.getString("from").equals(myId())) return;
            m.put("body", clip(text, 8000)).put("edited", true);
            send(chatId, new JSONObject().put("t", "edit").put("mid", mid).put("body", m.getString("body")), null);
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized void delete(String chatId, String mid, boolean everyone) {
        try {
            JSONObject m = find(chatId, mid);
            if (m == null) return;
            if (everyone && m.getString("from").equals(myId()))
                send(chatId, new JSONObject().put("t", "del").put("mid", mid), null);
            remove(chatId, mid);
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private JSONObject record(String mid, String from, JSONObject p) throws JSONException {
        return new JSONObject().put("mid", mid).put("from", from).put("ts", now())
                .put("body", p.optString("body")).putOpt("reply", p.opt("reply")).put("status", 0);
    }

    private void append(String chatId, JSONObject m) throws JSONException {
        JSONObject c = st.getJSONObject("chats").getJSONObject(chatId);
        c.getJSONArray("msgs").put(m);
        c.put("last", m.getLong("ts"));
    }

    private JSONObject find(String chatId, String mid) throws JSONException {
        JSONObject c = st.getJSONObject("chats").optJSONObject(chatId);
        if (c == null) return null;
        JSONArray a = c.getJSONArray("msgs");
        for (int i = a.length() - 1; i >= 0; i--)
            if (a.getJSONObject(i).getString("mid").equals(mid)) return a.getJSONObject(i);
        return null;
    }

    private void remove(String chatId, String mid) throws JSONException {
        JSONObject c = st.getJSONObject("chats").getJSONObject(chatId);
        JSONArray a = c.getJSONArray("msgs"), next = new JSONArray();
        for (int i = 0; i < a.length(); i++) {
            JSONObject m = a.getJSONObject(i);
            if (!m.getString("mid").equals(mid)) {
                next.put(m);
            } else if (m.has("file") && m.getJSONObject("file").has("fid")) {
                storage.deleteFile(m.getJSONObject("file").getString("fid"));
            }
        }
        c.put("msgs", next);
    }

    /** Encrypts a payload separately for every recipient of the chat and queues it. */
    private void send(String chatId, JSONObject payload, String trackMid) throws JSONException {
        List<String> to = new ArrayList<String>();
        if (chatId.startsWith("g:")) {
            JSONObject c = st.getJSONObject("chats").getJSONObject(chatId);
            JSONArray members = c.getJSONArray("members");
            payload.put("g", new JSONObject().put("id", chatId).put("name", c.getString("title")).put("members", members));
            for (int i = 0; i < members.length(); i++) {
                JSONObject card = members.getJSONObject(i);
                if (!card.getString("i").equals(myId())) {
                    remember(card, false);
                    to.add(card.getString("i"));
                }
            }
        } else {
            to.add(chatId);
        }
        for (String id : to) queue(id, payload, trackMid, chatId);
        if (listener != null) listener.outboxReady();
    }

    private void queue(String to, JSONObject payload, String trackMid, String chatId) throws JSONException {
        JSONObject c = st.getJSONObject("contacts").getJSONObject(to);
        JSONObject card = c.getJSONObject("card");
        byte[] theirK = unb64(card.getString("k"));
        JSONObject sessions = c.getJSONObject("sessions");
        String sid = c.optString("active", "");
        if (!sessions.has(sid)) {
            byte[] e = random(32);
            sid = hex(xPublic(e));
            byte[] shared = sharedSecret(dh(xPriv(), theirK), dh(e, theirK), myId(), to);
            sessions.put(sid, Ratchet.initiator(shared, theirK).put("confirmed", false));
            c.put("active", sid);
        }
        JSONObject me = myCard();
        payload.put("card", me);
        JSONObject h = Ratchet.encrypt(sessions.getJSONObject(sid), context(myId(), to, sid), utf(payload.toString()));
        JSONObject inner = new JSONObject().put("i", myId()).put("k", me.getString("k")).put("s", me.getString("s"))
                .put("sid", sid).put("m", h);
        st.getJSONArray("outbox").put(new JSONObject().put("env", seal(to, theirK, utf(inner.toString())))
                .putOpt("mid", trackMid).put("chat", chatId).putOpt("h", c.optBoolean("verified") ? card.optJSONArray("h") : null));
    }

    private static byte[] sharedSecret(byte[] identityDh, byte[] ephemeralDh, String initiator, String responder) {
        return hkdf(cat(identityDh, ephemeralDh), new byte[32], "uzel-x3dh|" + initiator + "|" + responder, 32);
    }

    private static byte[] context(String from, String to, String sid) {
        return utf("uzel-r1|" + from + "|" + to + "|" + sid);
    }

    /** Hides the sender and the exact length from servers. */
    private static JSONObject seal(String to, byte[] theirK, byte[] inner) throws JSONException {
        int need = inner.length + 4, size = -1;
        for (int b : BUCKETS) if (need <= b) { size = b; break; }
        if (size < 0) throw new IllegalArgumentException("Сообщение слишком большое");
        byte[] plain = new byte[size];
        java.nio.ByteBuffer.wrap(plain).putInt(inner.length).put(inner);
        byte[] e = random(32), ePub = xPublic(e);
        byte[] key = hkdf(dh(e, theirK), cat(ePub, theirK), "uzel-seal", 32);
        byte[] data = cat(new byte[] {1}, ePub, aead(true, key, 0, cat(ePub, unhex(to)), plain));
        long ts = now() / 1000;
        byte[] id = envelopeId(to, data, ts);
        long pow = 0;
        while (zeroBits(sha256(id, long8(pow))) < POW_BITS) pow++;
        return new JSONObject().put("to", to).put("data", b64(data)).put("ts", ts).put("pow", pow);
    }

    private static byte[] long8(long v) { return java.nio.ByteBuffer.allocate(8).putLong(v).array(); }

    private static byte[] envelopeId(String to, byte[] data, long ts) { return sha256(unhex(to), data, long8(ts)); }

    public static String envelopeId(JSONObject env) throws JSONException {
        return hex(envelopeId(env.getString("to"), unb64(env.getString("data")), env.getLong("ts")));
    }

    private static int zeroBits(byte[] h) {
        int n = 0;
        for (byte b : h) {
            if (b == 0) { n += 8; continue; }
            return n + Integer.numberOfLeadingZeros(b & 0xff) - 24;
        }
        return n;
    }

    // ---------- outbox ----------

    public synchronized List<JSONObject> outbox() {
        List<JSONObject> out = new ArrayList<JSONObject>();
        JSONArray a = st.optJSONArray("outbox");
        for (int i = 0; i < a.length(); i++) out.add(a.optJSONObject(i));
        return out;
    }

    /** A server accepted the envelope. */
    public synchronized void sent(String envId) {
        try {
            JSONArray a = st.getJSONArray("outbox"), next = new JSONArray();
            JSONObject done = null;
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.getJSONObject(i);
                if (done == null && envelopeId(o.getJSONObject("env")).equals(envId)) done = o;
                else next.put(o);
            }
            if (done == null) return;
            st.put("outbox", next);
            if (done.has("mid")) {
                JSONObject m = find(done.getString("chat"), done.getString("mid"));
                if (m != null && m.getInt("status") == 0) m.put("status", 1);
            }
            changed();
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- receiving ----------

    public synchronized String authSignature(String nonce, String serverFp) {
        try { return b64(sign(edSeed(), utf("uzel-auth-v1" + nonce + serverFp))); }
        catch (JSONException e) { throw new IllegalStateException(e); }
    }

    /**
     * Processes one envelope and persists the result. Returns the signature that
     * lets servers delete it. Bad envelopes are acknowledged too, then ignored.
     */
    public synchronized JSONObject receive(JSONObject env) throws JSONException {
        String id = envelopeId(env);
        if (!env.getString("to").equals(myId())) return null;
        String[] notify = null;
        try {
            notify = open(env);
        } catch (Exception | StackOverflowError | OutOfMemoryError e) {
            // Forged, replayed or damaged: acknowledged and dropped so it is never redelivered.
        }
        changed();
        if (notify != null && listener != null) listener.incoming(notify[0], notify[1], notify[2]);
        return new JSONObject().put("t", "ack").put("id", id).put("sig", b64(sign(edSeed(), utf("uzel-ack-v1" + id))));
    }

    private String[] open(JSONObject env) throws JSONException {
        byte[] data = unb64(env.getString("data"));
        if (data.length < 49 || data[0] != 1) return null;
        byte[] ePub = java.util.Arrays.copyOfRange(data, 1, 33);
        byte[] myK = xPublic(xPriv());
        byte[] key = hkdf(dh(xPriv(), ePub), cat(ePub, myK), "uzel-seal", 32);
        byte[] plain = aead(false, key, 0, cat(ePub, unhex(myId())), java.util.Arrays.copyOfRange(data, 33, data.length));
        int len = java.nio.ByteBuffer.wrap(plain).getInt();
        if (len < 0 || len > plain.length - 4) return null;
        JSONObject inner = Json.parse(new String(plain, 4, len, UTF8));
        String from = inner.getString("i"), sid = inner.getString("sid");
        if (!validCard(inner) || from.equals(myId()) || !sid.matches("[0-9a-f]{64}")) return null;

        JSONObject contacts = st.getJSONObject("contacts");
        JSONObject c = contacts.optJSONObject(from);
        // A different key under a known identity is rejected outright.
        if (c != null && !c.getJSONObject("card").getString("k").equals(inner.getString("k"))) return null;
        JSONObject state = c == null ? null : c.getJSONObject("sessions").optJSONObject(sid);
        boolean fresh = state == null;
        if (fresh) {
            if (c != null && contains(c.getJSONArray("seen"), sid)) return null;
            byte[] theirK = unb64(inner.getString("k"));
            byte[] shared = sharedSecret(dh(xPriv(), theirK), dh(xPriv(), unhex(sid)), from, myId());
            state = Ratchet.responder(shared, xPriv());
        }
        Ratchet.Result r = Ratchet.decrypt(state, context(from, myId(), sid), inner.getJSONObject("m"));
        JSONObject p = Json.parse(new String(r.plain, UTF8));

        // Authenticated from here on.
        JSONObject card = p.getJSONObject("card");
        if (!validCard(card) || !card.getString("i").equals(from) || !card.getString("k").equals(inner.getString("k")))
            return null;
        c = remember(card, true);
        JSONObject sessions = c.getJSONObject("sessions");
        sessions.put(sid, r.state.put("confirmed", true));
        if (fresh) c.getJSONArray("seen").put(sid);
        String active = c.optString("active", "");
        JSONObject cur = sessions.optJSONObject(active);
        // If both sides opened a session at once, both settle on the smaller id.
        if (cur == null || cur.optBoolean("confirmed") || sid.compareTo(active) < 0) c.put("active", sid);
        for (Iterator<?> it = sessions.keys(); it.hasNext() && sessions.length() > 6; ) {
            String k = (String) it.next();
            if (!k.equals(sid) && !k.equals(c.optString("active"))) it.remove();
        }
        return apply(from, c, p);
    }

    private static boolean contains(JSONArray a, String s) {
        for (int i = 0; i < a.length(); i++) if (s.equals(a.optString(i))) return true;
        return false;
    }

    private String[] apply(String from, JSONObject contact, JSONObject p) throws JSONException {
        String type = p.getString("t"), chatId = from;
        JSONObject g = p.optJSONObject("g");
        if (g != null) {
            chatId = g.getString("id");
            if (!chatId.matches("g:[0-9a-f]{64}\\.[0-9a-f]{16}")) return null;
            String admin = chatId.substring(2, 66);
            JSONArray members = g.getJSONArray("members");
            if (members.length() > 50) return null;
            boolean hasMe = false, hasSender = false;
            for (int i = 0; i < members.length(); i++) {
                JSONObject m = members.getJSONObject(i);
                if (!validCard(m)) return null;
                hasMe |= m.getString("i").equals(myId());
                hasSender |= m.getString("i").equals(from);
            }
            JSONObject known = st.getJSONObject("chats").optJSONObject(chatId);
            if (known == null) {
                if (!hasMe || !hasSender || !from.equals(admin)) return null;
                chat(chatId, clip(g.getString("name"), 64)).put("members", members);
            } else if (from.equals(admin)) {
                known.put("members", members).put("title", clip(g.getString("name"), 64));
            } else if (!isMember(known, from)) {
                return null;
            }
        } else if (type.equals("group")) {
            return null;
        }
        if (type.equals("group")) return null;

        if (type.equals("rcpt")) {
            String cid = p.getString("chat").startsWith("g:") ? p.getString("chat") : from;
            JSONObject m = find(cid, p.getString("mid"));
            if (m != null && m.getString("from").equals(myId())) m.put("status", 2);
            return null;
        }
        String mid = p.getString("mid");
        if (!mid.matches("[0-9a-f]{32}")) return null;
        chat(chatId, contact.getString("name"));
        mid = from.substring(0, 16) + mid;   // a member cannot squat another member's message id
        JSONObject existing = find(chatId, mid);
        if (type.equals("edit")) {
            if (existing != null && existing.getString("from").equals(from))
                existing.put("body", clip(p.getString("body"), 8000)).put("edited", true);
            return null;
        }
        if (type.equals("del")) {
            if (existing != null && existing.getString("from").equals(from)) remove(chatId, mid);
            return null;
        }
        if (existing != null) return null;

        JSONObject m = record(mid, from, p);
        if (type.equals("chunk")) {
            JSONObject file = assemble(from, p);
            if (file == null) return null;
            m.put("file", file);
        } else if (type.equals("blob")) {
            JSONObject f = p.getJSONObject("file"), b = f.getJSONObject("blob");
            m.put("file", new JSONObject().put("name", clip(f.getString("name"), 128)).put("size", f.getLong("size"))
                    .put("blob", b));
        } else if (!type.equals("text")) {
            return null;
        }
        append(chatId, m);
        JSONObject c = st.getJSONObject("chats").getJSONObject(chatId);
        c.put("unread", c.getInt("unread") + 1);
        queue(from, new JSONObject().put("t", "rcpt").put("mid", mid.substring(16)).put("chat", chatId.startsWith("g:") ? chatId : ""),
                null, chatId);
        if (listener != null) listener.outboxReady();
        return new String[] {chatId, c.getString("title"), preview(m)};
    }

    private static boolean isMember(JSONObject chat, String id) throws JSONException {
        JSONArray a = chat.getJSONArray("members");
        for (int i = 0; i < a.length(); i++) if (a.getJSONObject(i).getString("i").equals(id)) return true;
        return false;
    }

    /** Collects chunks; returns the file description once all have arrived. */
    private JSONObject assemble(String from, JSONObject p) throws JSONException {
        String fid = p.getString("fid");
        int idx = p.getInt("idx"), total = p.getInt("total");
        if (!fid.matches("[0-9a-f]{32}") || total < 1 || total > INLINE_LIMIT / CHUNK + 1 || idx < 0 || idx >= total)
            return null;
        // Keys are scoped by sender so one contact cannot overwrite another's file.
        String key = hex(java.util.Arrays.copyOf(sha256(utf(from + fid)), 16));
        JSONObject partial = st.getJSONObject("partial");
        JSONObject have = partial.optJSONObject(key);
        if (have == null) {
            if (partial.length() >= 16) {
                String old = (String) partial.keys().next();
                for (int i = 0; i <= INLINE_LIMIT / CHUNK; i++) storage.deleteFile(old + "-" + i);
                partial.remove(old);
            }
            have = new JSONObject();
            partial.put(key, have);
        }
        byte[] part = unb64(p.getString("data"));
        if (part.length > CHUNK) return null;
        storage.putFile(key + "-" + idx, part);
        have.put(String.valueOf(idx), true);
        if (have.length() < total) return null;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < total; i++) {
            byte[] b = storage.getFile(key + "-" + i);
            if (b == null) return null;
            out.write(b, 0, b.length);
            storage.deleteFile(key + "-" + i);
        }
        partial.remove(key);
        storage.putFile(key, out.toByteArray());
        return new JSONObject().put("name", clip(p.getString("name"), 128)).put("size", out.size()).put("fid", key);
    }
}
