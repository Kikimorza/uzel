package app.uzel.core;

import static app.uzel.core.Crypto.*;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Keeps connections to the nearest reachable server and to the user's own servers,
 * delivers the outbox and feeds incoming envelopes to the Messenger.
 */
public final class Net {
    private final Messenger m;
    private final int discoveryPort;
    private final String seedUrl;
    private final ScheduledExecutorService work = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService readers = Executors.newCachedThreadPool();
    private final java.util.concurrent.ConcurrentMap<String, Link> links = new ConcurrentHashMap<String, Link>();
    private final Map<String, Boolean> premium = new ConcurrentHashMap<String, Boolean>();
    private volatile boolean running;
    private long lastDiscovery;

    public Net(Messenger m, int discoveryPort) {
        this(m, discoveryPort, null);
    }

    /** seedUrl: https list of "host:port#fingerprint" lines used only to find the first server. */
    public Net(Messenger m, int discoveryPort, String seedUrl) {
        this.m = m;
        this.discoveryPort = discoveryPort;
        this.seedUrl = seedUrl;
    }

    public void start() {
        running = true;
        work.scheduleWithFixedDelay(new Runnable() {
            public void run() { tick(); }
        }, 0, 15, TimeUnit.SECONDS);
    }

    public void stop() {
        running = false;
        work.shutdownNow();
        readers.shutdownNow();
        for (Link l : links.values()) l.close();
        links.clear();
    }

    /** Sends queued envelopes and reconnects now. */
    public void kick() {
        if (running) work.execute(new Runnable() {
            public void run() { tick(); }
        });
    }

    public int connected() { return links.size(); }

    /** True when one of the connected servers is the user's own and strong enough. */
    public boolean premium() { return premium.containsValue(true); }

    private void tick() {
        try {
            connect();
            flush();
            for (Link l : links.values()) {
                try {
                    l.write(new JSONObject().put("t", "ping"));
                } catch (IOException e) {
                    drop(l);
                }
            }
        } catch (Throwable ignored) {
            // The scheduler must survive anything; the next tick retries.
        }
    }

    private void connect() throws Exception {
        for (JSONObject s : m.servers("homes")) {
            if (!links.containsKey(s.getString("fp")) && links.size() < 3) open(s.getString("a"), s.getString("fp"), s);
        }
        if (!links.isEmpty()) return;
        if (discoveryPort != 0 && System.currentTimeMillis() - lastDiscovery > 30000) {
            lastDiscovery = System.currentTimeMillis();
            discover();
        }
        if (seedUrl != null && m.servers("known").isEmpty()) fetchSeeds();
        // Probe everything we know and keep the fastest.
        final List<Link> found = new ArrayList<Link>();
        List<Thread> probes = new ArrayList<Thread>();
        for (final JSONObject s : m.servers("known")) {
            Thread t = new Thread() {
                public void run() {
                    try {
                        Link l = new Link(s.getString("a"), s.getString("fp"));
                        synchronized (found) { found.add(l); }
                    } catch (Exception ignored) { }
                }
            };
            t.start();
            probes.add(t);
        }
        for (Thread t : probes) t.join(10000);
        synchronized (found) {
            Link best = null;
            for (Link l : found) if (best == null || l.latency < best.latency) best = l;
            for (Link l : found) if (l != best) l.close();
            if (best != null) use(best, null);
        }
    }

    /** A bad list can only point at bad servers; those still cannot read anything. */
    private void fetchSeeds() {
        try {
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(seedUrl).openConnection();
            if (!seedUrl.startsWith("https://")) return;
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            InputStream in = c.getInputStream();
            byte[] buf = new byte[4096];
            for (int n; (n = in.read(buf)) > 0 && b.size() < 65536; ) b.write(buf, 0, n);
            for (String line : new String(b.toByteArray(), UTF8).split("\\r?\\n")) {
                int i = line.indexOf('#');
                if (i > 0) m.learnServer(line.substring(0, i).trim(), line.substring(i + 1).trim().toLowerCase());
            }
        } catch (Exception ignored) { }
    }

    private void open(String address, String fp, JSONObject home) {
        try {
            use(new Link(address, fp), home);
        } catch (Exception ignored) { }
    }

    private void use(final Link l, JSONObject home) throws IOException, JSONException {
        JSONObject auth = new JSONObject().put("t", "auth").put("id", m.myId()).put("sig", m.authSignature(l.nonce, l.fp));
        if (home != null) auth.putOpt("owner", home.opt("t"));
        l.write(auth);
        l.timeout(90000);
        links.put(l.fp, l);
        l.write(new JSONObject().put("t", "peers"));
        readers.execute(new Runnable() {
            public void run() { listen(l); }
        });
    }

    private void listen(Link l) {
        try {
            while (running) {
                JSONObject v = l.read();
                String t = v.optString("t");
                if (t.equals("msg")) {
                    JSONObject ack = m.receive(v.getJSONObject("env"));
                    if (ack != null) l.write(ack);
                } else if (t.equals("sent")) {
                    m.sent(v.getString("id"));
                } else if (t.equals("ok")) {
                    premium.put(l.fp, v.optBoolean("premium"));
                } else if (t.equals("peers")) {
                    JSONArray a = v.getJSONArray("list");
                    for (int i = 0; i < a.length() && i < 64; i++)
                        m.learnServer(a.getJSONObject(i).getString("addr"), a.getJSONObject(i).getString("fp"));
                }
            }
        } catch (Throwable ignored) {
        }
        drop(l);
    }

    private void drop(Link l) {
        l.close();
        if (links.remove(l.fp, l)) premium.remove(l.fp);
    }

    /**
     * Delivers to our current servers (the mesh spreads it) and directly to the
     * recipient's own servers, which works even if the two meshes are not joined.
     */
    private void flush() throws JSONException {
        Map<String, Link> extra = new LinkedHashMap<String, Link>();
        try {
            for (JSONObject o : m.outbox()) {
                JSONObject send = new JSONObject().put("t", "send").put("env", o.getJSONObject("env"));
                JSONArray h = o.optJSONArray("h");
                for (int i = 0; h != null && i < h.length() && i < 2; i++) {
                    String fp = h.getJSONObject(i).optString("fp");
                    if (links.containsKey(fp)) continue;
                    try {
                        Link l = extra.get(fp);
                        if (l == null) {
                            if (extra.containsKey(fp)) continue;
                            extra.put(fp, null);
                            l = new Link(h.getJSONObject(i).getString("a"), fp);
                            extra.put(fp, l);
                        }
                        JSONObject r = l.request(send);
                        if (r.optString("t").equals("sent")) m.sent(r.getString("id"));
                    } catch (IOException | RuntimeException e) {
                        if (extra.get(fp) != null) extra.get(fp).close();
                        extra.put(fp, null);
                    }
                }
                for (Link l : links.values()) {
                    try {
                        l.write(send);
                    } catch (IOException e) {
                        drop(l);
                    }
                }
            }
        } finally {
            for (Link l : extra.values()) if (l != null) l.close();
        }
    }

    /** Finds servers on the local network by UDP broadcast. */
    public void discover() {
        DatagramSocket s = null;
        try {
            s = new DatagramSocket();
            s.setBroadcast(true);
            s.setSoTimeout(700);
            byte[] probe = new byte[128];
            java.util.Arrays.fill(probe, (byte) ' ');
            System.arraycopy(utf("UZEL?1"), 0, probe, 0, 6);
            s.send(new DatagramPacket(probe, probe.length, InetAddress.getByName("255.255.255.255"), discoveryPort));
            for (int i = 0; i < 32; i++) {
                DatagramPacket p = new DatagramPacket(new byte[256], 256);
                s.receive(p);
                String[] w = new String(p.getData(), 0, p.getLength(), UTF8).trim().split(" ");
                if (w.length == 3 && w[0].equals("UZEL!1") && w[1].matches("[0-9]{1,5}"))
                    m.learnServer(p.getAddress().getHostAddress() + ":" + w[1], w[2]);
            }
        } catch (IOException ignored) {
            // Timeout: everyone who was going to answer has answered.
        } finally {
            if (s != null) s.close();
        }
    }

    // ---------- premium: large files on the owner's server ----------

    private static final int PART = 48 * 1024 - 16;

    /** Encrypts and uploads; blocking. Returns what the recipient needs to fetch it. */
    public JSONObject upload(InputStream in, long size) throws IOException, JSONException {
        if (size > 100L << 20) throw new IOException("Файл больше 100 МБ");
        for (JSONObject home : m.servers("homes")) {
            if (!Boolean.TRUE.equals(premium.get(home.getString("fp")))) continue;
            Link l = new Link(home.getString("a"), home.getString("fp"));
            try {
                JSONObject ok = l.request(new JSONObject().put("t", "auth").put("id", m.myId())
                        .put("sig", m.authSignature(l.nonce, l.fp)));
                if (!ok.optBoolean("premium")) continue;
                // Queued messages may be pushed to this socket too; skip them.
                String blob = hex(random(32));
                byte[] key = random(32), buf = new byte[PART];
                long off = 0, done = 0;
                for (long i = 0; ; i++) {
                    int n = 0, r = 0;
                    while (n < PART && (r = in.read(buf, n, PART - n)) >= 0) n += r;
                    done += n;
                    boolean last = done >= size || r < 0;
                    byte[] ct = aead(true, key, i, new byte[] {(byte) (last ? 1 : 0)}, java.util.Arrays.copyOf(buf, n));
                    l.write(new JSONObject().put("t", "blob_put").put("blob", blob).put("off", off).put("data", b64(ct)));
                    JSONObject res = reply(l);
                    if (!res.optString("t").equals("blob_ok")) throw new IOException(res.optString("e"));
                    off += ct.length;
                    if (last) break;
                }
                return new JSONObject().put("a", home.getString("a")).put("fp", home.getString("fp"))
                        .put("id", blob).put("key", b64(key));
            } finally {
                l.close();
            }
        }
        throw new IOException("Нужен свой мощный сервер (премиум)");
    }

    private static JSONObject reply(Link l) throws IOException {
        JSONObject v = l.read();
        while (v.optString("t").equals("msg") || v.optString("t").equals("ok")) v = l.read();
        return v;
    }

    /** Downloads and decrypts; blocking. Any tampering or truncation throws. */
    public void download(JSONObject blob, OutputStream out) throws IOException, JSONException {
        Link l = new Link(blob.getString("a"), blob.getString("fp"));
        try {
            byte[] key = unb64(blob.getString("key"));
            java.io.ByteArrayOutputStream pending = new java.io.ByteArrayOutputStream();
            long off = 0, index = 0, total = 0;
            boolean eof = false;
            while (!eof) {
                JSONObject v = l.request(new JSONObject().put("t", "blob_get").put("blob", blob.getString("id")).put("off", off));
                if (!v.optString("t").equals("blob")) throw new IOException("Файл на сервере больше не доступен");
                byte[] d = unb64(v.getString("data"));
                eof = v.getBoolean("eof");
                if (d.length == 0 && !eof) throw new IOException("bad server reply");
                off += d.length;
                if ((total += d.length) > 102L << 20) throw new IOException("too large");
                pending.write(d);
                byte[] all = pending.toByteArray();
                int at = 0;
                while (all.length - at >= PART + 16 || (eof && all.length > at)) {
                    int n = Math.min(PART + 16, all.length - at);
                    boolean last = eof && at + n == all.length;
                    out.write(aead(false, key, index++, new byte[] {(byte) (last ? 1 : 0)},
                            java.util.Arrays.copyOfRange(all, at, at + n)));
                    at += n;
                }
                pending.reset();
                pending.write(all, at, all.length - at);
            }
        } finally {
            l.close();
        }
    }
}
