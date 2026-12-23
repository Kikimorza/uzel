package app.uzel.core;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.json.JSONObject;

public class E2E {
    static int fails = 0;
    static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) fails++;
    }
    public static class Mem implements Messenger.Storage {
        byte[] state; Map<String, byte[]> files = new HashMap<String, byte[]>();
        public byte[] load() { return state; }
        public void save(byte[] s) { state = s; }
        public void putFile(String id, byte[] d) { files.put(id, d); }
        public byte[] getFile(String id) { return files.get(id); }
        public void deleteFile(String id) { files.remove(id); }
    }
    static boolean until(java.util.concurrent.Callable<Boolean> c, int sec) throws Exception {
        for (int i = 0; i < sec * 20; i++) { if (c.call()) return true; Thread.sleep(50); }
        return false;
    }
    static String lastBody(Messenger m, String chat) throws Exception {
        JSONObject c = m.chatCopy(chat);
        if (c == null || c.getJSONArray("msgs").length() == 0) return null;
        return c.getJSONArray("msgs").getJSONObject(c.getJSONArray("msgs").length() - 1).optString("body");
    }

    public static void main(String[] a) throws Exception {
        String bin = a[0], dir = a[1], port = a[2];
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 50000; i++) deep.append("{\"a\":");
        boolean rejected = false;
        try { Json.parse(deep.toString()); } catch (org.json.JSONException e) { rejected = true; }
        check(rejected, "deeply nested JSON rejected without stack overflow");
        check(!Messenger.validAddr("x") && !Messenger.validAddr("a:99999") && Messenger.validAddr("[::1]:7700") && Messenger.validAddr("h.example.com:7700"), "address validation");
        Process srv = new ProcessBuilder(bin, "run", "--listen", "127.0.0.1:" + port, "--data", dir, "--discovery-port", "0")
                .redirectErrorStream(true).start();
        BufferedReader r = new BufferedReader(new InputStreamReader(srv.getInputStream()));
        String line = r.readLine();
        String fp = line.substring(line.lastIndexOf(' ') + 1);
        String token = new String(Files.readAllBytes(Paths.get(dir, "owner.token"))).trim();
        try {
            Messenger alice = new Messenger(new Mem()), bob = new Messenger(new Mem()), carol = new Messenger(new Mem());
            alice.setName("Alice"); bob.setName("Bob"); carol.setName("Carol");
            // Basic users find the server only via "known" (as discovery would add it).
            for (Messenger m : new Messenger[] {alice, bob, carol}) m.learnServer("127.0.0.1:" + port, fp);
            alice.addServer("uzel://pair?a=127.0.0.1:" + port + "&fp=" + fp + "&t=" + token);
            Net na = new Net(alice, 0), nb = new Net(bob, 0), nc = new Net(carol, 0);
            na.start(); nb.start(); nc.start();
            alice.setListener(new L(na)); bob.setListener(new L(nb)); carol.setListener(new L(nc));

            alice.addContact(bob.myCode()); bob.addContact(alice.myCode()); carol.addContact(alice.myCode());
            alice.addContact(carol.myCode()); bob.addContact(carol.myCode()); carol.addContact(bob.myCode());
            check(alice.safetyCode(bob.myId()).equals(bob.safetyCode(alice.myId())), "safety codes match");

            alice.sendText(bob.myId(), "привет, секретное сообщение 42", null);
            check(until(() -> "привет, секретное сообщение 42".equals(lastBody(bob, alice.myId())), 15), "bob receives text");
            bob.sendText(alice.myId(), "ответ от боба", null);
            check(until(() -> "ответ от боба".equals(lastBody(alice, bob.myId())), 15), "alice receives reply (ratchet turn)");
            for (int i = 0; i < 5; i++) alice.sendText(bob.myId(), "m" + i, null);
            check(until(() -> "m4".equals(lastBody(bob, alice.myId())), 15), "burst of 5 in order");
            check(until(() -> {
                JSONObject c = alice.chatCopy(bob.myId());
                for (int i = 0; i < c.getJSONArray("msgs").length(); i++)
                    if (c.getJSONArray("msgs").getJSONObject(i).optString("body").equals("m4")) return c.getJSONArray("msgs").getJSONObject(i).getInt("status") >= 1;
                return false; }, 15), "sent status updated");

            byte[] file = new byte[300000]; new Random(1).nextBytes(file);
            alice.sendFile(bob.myId(), "photo.bin", file);
            check(until(() -> { JSONObject c = bob.chatCopy(alice.myId()); JSONObject l = c.getJSONArray("msgs").getJSONObject(c.getJSONArray("msgs").length() - 1); return l.has("file"); }, 20), "inline file arrives");
            JSONObject bc = bob.chatCopy(alice.myId());
            JSONObject fm = bc.getJSONArray("msgs").getJSONObject(bc.getJSONArray("msgs").length() - 1).getJSONObject("file");
            check(Arrays.equals(file, bob.fileData(fm.getString("fid"))), "file content identical");

            String gid = alice.createGroup("Команда", Arrays.asList(bob.myId(), carol.myId()));
            alice.sendText(gid, "всем привет", null);
            check(until(() -> "всем привет".equals(lastBody(bob, gid)) && "всем привет".equals(lastBody(carol, gid)), 20), "group delivered to both");
            carol.sendText(gid, "привет от кэрол", null);
            check(until(() -> "привет от кэрол".equals(lastBody(alice, gid)) && "привет от кэрол".equals(lastBody(bob, gid)), 20), "group reply reaches all");

            // Edit and delete.
            alice.sendText(bob.myId(), "опечатка", null);
            check(until(() -> "опечатка".equals(lastBody(bob, alice.myId())), 15), "pre-edit delivered");
            JSONObject ac = alice.chatCopy(bob.myId());
            String mid = ac.getJSONArray("msgs").getJSONObject(ac.getJSONArray("msgs").length() - 1).getString("mid");
            alice.edit(bob.myId(), mid, "исправлено");
            check(until(() -> "исправлено".equals(lastBody(bob, alice.myId())), 15), "edit propagates");
            alice.delete(bob.myId(), mid, true);
            check(until(() -> !"исправлено".equals(lastBody(bob, alice.myId())), 15), "delete for everyone propagates");

            // Premium: big file through the owner's server (needs 2 cores + 1.8 GB on this box).
            if (na.premium()) {
                byte[] big = new byte[3 << 20]; new Random(2).nextBytes(big);
                JSONObject blob = na.upload(new ByteArrayInputStream(big), big.length);
                alice.sendBlob(bob.myId(), "big.bin", big.length, blob);
                check(until(() -> { JSONObject c = bob.chatCopy(alice.myId()); JSONObject l = c.getJSONArray("msgs").getJSONObject(c.getJSONArray("msgs").length() - 1); return l.has("file") && l.getJSONObject("file").has("blob"); }, 20), "blob message arrives");
                JSONObject c2 = bob.chatCopy(alice.myId());
                JSONObject bf = c2.getJSONArray("msgs").getJSONObject(c2.getJSONArray("msgs").length() - 1).getJSONObject("file").getJSONObject("blob");
                ByteArrayOutputStream o = new ByteArrayOutputStream();
                nb.download(bf, o);
                check(Arrays.equals(big, o.toByteArray()), "premium 3 MB file downloads and decrypts");
                // Server-side tampering must be detected.
                Path bp = Paths.get(dir, "blobs", bf.getString("id"));
                byte[] raw = Files.readAllBytes(bp); raw[1000] ^= 1; Files.write(bp, raw);
                boolean caught = false;
                try { nb.download(bf, new ByteArrayOutputStream()); } catch (Exception e) { caught = true; }
                check(caught, "modified blob on server is rejected");
            } else {
                System.out.println("SKIP premium (machine too small)");
            }
            // Basic user cannot upload.
            boolean denied = false;
            try { nb.upload(new ByteArrayInputStream(new byte[10]), 10); } catch (Exception e) { denied = true; }
            check(denied, "basic user cannot use premium upload");

            // The server's disk must not contain any plaintext or identifying text.
            Thread.sleep(500);
            StringBuilder all = new StringBuilder();
            try (java.util.stream.Stream<Path> w = Files.walk(Paths.get(dir))) {
                for (Path p : (Iterable<Path>) w.filter(Files::isRegularFile)::iterator)
                    if (!p.toString().endsWith("key.der") && !p.toString().contains("/blobs/")) all.append(new String(Files.readAllBytes(p), "ISO-8859-1"));
            }
            String disk = all.toString();
            check(!disk.contains("секретное") && !disk.contains("Alice") && !disk.contains("Bob") && !disk.contains("photo.bin"), "no plaintext/names on server disk");
            na.stop(); nb.stop(); nc.stop();
        } finally {
            srv.destroy();
        }
        System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
        System.exit(fails == 0 ? 0 : 1);
    }
    public static class L implements Messenger.Listener {
        Net n; L(Net n) { this.n = n; }
        public void changed() {}
        public void incoming(String c, String t, String p) {}
        public void outboxReady() { n.kick(); }
    }
}
