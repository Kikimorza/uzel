package app.uzel.core;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.json.JSONObject;

public class Mesh {
    static int fails = 0;
    static void check(boolean ok, String what) { System.out.println((ok ? "PASS " : "FAIL ") + what); if (!ok) fails++; }
    static Process start(String bin, String dir, String port, String... extra) throws Exception {
        List<String> c = new ArrayList<String>(Arrays.asList(bin, "run", "--listen", "127.0.0.1:" + port, "--data", dir, "--discovery-port", "0"));
        c.addAll(Arrays.asList(extra));
        return new ProcessBuilder(c).redirectErrorStream(true).start();
    }
    static String fp(Process p) throws Exception { String l = new BufferedReader(new InputStreamReader(p.getInputStream())).readLine(); return l.substring(l.lastIndexOf(' ') + 1); }
    static String last(Messenger m, String chat) throws Exception {
        JSONObject c = m.chatCopy(chat); if (c == null || c.getJSONArray("msgs").length() == 0) return null;
        return c.getJSONArray("msgs").getJSONObject(c.getJSONArray("msgs").length() - 1).optString("body");
    }
    static boolean until(java.util.concurrent.Callable<Boolean> c, int s) throws Exception { for (int i = 0; i < s * 20; i++) { if (c.call()) return true; Thread.sleep(50); } return false; }

    public static void main(String[] a) throws Exception {
        String bin = a[0], d1 = a[1] + "/s1", d2 = a[1] + "/s2";
        Process s1 = start(bin, d1, "17710"); String fp1 = fp(s1);
        Process s2 = start(bin, d2, "17711", "--peer", "127.0.0.1:17710#" + fp1); String fp2 = fp(s2);
        try {
            Messenger alice = new Messenger(new E2E.Mem()), bob = new Messenger(new E2E.Mem());
            alice.setName("A"); bob.setName("B");
            String bobCode = bob.myCode();           // no server inside: only the mesh can connect them
            alice.addServer("127.0.0.1:17710#" + fp1);
            alice.addContact(bobCode); bob.addContact(alice.myCode());
            Net na = new Net(alice, 0); na.start();
            alice.setListener(new E2E.L(na));
            alice.sendText(bob.myId(), "через сеть серверов", null);
            Thread.sleep(2500);   // Bob is offline; the message must wait on the servers
            bob.addServer("127.0.0.1:17711#" + fp2);
            Net nb = new Net(bob, 0); nb.start(); bob.setListener(new E2E.L(nb));
            check(until(() -> "через сеть серверов".equals(last(bob, alice.myId())), 25), "message crossed server1 -> server2 while receiver was offline");
            Thread.sleep(1500);
            // After the receiver's signed ack, no copy may remain on either server.
            int left = 0;
            for (String d : new String[] {d1, d2})
                try (java.util.stream.Stream<Path> w = Files.walk(Paths.get(d, "q"))) { left += (int) w.filter(Files::isRegularFile).count(); }
            check(left == 0, "acknowledged message deleted from both servers");

            // Server restart keeps queued mail.
            nb.stop(); s2.destroy(); s2.waitFor();
            alice.sendText(bob.myId(), "после перезапуска", null);
            Thread.sleep(1500);
            s2 = start(bin, d2, "17711", "--peer", "127.0.0.1:17710#" + fp1); fp(s2);
            Net nb2 = new Net(bob, 0); nb2.start(); bob.setListener(new E2E.L(nb2));
            check(until(() -> "после перезапуска".equals(last(bob, alice.myId())), 40), "delivery survives server restart");

            // Fingerprint pinning: wrong fingerprint must never connect.
            Messenger eve = new Messenger(new E2E.Mem());
            eve.addServer("127.0.0.1:17710#" + "0".repeat(64));
            Net ne = new Net(eve, 0); ne.start();
            Thread.sleep(3000);
            check(ne.connected() == 0, "pinned fingerprint mismatch refuses connection");
            ne.stop(); na.stop(); nb2.stop();
        } finally { s1.destroy(); s2.destroy(); }
        System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
        System.exit(fails == 0 ? 0 : 1);
    }
}
