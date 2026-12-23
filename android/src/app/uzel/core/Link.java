package app.uzel.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.json.JSONException;
import org.json.JSONObject;

/** One TLS connection to a relay, pinned to its certificate fingerprint. */
final class Link implements Closeable {
    private final SSLSocket socket;
    private final InputStream in;
    private final OutputStream out;
    final String fp, nonce;
    /** TCP connect time: how "near" the server is. */
    final long latency;

    Link(String address, final String fp) throws IOException {
        this.fp = fp;
        if (!Messenger.validAddr(address)) throw new IOException("bad address");
        int colon = address.lastIndexOf(':');
        String host = address.substring(0, colon).replace("[", "").replace("]", "");
        int port = Integer.parseInt(address.substring(colon + 1));
        Socket tcp = new Socket();
        SSLSocket s = null;
        try {
            long start = System.nanoTime();
            tcp.connect(new InetSocketAddress(host, port), 4000);
            latency = (System.nanoTime() - start) / 1000000;
            tcp.setSoTimeout(15000);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
                    throw new CertificateException("not used");
                }
                public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
                    if (c == null || c.length == 0 || !Crypto.hex(Crypto.sha256(c[0].getEncoded())).equals(fp))
                        throw new CertificateException("server fingerprint mismatch");
                }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            s = (SSLSocket) ctx.getSocketFactory().createSocket(tcp, host, port, true);
            s.startHandshake();
            socket = s;
            in = new BufferedInputStream(s.getInputStream());
            out = s.getOutputStream();
            JSONObject hello = read();
            if (hello.getInt("proto") != 1) throw new IOException("unsupported server version");
            nonce = hello.getString("nonce");
        } catch (Exception e) {
            tcp.close();
            throw e instanceof IOException ? (IOException) e : new IOException(e);
        }
    }

    void timeout(int ms) throws IOException { socket.setSoTimeout(ms); }

    synchronized void write(JSONObject o) throws IOException {
        out.write(Crypto.utf(o.toString() + "\n"));
        out.flush();
    }

    /** Only one thread may read. */
    JSONObject read() throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        for (int b = in.read(); b != '\n'; b = in.read()) {
            if (b < 0) throw new IOException("connection closed");
            if (line.size() > 200 * 1024) throw new IOException("line too long");
            line.write(b);
        }
        try {
            return Json.parse(new String(line.toByteArray(), Crypto.UTF8));
        } catch (JSONException e) {
            throw new IOException(e);
        }
    }

    JSONObject request(JSONObject o) throws IOException {
        write(o);
        return read();
    }

    @Override
    public void close() {
        try { socket.close(); } catch (IOException ignored) { }
    }
}
