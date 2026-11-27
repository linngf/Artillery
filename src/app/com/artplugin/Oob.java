package com.artplugin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

public class Oob {
    public static String token() {
        return "art" + Long.toHexString(System.nanoTime());
    }

    public static String[] domain(String callbackDomain) {
        String domain = callbackDomain == null ? "" : callbackDomain.trim();
        String cookie = null;
        if (domain.isEmpty()) {
            try {
                HttpURLConnection conn = (HttpURLConnection)new URL("http://www.dnslog.cn/getdomain.php").openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                conn.setRequestProperty("User-Agent", "Mozilla/5.0");
                if (conn.getResponseCode() == 200) {
                    String setCookie = conn.getHeaderField("Set-Cookie");
                    if (setCookie != null && setCookie.contains("PHPSESSID=")) {
                        int i = setCookie.indexOf("PHPSESSID=");
                        int j = setCookie.indexOf(59, i);
                        cookie = setCookie.substring(i, j < 0 ? setCookie.length() : j);
                    }
                    domain = Oob.readBody(conn.getInputStream()).trim();
                }
            }
            catch (Exception exception) {
                // empty catch block
            }
        }
        if (domain.isEmpty()) {
            return null;
        }
        return new String[]{domain, cookie};
    }

    public static boolean waitFor(String cookie, String token) {
        for (int i = 0; i < 15; ++i) {
            try {
                Thread.sleep(1000L);
            }
            catch (InterruptedException interruptedException) {
                // empty catch block
            }
            String records = Oob.records(cookie);
            if (records == null || !records.contains(token)) continue;
            return true;
        }
        return false;
    }

    private static String records(String cookie) {
        try {
            HttpURLConnection conn = (HttpURLConnection)new URL("http://www.dnslog.cn/getrecords.php").openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestProperty("User-Agent", "Mozilla/5.0");
            if (cookie != null) {
                conn.setRequestProperty("Cookie", cookie);
            }
            if (conn.getResponseCode() == 200) {
                return Oob.readBody(conn.getInputStream());
            }
        }
        catch (Exception exception) {
            // empty catch block
        }
        return null;
    }

    public static String readBody(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int n;
        while ((n = in.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return new String(bos.toByteArray(), "UTF-8");
    }
}
