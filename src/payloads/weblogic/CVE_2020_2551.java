/*
 * Decompiled with CFR 0.152.
 */
import com.artplugin.util.BytesOperation;
import java.net.Socket;
import java.net.URL;

public class CVE_2020_2551 {
    private String name = "weblogic T3\u53cd\u5e8f\u5217\u5316(CVE-2020-2551)";
    private String descript = "spring JDNI\u53cd\u5e8f\u5217\u5316\u6ce8\u5165\u7ed5\u8fc7\u9ed1\u540d\u5355\u9650\u5236\u3002";
    private String code = "CVE-2020-2551";

    public String Check(String string) throws Exception {
        String string2 = "aced0005737d00000001001d6a6176612e726d692e61637469766174696f6e2e416374697661746f72787200176a6176612e6c616e672e7265666c6563742e50726f7879e127da20cc1043cb0200014c0001687400254c6a6176612f6c616e672f7265666c6563742f496e766f636174696f6e48616e646c65723b78707372002d6a6176612e726d692e7365727665722e52656d6f74654f626a656374496e766f636174696f6e48616e646c657200000000000000020200007872001c6a6176612e726d692e7365727665722e52656d6f74654f626a656374d361b4910c61331e03000078707737000a556e6963617374526566000e3139322e3136382e31362e31323900001b590000000001eea90b00000000000000000000000000000078";
        String[] stringArray = new String[]{"GIOP"};
        URL uRL = new URL(string);
        Socket socket = new Socket(uRL.getHost(), uRL.getPort());
        socket.setSoTimeout(20000);
        String string3 = "47494f50010200030000001700000002000000000000000b4e616d6553657276696365";
        socket.getOutputStream().write(BytesOperation.hexStringToBytes((String)string3));
        socket.getOutputStream().flush();
        byte[] byArray = new byte[2048];
        socket.getInputStream().read(byArray);
        String string4 = new String(byArray);
        for (String string5 : stringArray) {
            if (!string4.contains(string5)) continue;
            return "\u5b58\u5728" + this.name;
        }
        return "\u672a\u53d1\u73b0" + this.name;
    }

    public String Verify(String target, String callbackDomain) throws Exception {
        URL u = new URL(target);
        int port = u.getPort();
        if (port == -1) {
            return "无法从目标解析端口，请在地址中显式指定 WebLogic 端口（如 http://ip:7001/）";
        }
        String version = com.artplugin.T3Verify.getVersion(u.getHost(), port, 5000);
        if (version.length() > 0) {
            String[] affected = new String[]{"10.3.6.0", "12.1.3.0", "12.2.1.3", "12.2.1.4"};
            boolean hit = false;
            for (String v : affected) {
                if (version.equals(v) || version.startsWith(v + ".") || v.startsWith(version + ".")) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                return "不适用：目标 WebLogic 版本 " + version + " 不在 CVE-2020-2551 影响范围";
            }
        }
        Socket socket = new Socket();
        try {
            socket.connect(new java.net.InetSocketAddress(u.getHost(), port), 5000);
            socket.setSoTimeout(8000);
            String request = "47494f50010200030000001700000002000000000000000b4e616d6553657276696365";
            socket.getOutputStream().write(BytesOperation.hexStringToBytes(request));
            socket.getOutputStream().flush();
            byte[] buf = new byte[2048];
            int n = socket.getInputStream().read(buf);
            String resp = n > 0 ? new String(buf, 0, n, "ISO-8859-1") : "";
            if (resp.contains("GIOP")) {
                return "疑似：目标 WebLogic " + (version.length() > 0 ? version : "版本未知") + " 的 IIOP 服务可用（GIOP 响应正常）；CVE-2020-2551 需 JNDI 利用链人工确认（未做 OOB 回连）";
            }
            return "未确认：IIOP 服务无有效 GIOP 响应";
        }
        finally {
            try {
                socket.close();
            }
            catch (Exception e) {
            }
        }
    }

    public static void main(String[] stringArray) throws Exception {
        CVE_2020_2551 cVE_2020_2551 = new CVE_2020_2551();
        String string = cVE_2020_2551.Check("http://127.0.0.1:7001");
        System.out.println(string);
    }
}
