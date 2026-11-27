/*
 * Decompiled with CFR 0.152.
 */
import java.io.IOException;
import java.net.URL;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class ADMIN_PAGE {
    private String name = "JBoss\u540e\u53f0\u9875\u9762";
    private String descript = "JBoss\u7684HttpInvoker\u7ec4\u4ef6\u7684doFilter\u65b9\u6cd5\u5728\u6ca1\u6709\u8fdb\u884c\u4efb\u4f55\u5b89\u5168\u68c0\u67e5\u548c\u9650\u5236\u7684\u60c5\u51b5\u4e0b\u5c1d\u8bd5\u5c06\u6765\u81ea\u5ba2\u6237\u7aef\u7684\u5e8f\u5217\u5316\u6570\u636e\u6d41\u8fdb\u884c\u53cd\u5e8f\u5217\u5316,\u8be5POC\u53ea\u80fd\u7b80\u5355\u5224\u65ad\uff0c\u68c0\u6d4b\u9700\u8981\u8fdb\u4e00\u6b65\u786e\u8ba4";
    private String code = "JBoss Admin Page";
    HostnameVerifier hostnameVerifier = new HostnameVerifier(){

        @Override
        public boolean verify(String hostname, SSLSession session) {
            return true;
        }
    };
    private final OkHttpClient okHttpClient = new OkHttpClient.Builder().connectTimeout(120L, TimeUnit.SECONDS).readTimeout(120L, TimeUnit.SECONDS).hostnameVerifier(this.hostnameVerifier).writeTimeout(120L, TimeUnit.SECONDS).build();

    public String Check(String target) throws IOException {
        String[] payloadList = new String[]{"/jmx-console", "/web-console"};
        URL targetUrl = new URL(target);
        Request.Builder builder = new Request.Builder();
        String checkRes = "";
        try {
            for (String payloadUrl : payloadList) {
                payloadUrl = targetUrl.getProtocol() + "://" + targetUrl.getHost() + ":" + targetUrl.getPort() + payloadUrl;
                Request request = builder.get().url(payloadUrl).build();
                Response response = this.okHttpClient.newCall(request).execute();
                if (response.code() == 404) continue;
                checkRes = checkRes + "\u5b58\u5728 " + payloadUrl + "\n";
            }
            if (checkRes.equals("")) {
                return "\u672a\u53d1\u73b0" + this.name;
            }
            return checkRes;
        }
        catch (IOException e) {
            System.out.println(e.toString());
            return "Url \u8bf7\u6c42\u5931\u8d25\uff0c\u672a\u53d1\u73b0 " + this.name;
        }
    }

    public String Verify(String target, String callbackDomain) throws IOException {
        String base = target.endsWith("/") ? target.substring(0, target.length() - 1) : target;
        StringBuilder sb = new StringBuilder();
        for (String path : new String[]{"/jmx-console", "/web-console"}) {
            String url = base + path;
            try {
                Response response = this.okHttpClient.newCall(new Request.Builder().get().url(url).build()).execute();
                String body = response.body() == null ? "" : response.body().string();
                String lower = body.toLowerCase();
                if (response.code() == 200 && (lower.contains("jboss") || lower.contains("jmx"))) {
                    sb.append("已验证：").append(url).append(" 可未授权访问（HTTP 200，含 JBoss 标识）\n");
                } else if (response.code() != 404) {
                    sb.append("疑似：").append(url).append(" 返回 HTTP ").append(response.code()).append("\n");
                }
            } catch (IOException e) {
                System.out.println(e.toString());
            }
        }
        return sb.length() == 0 ? "未确认：未发现可访问的 JBoss 后台页面" : sb.toString().trim();
    }

    public static void main(String[] args) throws IOException {
        ADMIN_PAGE c = new ADMIN_PAGE();
        System.out.println(c.Check("http://127.0.0.1:7001/"));
    }
}

