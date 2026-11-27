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

public class CVE_2017_7504 {
    private String name = "\u53cd\u5e8f\u5217\u5316\u6f0f\u6d1e CVE-2015-7504";
    private String descript = "\u7531\u4e8eJBoss\u4e2dinvoker/JMXInvokerServlet\u8def\u5f84\u5bf9\u5916\u5f00\u653e\uff0cJBoss\u7684jmx\u7ec4\u4ef6\u652f\u6301Java\u53cd\u5e8f\u5217\u5316\u3002";
    private String code = "CVE-2015-7504";
    HostnameVerifier hostnameVerifier = new HostnameVerifier(){

        @Override
        public boolean verify(String hostname, SSLSession session) {
            return true;
        }
    };
    private final OkHttpClient okHttpClient = new OkHttpClient.Builder().connectTimeout(120L, TimeUnit.SECONDS).readTimeout(120L, TimeUnit.SECONDS).hostnameVerifier(this.hostnameVerifier).writeTimeout(120L, TimeUnit.SECONDS).build();

    public String Check(String target) throws IOException {
        URL targetUrl = new URL(target);
        String payloadUrl = targetUrl.getProtocol() + "://" + targetUrl.getHost() + ":" + targetUrl.getPort() + "/jbossmq-httpil/HTTPServerILServlet";
        Request.Builder builder = new Request.Builder();
        Request request = builder.get().url(payloadUrl).build();
        try {
            Response response = this.okHttpClient.newCall(request).execute();
            if (response.code() == 200) {
                return "\u5b58\u5728" + this.name + "\uff0c\u9700\u8fdb\u4e00\u6b65Check";
            }
            return "\u672a\u53d1\u73b0" + this.name;
        }
        catch (IOException e) {
            System.out.println(e.toString());
            return "Url \u8bf7\u6c42\u5931\u8d25\uff0c\u672a\u53d1\u73b0 " + this.name;
        }
    }

    public String Verify(String target, String callbackDomain) throws Exception {
        return com.artplugin.JbossVerify.verify(target, callbackDomain, this.name, new String[]{"/jbossmq-httpil/HTTPServerILServlet"});
    }

    public static void main(String[] args) throws IOException {
        CVE_2017_7504 c = new CVE_2017_7504();
        System.out.println(c.Check("http://127.0.0.1:7001/"));
    }
}

