/*
 * Decompiled with CFR 0.152.
 */
import java.io.IOException;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class CVE_2018_2894 {
    private String name = "\u672a\u6388\u6743\u6587\u4ef6\u4e0a\u4f20(CVE-2018-2894)";
    private String descript = "WebLogic\u7ba1\u7406\u7aef\u672a\u6388\u6743\u7684\u4e24\u4e2a\u9875\u9762\u5b58\u5728\u4efb\u610f\u4e0a\u4f20getshell\u6f0f\u6d1e\uff0c\u53ef\u76f4\u63a5\u83b7\u53d6\u6743\u9650\u3002\u4e24\u4e2a\u9875\u9762\u5206\u522b\u4e3a/ws_utc/begin.do\uff0c/ws_utc/config.do\u3002";
    private String code = "CVE-2018-2894";
    HostnameVerifier hostnameVerifier = new HostnameVerifier(){

        @Override
        public boolean verify(String hostname, SSLSession session) {
            return true;
        }
    };
    private final OkHttpClient okHttpClient = new OkHttpClient.Builder().connectTimeout(120L, TimeUnit.SECONDS).readTimeout(120L, TimeUnit.SECONDS).hostnameVerifier(this.hostnameVerifier).writeTimeout(120L, TimeUnit.SECONDS).build();

    public String Check(String target) throws IOException {
        Object in = null;
        String payloadUrl1 = target + "wsutc/begin.do";
        String payloadUrl2 = target + "ws_utc/config.do";
        Request.Builder builder = new Request.Builder();
        Request request1 = builder.get().url(payloadUrl1).build();
        Request request2 = builder.get().url(payloadUrl1).build();
        try {
            Response response1 = this.okHttpClient.newCall(request1).execute();
            Response response2 = this.okHttpClient.newCall(request2).execute();
            String checkRes = "";
            checkRes = response1.code() == 200 ? checkRes + "\u5b58\u5728" + this.name + "(wsutc/begin.do)\n" : checkRes + "\u672a\u53d1\u73b0" + this.name + "(wsutc/begin.do)\n";
            checkRes = response2.code() == 200 ? checkRes + "\u5b58\u5728" + this.name + "(ws_utc/config.do)" : checkRes + "\u672a\u53d1\u73b0" + this.name + "(ws_utc/config.do)";
            return checkRes;
        }
        catch (IOException e) {
            System.out.println(e.toString());
            return "Url \u8bf7\u6c42\u5931\u8d25\uff0c\u672a\u53d1\u73b0 " + this.name;
        }
    }

    public String Verify(String target, String callbackDomain) throws IOException {
        String base = target.endsWith("/") ? target : target + "/";
        StringBuilder sb = new StringBuilder();
        for (String path : new String[]{"wsutc/begin.do", "ws_utc/config.do"}) {
            String url = base + path;
            try {
                Response response = this.okHttpClient.newCall(new Request.Builder().get().url(url).build()).execute();
                if (response.code() == 200) {
                    sb.append("疑似：").append(url).append(" 未授权可访问（HTTP 200），需人工完成上传验证\n");
                }
            } catch (IOException e) {
                System.out.println(e.toString());
            }
        }
        return sb.length() == 0 ? "未确认：未发现可未授权访问的上传页面" : sb.toString().trim();
    }

    public static void main(String[] args) throws IOException {
        CVE_2018_2894 c = new CVE_2018_2894();
        System.out.println(c.Check("http://127.0.0.1:7001/"));
    }
}

