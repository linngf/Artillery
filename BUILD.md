# 构建与回写说明

本项目没有上游完整 Maven 工程，补丁以"反编译源码 + 重新编译 + 回写 jar"的方式应用。以下命令均使用 JDK 8。

## 1. 应用层（MainController / MainScene / Verify 公共类 / FXML）

```bat
javac -encoding UTF-8 -source 1.8 -target 1.8 ^
  -cp artillery-1.0-SNAPSHOT-jar-with-dependencies.jar ^
  -d out ^
  src\app\com\artillery\controller\MainController.java ^
  src\app\com\artillery\view\MainScene.java ^
  src\app\com\artplugin\T3Verify.java ^
  src\app\com\artplugin\XmlVerify.java ^
  src\app\com\artplugin\Oob.java ^
  src\app\com\artplugin\JbossVerify.java
```

把 `out\com` 与 `src\app\fxml\main.fxml` 回写进主 jar：

```bat
jar uf artillery-1.0-SNAPSHOT-jar-with-dependencies.jar -C out com -C src\app fxml
```

## 2. POC 层

POC 为默认包类，编译时需要主 jar、对应类型的 `Plugin/<type>/libs/*` 以及主 jar 内的 `com.artplugin` 公共类：

```bat
javac -encoding UTF-8 -source 1.8 -target 1.8 ^
  -cp "artillery-1.0-SNAPSHOT-jar-with-dependencies.jar;Plugin\weblogic\libs\*" ^
  -d out_poc src\payloads\weblogic\*.java
```

- 松散 `.class` POC：直接替换 `Plugin/<type>/payloads/<类名>.class`
- 打包在 jar 里的 POC（JBoss / Tomcat / 部分 WebLogic）：用 `jar uf` 更新对应 jar 中的类

## 3. 插件契约

```java
private String name;       // 漏洞名称
private String descript;   // 描述
private String code;       // CVE 编号

public String Check(String target) throws Exception;                    // 必选：入口探测
public String Verify(String target, String callbackDomain) throws Exception; // 可选：深入验证
```

`Verify` 由主程序的 `MainController.runVerify()` 反射调用；未实现的插件会提示"该插件未实现 Verify 深入验证"。

## 4. 说明

- 应用层源码由 CFR 0.152 反编译上游分发 jar 后修改而来。
- 上游完整源码：https://github.com/Weik1/Artillery
- 许可证：GPL-3.0，见 LICENSE。
