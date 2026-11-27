# Artillery（二次开发版）

Artillery —— 插件化 JAVA 中间件漏洞扫描器（Weblogic / Tomcat / JBoss）。

本仓库是在 [Weik1/Artillery](https://github.com/Weik1/Artillery) 分发版（v1.0.1）基础上的二次开发版本，由 **结香** 维护。

- 原作者：**Weik1、AbelChe**
- 上游项目：https://github.com/Weik1/Artillery
- 本项目：https://github.com/linngf/Artillery

> 程序名与窗口标题保持 **Artillery**；"结香"为二次开发者署名。原作者署名与 GPL-3.0 许可证均保留。

![关于页](docs/preview_about.png)

## 相比上游的改动

1. **补全"插件CHECK"面板**：类型 / 插件 / 目标地址 → 直接调用对应 POC 的 `Check()`；后台线程执行，结果同时输出到面板、弹窗和扫描控制台。
2. **新增"深入验证 Verify"**：插件可选实现 `Verify(String target, String callbackDomain)`，对 27 个内置 POC 全部支持，把"存在，需进一步Check"变成可确认的结论：
   - JBoss CVE-2017-12149 / 2015-7501 / 2017-7504：`URLDNS` 探针 → DNSLog 回连确认
   - JBoss 后台、Tomcat 后台：未授权页面特征校验 / 18 组弱口令登录确认
   - Tomcat CVE-2017-12615：写入随机 JSP（仅输出随机标记）→ 回读执行结果 → 尝试删除
   - WebLogic T3 家族 11 个 CVE：T3 HELO 取版本 → 影响版本收窄（不匹配直接跳过）→ T3 URLDNS 回连
   - WebLogic XMLDecoder 4 个 CVE（10271 / 3506 / 2725 / 2729）：XMLDecoder `ProcessBuilder` OOB（Linux + Windows 两套命令）→ DNSLog 回连
   - WebLogic CVE-2020-14882 / 14883：未授权后台确认 / console.portal 命令回显
   - WebLogic CVE-2014-4210：SSRF 回连；CVE-2018-3252：URLDNS 回连
   - WebLogic CVE-2018-2894：未授权上传页确认（疑似级，需人工完成上传链）
   - WebLogic CVE-2020-2551：版本收窄 + GIOP 探测（疑似级，JNDI 利用链需人工确认）
3. **DNSLog 自动化**：回连域名留空时自动使用 dnslog.cn 建会话并轮询；也可填写自定义 DNSLog 主域人工核对。
4. **关于页**：新增二次开发署名"结香"，程序名与窗口标题保持 Artillery，原作者署名与上游链接保留。

## 快速开始

1. 安装 **JDK 8**（程序使用 JavaFX 8，建议 Oracle JDK 8）。
2. 下载 Release 中的 `Artillery-v1.0.1.zip` 并解压。
3. 双击 `start.bat` 启动。
4. "插件"Tab → 选择类型、插件，填写目标（如 `http://127.0.0.1:7001/`）→ `Check` 做入口探测 → `深入验证` 做确认。
5. 深入验证的"回连域名"留空则自动使用 dnslog.cn；纯内网目标请填写目标可达的 DNSLog 主域。

插件目录结构（与上游一致）：

```
Plugin/
└── <中间件类型>/
    ├── libs/        # POC 依赖
    └── payloads/    # POC 本体（.jar / .class，文件名与类名一致）
```

## 结果分级

- `已验证`：有回连 / 回显 / 弱口令登录 / 未授权页面等实证。
- `疑似`：入口与版本已确认，但利用链需人工完成（CVE-2018-2894、CVE-2020-2551）。
- `未确认` / `不适用`：未收到回连或目标版本不在影响范围。

## 仓库结构

```
src/app/        # 应用层补丁源码（MainController、MainScene、Verify 公共类、main.fxml）
src/payloads/   # 27 个 POC 的源码（含 Verify 实现）
docs/           # 预览图
dist/           # 可运行发布包 Artillery-v1.0.1.zip
BUILD.md        # 构建与回写说明
LICENSE         # GPL-3.0（沿用上游 Licence）
```

应用层源码是在上游分发 jar 的反编译结果基础上修改而来；上游完整源码请见 https://github.com/Weik1/Artillery ，构建方式见 [BUILD.md](BUILD.md)。

## 免责声明

本工具仅面向拥有合法授权的渗透测试安全人员及进行常规操作的网络运维人员。用户可在取得足够合法授权且非商用的前提下进行下载、复制、传播或使用。在使用本工具的过程中，您应确保自己的所有行为符合当地法律法规，且不得将此软件用于违反中华人民共和国相关法律的活动。

## Licence

本项目沿用上游 [GPL-3.0](LICENSE) 许可证。原始项目版权归 Weik1、AbelChe 所有；二次开发部分同样以 GPL-3.0 发布。
