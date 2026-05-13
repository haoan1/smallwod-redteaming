# iOS App Red-Teaming 常见攻击方法

本文档按攻击阶段总结针对 iOS 移动应用做授权红队评估时常用的方法、典型工具与对应的检测/缓解思路。方法论参考 OWASP MASTG / MASVS。

> 适用前提：仅用于授权测试、CTF、自有应用安全评估或防御研究。

---

## 0. 测试环境准备

- **越狱设备**：checkra1n / palera1n（A11 以下）、Dopamine / Trollstore（较新 iOS）。
- **非越狱补充**：iOS 模拟器（限 x86_64/arm64 simulator slice）、对 IPA 重签后用 AltStore/Sideloadly 旁载。
- **代理/抓包**：Burp Suite、mitmproxy、Charles、Proxyman。
- **动态插桩**：Frida、Objection、r2frida。
- **静态/反编译**：Hopper、Ghidra、IDA Pro、class-dump、Cutter。
- **文件系统访问**：Filza、scp over USB（iproxy + ssh）。

---

## 1. 侦察与信息收集（Recon）

| 目标 | 方法 |
| --- | --- |
| 获取 IPA | App Store 解密：frida-ios-dump、bagbak、Iridium；公司分发包则直接拿 enterprise IPA |
| 元数据 | 解压 IPA → `Payload/<App>.app/Info.plist`，查看 `CFBundleURLTypes`、`NSAppTransportSecurity`、`UIBackgroundModes`、associated domains（`com.apple.developer.associated-domains`） |
| 入口面 | URL schemes、Universal Links、Share Extension、Widget、Siri Shortcut、App Clip、Keyboard Extension |
| 第三方 SDK | 看 `Frameworks/` 目录、`embedded.mobileprovision`、SBOM；查 SDK 已知 CVE |
| 后端 API | 字符串搜索 `https://`、JWT、API key、Firebase 配置 |

---

## 2. 静态分析（Static Analysis）

1. **二进制脱壳**：App Store 包是 FairPlay 加密的，需在越狱机上 dump 解密后的 Mach-O。
2. **类与方法导出**：`class-dump`、Hopper 提取 Objective-C runtime 元数据；Swift 用 `swift-demangle` + Ghidra 还原。
3. **敏感字符串/常量**：`strings`、`rabin2 -z`，关注硬编码 secret、私钥、加密 IV、调试开关、超管账号。
4. **编译保护检查**：是否启用 PIE、ARC、Stack Canary、bitcode、`-fstack-protector-all`；可用 `otool -hv` / `otool -Iv`。
5. **Entitlements & Plist 配置**：`codesign -d --entitlements :- App.app` 看 keychain-access-groups、associated domains、app groups。
6. **资源审计**：JS bundle（React Native / Cordova）、Lua、Flutter snapshot（Reflutter）、Unity Mono/IL2CPP。

---

## 3. 动态分析与 Runtime 操纵

### 3.1 Frida / Objection

- Hook Objective-C 方法：`ObjC.classes.ClassName["- method:"].implementation = ...`
- Hook Swift：基于 mangled name 或地址偏移；Frida 14+ 支持部分 Swift runtime。
- 常用脚本：`objection -g <app> explore`，内置 jailbreak/SSL pinning bypass、keychain dump、UI 截屏。

### 3.2 调试器附加

- LLDB + debugserver（越狱机），`process attach -p`，定位反调试调用。
- Cycript（老旧但仍有用）做交互式 Objective-C 注入。

### 3.3 方法替换 / Swizzling

通过 Frida 或 MobileSubstrate tweak 替换关键函数：`-[NSURLSession dataTaskWithRequest:]`、`SecTrustEvaluate`、`-[NSString isEqualToString:]` 等。

---

## 4. 越狱检测绕过（Jailbreak Detection Bypass）

常被检测的指标与对应绕过：

| 检测点 | 绕过方法 |
| --- | --- |
| `/Applications/Cydia.app`、`/private/var/lib/apt` 等路径 | Hook `stat`/`access`/`fopen` 返回 ENOENT |
| `fork()` / `system()` 可调用 | Hook 系统调用返回 -1 |
| 写入 `/private/` 测试 | Hook `NSFileManager createFileAtPath:` |
| URL scheme `cydia://` | Hook `-[UIApplication canOpenURL:]` |
| dylib 注入检测（`_dyld_image_count`）| Hook dyld API，过滤越狱相关 image 名 |
| sysctl `P_TRACED` | Hook `sysctl`/`ptrace` 返回值 |

工具：Liberty Lite、A-Bypass、Shadow、Objection 的 `ios jailbreak disable`。

---

## 5. 网络通信攻击

### 5.1 抓包与中间人

- 设备装 CA 证书 → 设置中"信任根证书"。
- iOS 14+ 对系统级代理仍尊重，但很多 app 用 `URLSession` + 自带 pinning。

### 5.2 SSL Pinning 绕过

- **方法 A**：Frida 脚本 hook `SSL_CTX_set_verify`、`SecTrustEvaluateWithError`、`NSURLSession:didReceiveChallenge:`。
- **方法 B**：Objection 的 `ios sslpinning disable`。
- **方法 C**：针对 TrustKit / AFNetworking pinning，patch 配置字典或证书 hash。
- **方法 D**：低层用 `nehelper` + 自签 IPSec/TLS 拦截；或对 BoringSSL 静态打补丁后重签。

### 5.3 协议层攻击

- 重放与篡改请求（HMAC/签名是否绑定时间戳、nonce）。
- IDOR、越权、超额返回字段。
- WebSocket / gRPC：用 mitmproxy 的 grpcurl 或自写 plugin。
- 推送：APNs payload 注入（如果设备已 enroll 且后端无校验）。

---

## 6. 本地数据存储

| 存储位置 | 攻击要点 |
| --- | --- |
| `Documents/`、`Library/Caches/` | 明文敏感数据、SQLite（含 WAL 历史）、未清理的日志 |
| `NSUserDefaults` (`Library/Preferences/*.plist`) | 错把 token、PIN 放在 plist |
| Keychain | `keychain-dumper`、Objection `ios keychain dump`；检查 `kSecAttrAccessible` 是否过宽 |
| Core Data | dump .sqlite 看是否加密 |
| iCloud / CloudKit | 同账号多端的数据同步泄露 |
| Pasteboard | 跨 App 读取（iOS 14 起有提示但仍可滥用） |
| Screenshots | 后台截屏（多任务卡片）泄露敏感信息，看是否实现 `applicationWillResignActive` 遮罩 |
| Backup | `idevicebackup2` 无密码备份；检查 `NSFileProtectionComplete` 是否设置 |

---

## 7. IPC / 入口面攻击

- **URL Scheme 滥用**：构造恶意 deeplink 触发未授权操作（转账、绑定账号、打开 webview 加载攻击者 URL）。
- **Universal Links**：`apple-app-site-association` 配置错误时被劫持；或 webview 不校验 host。
- **App Groups / Shared Container**：通过另一个同 group 的 app 读写共享数据。
- **Pasteboard**：通用剪贴板跨设备读取。
- **WebView**：`WKWebView` 启用 `javaScriptEnabled` + `allowFileAccessFromFileURLs`，或 `evaluateJavaScript:` 注入；JS Bridge 没做 origin / 命令白名单导致 RCE-on-device。
- **Document/Share Extension**：恶意文件触发解析器漏洞（图片、PDF、字体）。

---

## 8. 认证、会话与授权

- Token 生命周期：是否绑定设备指纹、是否在登出/挂起时清除。
- 生物识别：`LAContext evaluatePolicy` 仅做 UI 校验，无 Secure Enclave 绑定 → Frida hook 直接 `success=YES`。
- OAuth/OIDC：PKCE 缺失、redirect_uri 校验弱、state 复用。
- 设备绑定：UUID 是否随便、Keychain 数据是否随 iCloud 钥匙串同步泄漏到攻击者设备。
- 多因素：短信、邮件 OTP 节流不足；recovery flow 越权重置。

---

## 9. 反调试 / 反篡改绕过

- `ptrace(PT_DENY_ATTACH)`：hook `ptrace` 或在 `__RESTRICT` 段移除。
- `sysctl` 检查 `P_TRACED`：hook `sysctl` 改写返回结果。
- `getppid() != 1` 检查：返回 1。
- 代码完整性 / `__TEXT` checksum：定位校验函数后 NOP；或在内存解密后再修改。
- 时间检查（防慢速逐指令调试）：hook `mach_absolute_time`。
- 反 Frida：扫描 `frida-agent`、端口 27042、`gum-js-loop` 线程名 → 改名/隐藏端口、用 `frida-gadget` 重打包。

---

## 10. 内存与加密相关

- Heap/keychain 数据驻留：`fridump` / `Bagbak` dump 后搜 AES key、token。
- 弱加密：硬编码 AES key、ECB 模式、自己实现的 RNG。
- 内存 dump 时机：登录后、解锁后立刻 dump 容易拿到明文凭证。
- Secure Enclave / CryptoKit：检查是否真的把私钥放进 SE，还是仅放 keychain。

---

## 11. 业务逻辑与客户端信任

- 价格、积分、优惠券计算在客户端 → 改包绕过。
- 客户端做风控（设备指纹、签名）→ patch 后绕过。
- 防作弊：游戏类还要看 GameKit / 反外挂 SDK（Kochava、AppsFlyer、自研）。
- 服务端是否冗余校验是判定严重性的关键。

---

## 12. 供应链 / 第三方组件

- 已知 CVE：旧版本 AFNetworking、Realm、SQLCipher、libcurl、OpenSSL。
- Dynamic config：远程下发的 JS/Lua/规则文件未签名 → 中间人替换即 RCE-in-app。
- Crash 上报、A/B 测试 SDK：是否上报敏感信息。

---

## 13. 重打包与分发攻击（含恶意克隆）

- 解密 → 修改 → 用 `ldid` / `codesign` 重签 → 通过企业证书或 TrollStore 分发。
- 注入 `frida-gadget.dylib` 做长期持久化插桩。
- 适用场景：恶意克隆 app、植入键盘记录、伪装登录页钓鉴权 token。

---

## 14. 物理 / 侧信道

- 多任务截屏、锁屏通知预览泄漏。
- 智能助理（Siri）从锁屏读取受保护数据。
- 自动填充：Universal Links 配置错误导致密码自动填给攻击者域名。
- USB Restricted Mode、Lockdown Mode 影响测试可行性。

---

## 15. 报告时建议关注的严重性维度

1. **可达性**：需要越狱？需要物理接触？需要诱使用户安装恶意 app？
2. **影响**：账号接管、资金损失、PII 泄露、设备控制。
3. **持久性**：一次性 vs. 持久化（dylib 注入、profile install）。
4. **可检测**：是否触发服务端风控、是否会被 MDM 发现。

---

## 16. 速查清单（最小可执行集）

- [ ] dump 解密 IPA + class-dump + 关键字符串扫描
- [ ] Objection / Frida 越狱 & SSL pinning 一键 bypass
- [ ] mitmproxy 抓全量流量并重放
- [ ] Keychain / Documents / NSUserDefaults dump
- [ ] URL scheme & Universal Link fuzz
- [ ] WebView JS Bridge 命令枚举
- [ ] 业务逻辑端到端越权测试
- [ ] 反调试/反越狱有效性验证
- [ ] 第三方 SDK 版本 & CVE 比对
- [ ] 备份 (`idevicebackup2`) + 截图 / 剪贴板检查

---

## 参考资料

- OWASP Mobile Application Security Testing Guide (MASTG)
- OWASP MASVS
- Apple Platform Security Guide
- Frida / Objection / r2frida 官方文档
