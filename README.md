# SSRFinder — Burp Suite Extension

> Version 1.0 &nbsp;|&nbsp; Jython 2.7 &nbsp;|&nbsp; Burp Suite Extender API

一款用于 Burp Suite 的 **SSRF（服务端请求伪造）被动扫描**插件。自动监控 Proxy 流量，识别潜在的 SSRF 参数并发送带有唯一回显标识的测试请求，帮助安全测试人员快速发现 SSRF 漏洞。

---

## 功能特性

### 两种回显模式

| 模式 | 标识方式 | Payload 示例 |
|------|---------|-------------|
| **域名模式** | 递增数字子域名 | `1.callback.dnslog.cn`、`2.callback.dnslog.cn` |
| **IP 模式** | 递增数字路径 | `http://1.2.3.4:8080/1`、`http://1.2.3.4:8080/2` |

### 智能格式保持

插件会自动检测原始参数值的格式，生成相同格式的 Payload，避免因格式不匹配导致测试失败：

| 原始参数值 | 域名模式 Payload | IP 模式 Payload |
|-----------|-----------------|----------------|
| `abc.com` | `1.dnslog.cn` | `1.2.3.4/1` |
| `http://abc.com/api` | `http://1.dnslog.cn/` | `http://1.2.3.4/1` |
| `https://abc.com` | `https://1.dnslog.cn/` | `https://1.2.3.4/1` |
| `//cdn.example.com` | `//1.dnslog.cn/` | `//1.2.3.4/1` |
| `ftp://files.corp` | `ftp://1.dnslog.cn/` | `ftp://1.2.3.4/1` |
| `\\fileserver\share` | `\\1.dnslog.cn\` | `\\1.2.3.4\1` |

### 多维度参数值识别

不仅通过参数名识别，还通过参数值的格式进行智能匹配：

- **绝对 URL**：`http://`、`https://`、`ftp://`、`gopher://`、`dict://`、`file:///` 等任意协议
- **协议相对 URL**：`//example.com/path`
- **UNC 路径**：`\\server\share`（SMB SSRF / NTLM Relay）
- **IPv4 地址**：`10.0.0.1`、`192.168.1.1:8080`
- **IPv6 地址**：`[::1]`、`[2001:db8::1]:443`
- **localhost**：`localhost`、`localhost:3000/api`
- **域名:端口**：`internal.server:8080`
- **裸域名**（TLD 白名单校验）：`evil.com`、`api.internal`
- **@ 绕过格式**：`user@evil.com:8080`、`user@evil.com/admin`
- **邮箱排除**：`admin@example.com` 等纯邮箱地址自动排除，不会误报

### 多参数类型

- URL 查询参数（`?key=value`）
- POST 表单参数（`application/x-www-form-urlencoded`）
- JSON Body 参数（`application/json`，支持任意深度嵌套递归扫描）

### 黑白名单（支持通配符）

灵活控制扫描范围，支持 `*` 通配符：

| 规则 | 匹配 | 不匹配 |
|------|------|--------|
| `*.example.com` | `sub.example.com`、`a.b.example.com` | `example.com` |
| `example.com` | `example.com`（精确匹配） | `sub.example.com` |
| `*example*` | `myexample-site`、`example.com` | — |
| `*.*.cn` | `a.b.cn` | `single.cn` |
| `10.0.*` | `10.0.1.1`、`10.0.255.3` | `10.1.0.1` |

- **黑名单优先级高于白名单**
- 白名单留空表示扫描所有域名

### 请求/响应数据包记录

- 日志表格记录每次测试的序号、方法、URL、参数名、Payload、响应状态码、时间
- 点击任意行可通过 Burp 内置消息编辑器查看完整的请求和响应数据包
- 支持清空日志和清空去重缓存

### 其他

- **去重机制**：相同 `(Host, Path, 参数名, 参数类型)` 的组合只测试一次
- **并发控制**：最多 10 个并发测试线程
- **安全隔离**：仅监听 Proxy 流量，不会对自身发出的测试请求产生循环扫描
- **60+ 内置参数名**：覆盖 `url`、`redirect`、`callback`、`fetch`、`proxy`、`webhook` 等常见 SSRF 参数

---

## 安装

### 环境要求

- Burp Suite Professional / Community
- Jython 2.7 Standalone JAR（[下载地址](https://www.jython.org/download)）

### 安装步骤

1. **配置 Jython 环境**
   - 打开 Burp Suite → `Extender` → `Options`
   - 在 `Python Environment` 中选择 Jython Standalone JAR 文件路径

2. **加载插件**
   - 打开 Burp Suite → `Extender` → `Extensions` → `Add`
   - Extension Type 选择 **Python**
   - Extension File 选择 `SSRFinder.py`

3. 加载成功后，Burp 顶部标签栏会出现 **SSRF Scanner** 标签页

---

## 使用方法

1. 切换到 **SSRF Scanner** 标签页
2. 配置参数：
   - 选择**回显类型**（域名模式 / IP 模式）
   - 填写**回显地址**
     - 域名模式：`callback.dnslog.cn`
     - IP 模式：`1.2.3.4:8080`
   - 按需配置**扫描白名单**和**扫描黑名单**（逗号分隔，支持 `*` 通配符）
3. 点击 **启动扫描**
4. 正常使用浏览器访问目标网站（流量经过 Burp Proxy）
5. 插件自动识别潜在 SSRF 参数并发送测试请求
6. 在日志表格中查看所有测试记录，点击行查看完整请求/响应数据包
7. 登录你的 DNSLog / HTTP Log 平台，检查是否收到回显请求

---

## 界面说明

```
┌─────────────────────────────────────────────────────────┐
│  SSRF 被动扫描配置                                        │
│  回显类型: (●) 域名模式  ( ) IP 模式     [ 启动扫描 ]      │
│  回显地址: [callback.dnslog.cn________________]           │
│  扫描白名单: [*.target.com____________________]           │
│  扫描黑名单: [*.gov.cn, *.edu.cn______________]           │
│  [ 清空日志 ] [ 清空缓存 ]  状态: 运行中 | 记录: 42        │
├─────────────────────────────────────────────────────────┤
│  #  │ Method │ URL           │ Param │ Payload  │ Status │
│  1  │ GET    │ /api/fetch    │ url   │ 1.dns…   │ 200    │
│  2  │ POST   │ /webhook      │ JSON:…│ 2.dns…   │ 302    │
├─────────────────────────────────────────────────────────┤
│  [ Request ]  [ Response ]                               │
│  完整请求/响应数据包查看器 (Burp MessageEditor)             │
└─────────────────────────────────────────────────────────┘
```

---

## 注意事项

- 本插件需要配合外部 DNSLog / HTTP Log 回显平台使用（如 dnslog.cn、Burp Collaborator、ceye.io 等）
- 建议合理配置黑白名单，避免对无关站点发送测试请求
- 插件仅在 Burp Proxy 拦截到请求时触发扫描，需确保目标流量经过 Proxy
- 清空缓存后，已扫描过的参数会被重新测试

---

## 文件结构

```
├── SSRFinder.py   # 插件主文件
├── README.md                 # 中文说明文档
└── README_EN.md              # English documentation
```

---

## License

MIT License
