# google转发管理（开源免费无限版 · v1.3.3）

[![Version: v1.3.3](https://img.shields.io/badge/Version-v1.3.3-0ea5e9.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Concurrency: Unlimited](https://img.shields.io/badge/Concurrent%20Windows-%E2%88%9E%20Unlimited-f59e0b.svg)](#)
[![Proxy: HTTP / SOCKS5 / Residential](https://img.shields.io/badge/Proxy-HTTP%20%7C%20SOCKS5%20%7C%20Webshare-6366f1.svg)](#)
[![Platform: HTML5 + Windows x64](https://img.shields.io/badge/Platform-HTML5%20%7C%20Windows%20x64-0284c7.svg)](#)

> **100% 免费开源、纯本地运行、零限制无限提取 Google Antigravity Refresh Token (RT) 与台子号池自动补号调度工作台。**  
> 没有任何登录墙、卡密收费、提取次数限制、设备绑定或云端服务器依赖——任何人打开网页版即可免费使用，或下载单个 `google转发管理.exe` 开启 **∞ 无限制自动并发窗口** 与 **直接接入代理 IP 登录**。

---

## 🌟 核心产品优势

### 1. 真正免费开源 · 零限制无限提取 RT
- **MIT 协议全量开源**：前端网页、Go 引擎源码、单元测试与打包脚本全部公开透明，支持自行审查与编译；
- **零门槛即开即用**：无账号注册、无卡密扣费、无提取次数配额、无硬件设备数限制；
- **HTML + EXE 双形态同步交付**：跨平台纯单文件 `index.html` 与 Windows 独立单文件 `google转发管理.exe`（免装 Python/Node/依赖库，双击即弹暗黑独立桌面控制台）。

### 2. ∞ 无限制自动并发窗口（v1.0.1 全面解除上限）
- **默认无限并发**：v1.0.1 默认开启 **`∞ 无限制自动并发窗口`**（也可在右上角按机器配置自由切换 5 / 10 / 20 / 50 限流档位）；
- **一键全队列拉起**：粘贴批量账号队列后点击 **「🚀 一键全部自动并发开窗」**，系统自动错峰并发拉起全部独立隔离 Chrome 窗口并自动平铺排布；
- **默认不自动关闭谷歌浏览器 & 随时一键重新打开（v1.1.3 新增）**：授权完成、模型探活异常（如 `0/2`）或超 5 分钟等待期时，默认**保留隔离 Chrome 窗口、登录态与专属代理转发**；任意窗口卡片均提供 **「🌐 重新打开浏览器」**（置顶或用原登录态/代理重开）、**「🔄 重新授权提取 RT」**（保留已登录态直接再提 RT）与手动 **「关闭浏览器」** 按钮；
- **内核级零残留隔离**：每个窗口拥有独立临时 `--user-data-dir`、独占回环 OAuth 回调端口（固定池用满自动扩展系统临时端口，永不枯竭）与独立 **Win32 Job Object（`KILL_ON_JOB_CLOSE`）**，仅在手动关闭或退出程序时由 Windows 内核强清整棵浏览器进程树与缓存，零僵尸进程、零 Cookie 串号。

### 3. 直接接入任意代理 IP 进入登录（HTTP / SOCKS5 / 账密 · 零弹窗）
- **全格式直连即用**：无需安装任何 Chrome 扩展，原生内置本机透明认证转发器（支持 HTTP CONNECT + RFC 1928/1929 SOCKS5 远程 DNS 解析），Chrome **绝不弹出代理账密验证框**：
  - `ip:port`（无密 / IP 白名单代理）
  - `ip:port:user:pass`
  - `user:pass@ip:port`
  - `http://[user:pass@]host:port` / `https://...`
  - `socks5://[user:pass@]host:port` / `socks5h://...`
- **三种灵活接入方式自由组合**：
  1. **单窗口直连 IP**：在授权台直接填入一个代理 IP，支持先点 **「测试连通」** 实测真实出口 IP、地区与延迟，再直接拉起浏览器登录；
  2. **按账号行一对一绑定专属 IP**：在批量队列最后一列直接附带该账号专属代理（`邮箱----密码----2FA----socks5://user:pass@ip:port`），精准实现一账号一专属 IP；
  3. **自定义代理 IP 池 + Webshare 美国住宅池全局去重**：支持批量导入自己的 HTTP/SOCKS5 代理列表（DPAPI 加密存储），或接入 Webshare 美国住宅池，按窗口自动轮询探活并基于真实出口 IP 永久去重。

### 4. 极速两步登录提取 RT + Win32 UIA 智能托管（v1.1.4 流程优化）
- **零 CDP 指纹特征**：不使用 Selenium / Playwright / CDP 远程调试端口，底层通过原生 Windows UI Automation (UIA) + `SendInput` 驱动真实 Chrome/Edge，降低风控触发概率；
- **跳过 Cloud Shell 直达 RT 提取 + 母/子账号角色锁定防误删（v1.1.4 ~ v1.1.5 升级）**：登录谷歌账号成功后**不再跳转 `console.cloud.google.com/welcome/new?cloudshell=true`**，直接显示 **「✓ 登录完成」** 并支持即时设置该账号为 **「👑 母账号（自动锁定防误删）」** 或 **「🧩 子账号」**；母账号自动锁定保护，批量清理失效自动跳过母账号，移除或解锁母账号均强制执行 **勾选确认 + 手动输入完整邮箱** 的前后端双重二次确认；
- **智能资格检测 & `VALIDATION_REQUIRED` 一键隔离解锁闭环（v1.2.0 新增）**：提取 RT 后执行单次轻量 `loadCodeAssist` 检测（不狂刷 `generateChat` 500 噪声）；若命中 Google `VALIDATION_REQUIRED` 需人工验证锁，**自动在原已登录隔离浏览器打开最新未过期验证页**，被动监听 `auth_success_gemini` 验证成功页并在完成后**自动执行 `onboardUser` 激活与四维体检**；本地账号库同样提供 **「🔓 隔离解锁」** 按钮与 **「🔓 需验证锁」** 筛选。

### 5. 台子专用三合一「直接给 RT 秒上号 + 挂 1 补 1 自动切号」
- **直接给 RT 就能上号**：支持批量粘贴纯 `1//...`、`邮箱----1//...` 或 CLIProxyAPI JSON，5 线程并发验活查额度后自动补满在役槽位；
- **OpenAI 兼容转发网关 (`/v1/chat/completions` & `/v1/models`)**：支持流式 SSE 与非流式，遇到 `429 / 403 / 401` 额度耗尽、禁用或封号时，**同一次请求内无感秒切下一个热备 RT 重试**，前端业务零中断；
- **5h 冷却自动回池 vs 封禁永久淘汰**：区分 5h 额度耗尽（到期自动恢复回热备复用）与周额度耗尽 / 禁用 / 封号（永久淘汰并触发补号）；
- **CLIProxyAPI 目录热替换 & 供号 API / Webhook**：自动维护目标目录 `kp_slot_*.json`（挂旧删旧、补新写新），同时提供 `/api/platform/*` 供号接口与 HMAC-SHA256 签名换号/低库存 Webhook 推送。

### 6. 母子家庭组额度管理 + 四维真存活体检 + 自定义 5H 阈值自动推号 + 上不了号网站情况诊断（v1.1.2 升级）
- **四维真存活与精细额度体检（对标 Antigravity-Manager）**：
  - 修正配额端点严格走 `Daily → Sandbox`（杜绝回退 Prod 导致的 Gemini 额度反转）；
  - 双接口联动同时获取 **5H 额度、周额度、Claude / Gemini Pro / Flash 模型分组进度条** 与 **实时 5H 刷新倒计时（精确到分钟）**；
  - 内置数据面最小推理封禁探针（`v1internal:generateContent` + `Connection: close`），精准识别 **`真存活`**、**`TOS 封禁/禁用`**、**`需人工验证锁（附验证链接不误杀）`**、**`被踢出家庭组（paidTier 降为 FREE）`** 与 **`RT 吊销`**。
- **批量账号 JSON / NDJSON 一键提交 / 导出（兼容 `agy.bykey.ai` Open API，无需密码与 2FA）**：
  - 只需粘贴纯 `1//...` RT、JSON 数组或逐行 NDJSON（支持每行独立 `proxy_url`），程序自动反查 Google 邮箱并封装标准 `[{"email":"...","refresh_token":"1//...","proxy_url":"选填"}]` 批量 JSON，支持一键调用 `POST /open/v1/intake/batches` 上号或一键复制粘贴提交。
- **三触发自动推号调度引擎（全局 + 单母号自由配置 5H 阈值，不再固定 5%）**：
  - **可自定义 5H 额度阈值（1%~100%，全局默认 20%，单母号支持独立覆盖）**：无论异常补号还是空闲自动推号，抽取备用 RT 前均先做四维体检与 5H 额度校验，**自动跳过封禁/踢组/吊销/低 5H 额度号**，确保推上去的必定是健康高额 RT；
  - **触发 ① 异常中断秒补**：母号家庭组子号若在中途被**禁用/封号**或**踢出家庭组**，且剩余 5H 额度 **`≥ 设定阈值`**，立即抽取下一条健康备用 RT 顶上（若低于阈值则绝不浪费新子号）；
  - **触发 ② 母号空闲高 5H 主动推号**：母号当前空闲、待命队列非空且母号 5H 额度 **`≥ 设定阈值`** 时，每周期自动主动抽取下一条健康 RT 推送上号；
  - **触发 ③ 5H 刷新前提前 N 分钟自动上子号**：支持全局 + 单母号独立设置提前分钟数（如剩余 `10 分钟` 刷新 5H 额度时自动上子账号，每周期严格仅触发一次无缝衔接）。
- **上不了号实时提示当前网站情况（v1.1.2 新增）**：
  - 每次上号失败（自动补号、手动推号或批量提交）或点击 **「🩺 检测网站状态」** 时，自动探测并展示目标网站当前情况：精准区分 **`正常收号中`**、**`缺口已满/冷却中（附下次可申领倒计时）`**、**`暂停收号（无开放批次）`**、**`Cloudflare 人机拦截`**、**`鉴权失败/无权限`**、**`网站限流 (429)`**、**`网站维护/5xx 异常`** 与 **`网站无法连接（超时/DNS/TLS）`**；
  - 当因网站端异常导致上不了号时，**自动将已抽取的健康备用 RT 退回队列头部绝不丢失**，并在批量提交框内同步保留可一键复制的标准批量 JSON。
- **精确额度守恒与重置 29 模型门禁**：1 母号 + 5 一次性子号精确守恒统计，重置 / 周刷新自动提醒验证全量 29 个模型通过后再放量。

### 7. 企业级本地隐私安全架构
- **100% 本地零遥测**：无任何外部统计、无云端账号库、无私人密钥内置；
- **一键原地在线更新 + 增量合并备份迁移（v1.3.0 新增）**：右上角点击 **「⬆ 检查更新」** 即可校验 SHA-256 并原地原子替换 `.exe` 自动重启，更新前自动备份 DPAPI 库、**100% 保留全部本地账号、锁定母号与配置**；账号库支持 **AES-256-GCM 加密备份导出** 与 **非破坏性增量合并导入**（同邮箱原地更新，绝不清空原有数据、绝不解锁已锁定母账号）。

---

## 📊 两种免费形态对比

| 核心能力 | 🌐 单文件开源 HTML 版（`index.html`） | 💻 开源免费 `.exe` 全能桌面版（`v1.3.0`） |
| :--- | :---: | :---: |
| 零登录 / 零卡密 / 无限次提取 RT | ✅ 支持（浏览器纯 JS PKCE S256） | ✅ 支持（自动监听本地回调免粘贴） |
| **∞ 无限制自动并发隔离 Chrome 窗口** | 手动多开浏览器 | ✅ **默认 ∞ 无限制自动并发 + Win32 Job 清理** |
| **直接接入代理 IP 登录（HTTP / SOCKS5 / 账密）** | 配合浏览器代理扩展 | ✅ **单条直填 / 按行绑定 / 自定义 IP 池 + Webshare 去重** |
| 批量账号队列 + 动态 2FA 自动填充 | ✅ 浏览器内存实时计算 2FA | ✅ Win32 UIA 后台自动填邮箱/密码/2FA + 验证码自动暂停 |
| 台子号池补号（OpenAI 网关 + 目录热替换 + Webhook） | 支持导出 CLIProxyAPI JSON | ✅ `/v1/chat/completions` 无感切号 + `kp_slot_*.json` 热同步 |
| 母子家庭组额度（1 母 + 5 一次性子号 + 29 模型验活） | ✅ 本地守恒追踪与提醒 | ✅ 自动监测重置/周刷新 + 一键实测全 29 模型门禁 |
| 本地安全存储 | 浏览器 `localStorage` | ✅ Windows DPAPI 硬件加密（落盘零明文） |

---

## 🚀 快速开始

### 方式 A：直接使用开源 HTML 网页版（跨平台免安装）
1. 在线访问本仓库的 **GitHub Pages**（`https://jiuxukeji.github.io/google-rt-manager/`），或下载仓库后直接双击根目录 **`index.html`**；
2. 在 **「⚙ 第 0 步：配置 Google OAuth 客户端参数」** 填入您的 Google Desktop OAuth `Client ID` 与 `Client Secret`（开源仓库零内置密钥，仅保存在您的本机浏览器 `localStorage`）；
3. 点击 **「① 登录谷歌账号」** → 登录完成后点 **「② 生成并打开 RT 提取授权链接」** → 粘贴浏览器回调地址即可无限提取 RT；
4. 支持实时 2FA 计算、母子家庭组额度追踪，以及一键导出 **CLIProxyAPI JSON / CSV**。

### 方式 B：下载无限制开源 `google转发管理.exe`（Windows 10/11 x64）
1. 前往本仓库 **[Releases (v1.3.0)](../../releases)** 或 `releases/google转发管理.exe` 下载单个 `.exe`；
2. **双击直接运行**（无需任何运行库或补丁），自动弹出独立桌面控制台（`http://127.0.0.1:5399/`）；
3. 首次在界面 **「⚙ Google OAuth 客户端配置」** 填入 `Client ID` 与 `Client Secret`（DPAPI 加密保存于本机），或启动时通过 `--client-id` / `--client-secret` 或环境变量 `AG_OAUTH_CLIENT_ID` / `AG_OAUTH_CLIENT_SECRET` 传入；
4. 支持以下常用代理直连格式（授权台单条直填 / 批量队列尾列 / 自定义代理池通用）：
   ```text
   198.51.100.10:8080
   198.51.100.11:8080:proxyuser:proxypass
   user:pass@198.51.100.12:8888
   http://user:pass@proxy.example.com:8000
   socks5://user:pass@198.51.100.13:1080
   ```
5. 命令行可选参数：
   ```powershell
   # 默认即是 0（∞ 无限制自动并发窗口）
   .\google转发管理.exe --port 5399 --max-windows 0

   # 如需按机器性能手动限流（例如限制 15 窗口）、指定 OAuth 参数或开启无头后台网关模式：
   .\google转发管理.exe --max-windows 15 --proxy http://127.0.0.1:7890 --headless
   ```

---

## 🛠️ 从源码自行编译（可复现构建）

环境要求：Windows 10/11 x64 + Go 1.22+

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

脚本将依次执行 `go vet ./...`、`go test ./...` 并编译纯净无窗口黑框的 `releases/google转发管理.exe`。

---

## 📁 仓库结构

```text
.
├── index.html                   # 单文件开源 HTML5 工作台（可直接部署 GitHub Pages）
├── releases/
│   └── google转发管理.exe        # v1.0.1 免费无限制 Windows x64 独立可执行程序
├── src/                         # 完整 Go 源码 + 嵌入式 WebUI + 完整单元测试/验收测试
│   ├── main.go                  # 本地引擎与 HTTP/OpenAI 网关入口 (v1.0.1)
│   ├── sessions.go              # ∞ 无限自动并发窗口调度 + OAuth 回调与超时回收
│   ├── proxy_forwarder.go       # HTTP/SOCKS5 透明认证转发器 + 多格式直连 IP 解析
│   ├── webshare_local.go        # 自定义 IP 池与 Webshare 美国住宅池探活去重
│   ├── autopilot_windows.go     # Win32 UIA 零指纹自动填充与验证码暂停守护
│   ├── platform_pool.go         # 台子 RT 号池自动切号网关 + CLIProxyAPI 热同步
│   ├── family_pool.go           # 1 母号 + 5 一次性子号额度守恒与 29 模型门禁
│   ├── vault_windows.go         # Windows DPAPI 硬件加密本地存储
│   └── webui/                   # 嵌入式本地桌面端 HTML/CSS/JS
├── build.ps1                    # 一键静态检查 + 测试 + 编译脚本
├── LICENSE                      # MIT 开源许可证
└── README.md
```

---

## 📄 开源协议

基于 [MIT License](./LICENSE) 开源发布，免费用于个人学习、自动化测试与合规账号资产管理。
