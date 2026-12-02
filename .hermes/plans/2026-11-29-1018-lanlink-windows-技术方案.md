# LanLink（暂名）— 局域网互传 + 好友在线状态 技术方案（Windows 版）

> 状态：**待拍板**　｜　版本：v0.1 方案　｜　日期：2026-11-29
> 目标平台：**Windows 10/11 x64 only**（不做 macOS/Linux）
> 实现方式：Python 后端 + WebView2 原生窗口；单进程、单 exe（后期打包）

---

## 1. 现状盘点（本机实测，非估计）

| 项 | 实测结果 | 对方案的影响 |
|---|---|---|
| 局域网地址 | 以太网 `192.168.1.85`；WLAN 为 APIPA `169.254.x`（未连） | 主用有线；换网络后 IP 会变 → 身份不能绑 IP |
| 防火墙 | Domain/Private/Public **三档全部 Enabled** | 首次监听必然被拦；这是"跑不通"的第一大原因 |
| 磁盘 | C: 32G 可用(85% 占用)、D: 24G 可用(92%) | 空间紧 → 排除 Electron(200MB+)、排除拉 Rust 工具链(2~3GB) |
| 磁盘写速 | `dd` 512MB → **3.6 GB/s**（NVMe，含页缓存） | 磁盘不是瓶颈，网络才是 |
| 本机 HTTP 服务栈上限 | uvicorn + FileResponse 回环 **112 MiB/s**（512MB/4.58s） | ≈940Mbps，千兆网理论 118MB/s → Python 栈刚好够，无余量 |
| Python | 系统 3.14.9，pip 指向 3.11（环境已歪） | 不碰系统 Python；用 uv 建 3.12 独立 venv |
| 依赖可用性 | uv 0.12.9 建 3.12.14 venv + 清华镜像装 fastapi 0.165 / uvicorn 0.55 **成功** | 选型可行，已实测 |
| Tailscale | 已装，本机 100.67.220.120 | v0.3 白送"跨网段/外网"能力，无需自建中继 |

## 2. 需求边界

**做**：局域网内 Windows 机器之间 ①看对方在不在线 ②按 IP 加好友 ③互发文件（含大文件、断点续传）④极简文本消息。
**不做**：见第 10 节"不做清单"。

## 3. 技术选型（Windows 版）

**推荐：Python 3.12 + FastAPI/uvicorn + pywebview(WebView2) + SQLite**

| 候选 | 体积 | 优点 | 否决理由 |
|---|---|---|---|
| **Python + pywebview** ✅ | 打包 ~25MB | 用你已经有的 WebView2；无 Rust 无 npm；前后端一门语言；手机浏览器也能开同一套 UI | 需要 PyInstaller 打包，偶发杀软误报 |
| Tauri v2 | ~8MB | 你有 SSHBox 经验，最像原生 | 需要 Rust 工具链 2~3GB + 编译慢；C: 只剩 32G |
| Electron | 150MB+ | 生态最全 | 体积、内存、磁盘都不划算 |
| 纯 stdlib http.server | 0 | 零依赖 | 并发/大文件流式/断点续传都要手搓，省不了时间 |

> 备选逃生门：若 v0.1 实测 LAN 传输 < 70MB/s，把传输通道从 FastAPI 换成 **raw socket + `socket.sendfile()`**（Windows 走 TransmitFile），控制面仍用 HTTP。已留好接口边界。

## 4. 架构

```
┌─────────────── 进程（每台机器一个）───────────────┐
│ pywebview 窗口 ── WebView2 ── http://127.0.0.1:45888 │
│        │                                            │
│        └─ FastAPI (uvicorn, 仅绑 0.0.0.0:45888)     │
│              ├─ /api/*      控制面（JSON）          │
│              ├─ /xfer/*     数据面（流式+Range）    │
│              ├─ Presence 巡检线程（每 5s）          │
│              ├─ UDP 45889 广播/发现（v0.3）         │
│              └─ SQLite  lanlink.db                  │
└─────────────────────────────────────────────────────┘
```

- 单进程、单实例（命名互斥量 `Global\LanLink`），端口被占自动 +1 并记入广播包。
- 控制面与数据面同端口，省一条防火墙规则。

## 5. 身份与好友

**核心原则：身份 = 设备 UUID，IP 只是路由地址。**

```jsonc
// config.json
{ "device_id": "9f3c…uuid", "device_name": "Z-Desktop",
  "port": 45888, "recv_dir": "D:\\LanLink", "auto_accept": false }
```

```sql
friends(id TEXT PK, name TEXT, ip TEXT, port INT, secret BLOB,   -- 配对时协商的 32B 共享密钥
        last_seen INT, status TEXT, created_at INT)
messages(id, friend_id, dir, body, ts)
transfers(id, friend_id, file_name, size, sha256, state, bytes_done, ts)
```

加好友流程（v0.2 起强制）：
1. A 输入 `192.168.1.86` → `GET /api/ping` 拿到对方 `{id,name,version}`（无鉴权，可匿名探测）。
2. A `POST /api/friend/request`，带自己 id/name/**一次性配对码**（6 位，双方屏幕可见）。
3. B 弹窗显示"A(Z-Desktop, 192.168.1.85) 请求加好友，配对码 482913"，人工确认且码一致 → `POST /api/friend/accept`。
4. 双方用 `HKDF(配对码, 双方id)` 派生 **32B 共享密钥**，之后所有请求带
   `X-LanLink-Auth: <device_id>:<unix_ts>:<HMAC-SHA256(secret, method+path+body_sha+ts)>`，时钟偏差 >60s 拒绝。

## 6. 在线状态

- 每 5s 对在线好友并发 `GET /api/ping`（超时 1s）；连续 2 次失败 → 离线。
- 收到任何带合法 HMAC 的请求 → 刷新 `last_seen`（被动在线）。
- 检测延迟 ≤ 10s；5 个好友 ≈ 1 req/s，可忽略。
- **不做**长连接/WebSocket：跨网段、休眠唤醒、NAT 保活全是坑，收益只有"更快 5 秒"。

## 7. 文件传输（pull 模型）

发送方推 offer，**接收方主动拉取**（接收方掌控落盘、天然支持续传）：

```
A: POST /api/xfer/offer {xfer_id, name, size, sha256, mtime}
B: 弹窗/自动接受 → 200 {token}          # token 一次性、绑定 xfer_id、5min 有效
B: GET  /xfer/{token}?offset=0  → 200 流式 body（8MiB chunk）
   （断开后：GET ?offset=<bytes_done> → 206 Partial Content，续传）
B: POST /api/xfer/complete {xfer_id, sha256}   # 服务端流式校验，一致才 rename .part → 正式名
```

细节（v0.1 就要定死，后补要改存储结构）：
- 落盘先写 `name.part`，完成并校验通过才改名；失败保留 `.part` 供续传。
- 文件名净化：去 `..`/绝对路径/`<>:"|?*`，处理保留名 `CON PRN AUX NUL COM1 LPT1`，去结尾点与空格。
- 同名冲突策略：`name (2).ext` 自动改名（不做覆盖）。
- 接收前检查剩余空间 ≥ size×1.1，不足直接拒绝并提示。
- >4GB 支持：全链路 int64 + 流式，不整体读入内存（Python 侧天然 int，注意别用 `Content-Length` 的 32 位假设）。
- 并发：同时最多 3 条传输，队列 FIFO；每台机器一个 `Semaphore`。

## 8. 安全（Windows 局域网的真实威胁）

| 威胁 | 处理 |
|---|---|
| 同网段任何人往你机器写文件（可写启动目录 → 代码执行） | 只接受**已配对好友**的 offer；接收目录沙箱；文件名净化；不自动打开文件 |
| 明文抓包可读文件内容 | v0.1 文档明说"明文，仅限可信网络"；v0.3 用共享密钥 AES-GCM 加密 chunk（约 20 行） |
| `/api/ping` 被扫描/DoS | 无鉴权但极轻量；每 IP 20 req/s 限流；不返回任何敏感信息 |
| 时钟回拨重放 | HMAC 带 ts + 60s 窗口 + 最近 1000 个 (id,ts) 去重 |
| 路径穿越 | 服务端只用 `xfer_id` 查库取真实路径，**不接受客户端传路径** |

## 9. 版本路线图

| 版本 | 内容 | 验收（可测） |
|---|---|---|
| **v0.1 打通** | 监听 + 手工填 IP 加好友(无鉴权) + 单文件传输 + 进度 + sha256 校验 + 防火墙自检 | 两台 Windows 互传 1GB 文件 sha256 一致；**实测速率 ≥70MB/s**（千兆有线）；被防火墙拦时窗口明确提示而非"连接超时" |
| **v0.2 可用** | 断点续传、多文件队列、文本消息、托盘图标 + 系统通知、好友请求弹窗 + HMAC 鉴权 | 拔网线 30s 后续传成功；陌生 IP 无法推文件；关闭窗口后托盘仍在 |
| **v0.3 好用** | UDP 广播自动发现（免输 IP）、IP 变更自动纠正、Tailscale 跨网段、chunk 加密 | 对方 DHCP 换 IP 后好友列表 30s 内自动恢复绿色 |
| **v0.4 加分** | 手机浏览器响应式 UI、拖拽发送、发送文件夹（打包 zip 流） | 手机传 500MB 照片到 PC 成功 |

## 10. 不做清单（每项一句理由）

- **不做互联网中继/账号体系**：QQ 的核心是中心服务器与账号库，我们要自建就得有公网 VPS + 备案，收益不抵成本；跨网段交给 Tailscale。
- **不做群聊/群文件**：局域网 3~5 台机器，群聊只会增加权限模型复杂度。
- **不做离线消息投递**：对方离线时无接收进程，假装能投递只会制造"发出去了但没到"的错觉 → 明确"离线排队，上线后提示补发"。
- **不做端到端加密（v0.1）**：先用共享密钥做传输层 HMAC；AES-GCM 排 v0.3。
- **不做 macOS/Linux**：用户明确 Windows 版；跨平台成本 > 收益。
- **不做多端消息同步/漫游**：无中心库，同步必然冲突。
- **不做文件版本历史/回收站**：Windows 资源管理器已有。
- **不做开机自启注册表项**：默认不自启，用户需要时用计划任务（避免你反感的"闪黑框"类后台进程）。

## 11. 风险与未验证项（诚实标注）

1. **LAN 实际速率未测**（只有回环 112MiB/s 基线）。回环已接近千兆理论上限，说明 Python 栈无余量；真实链路可能是 60~90MB/s。v0.1 第一件事就是测，不达标走 raw socket 逃生门。
2. **Windows 防火墙**：首次监听会弹"是否允许 python.exe/LanLink.exe 访问网络"。**这需要用户点允许，且必须在"专用网络"上**。若被组策略禁或用户点了取消 → 产品直接不可用。缓解：启动自检（连自己的 `192.168.1.85:45888`，失败即提示 + 给出一条 `netsh advfirewall firewall add rule …` 命令让用户手动执行），绝不静默失败。
3. **pywebview 与 uvicorn 线程模型**：webview 必须占主线程，uvicorn 跑在子线程 + `asyncio` 事件循环。已验证可行但需 v0.1 先跑通最小骨架，否则会卡在"窗口白屏"。
4. **PyInstaller 打包**：WebView2 运行时依赖系统已有组件（Win11 自带；Win10 需装 Evergreen 运行时，和你 SSHBox 的交付问题一样）。杀软误报需实测。
5. **C: 仅 32G 可用**：venv + 打包中间产物建议全部放 `D:\project\lanlink`，`PYINSTALLER` 工作目录显式指定。

## 12. 待拍板（默认值已给，回"按建议"即执行）

| # | 问题 | 默认 |
|---|---|---|
| Q1 | 使用者只有你自己 2~3 台 Windows，还是要给同事/家人装？ | 只自己用 → v0.1 可先不做配对码，v0.2 补 |
| Q2 | "类似 QQ" 到哪一步：仅 文件+在线状态 / 加文本消息 / 加群？ | 文件+在线状态+单聊文本，不做群 |
| Q3 | 是否接受"首次运行需在 Windows 防火墙弹窗点允许"（或手动跑一条 netsh）？ | 接受，做自检提示 |
| Q4 | 技术栈 Python+WebView2（快、25MB）还是 Tauri（像原生、8MB、要 2~3G 工具链）？ | Python+WebView2 |
| Q5 | 手机（S24）要不要现在就能用浏览器传文件？ | 要，v0.1 的 UI 就做响应式，成本近乎为零 |

## 13. v0.1 实施步骤（拍板后按此执行）

1. `D:\project\lanlink` 建仓；`uv venv --python 3.12` + 清华镜像装 fastapi/uvicorn/pywebview/pystray。
2. 骨架：uvicorn 子线程 + pywebview 主线程，窗口加载 `http://127.0.0.1:45888`，`/api/ping` 返回 device_id。
3. 防火墙自检 + 端口占用自动 +1。
4. 好友：手工填 IP → `/api/ping` → 存 SQLite → 列表带在线点（5s 巡检）。
5. 传输：offer/token/流式 GET/Range 续传/sha256 校验/.part 改名。
6. UI：左好友列表、右时间线、拖拽发送、进度条、速率显示（MB/s + 剩余时间）。
7. 验收脚本：本机起两个实例（不同端口/不同 recv_dir）互传 1GB 随机文件，比对 sha256 与实测速率；再在两台真机上复测。
