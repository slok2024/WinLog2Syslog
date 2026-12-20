<img width="962" height="734" alt="image" src="https://github.com/user-attachments/assets/0a0210fc-7d39-4b83-a1f8-428e03e9c0b5" />



# WinLog2Syslog

> Windows 事件日志 → Syslog 转发器，把 Windows 安全/系统/应用日志集中转发到群晖 NAS 日志中心长期留存，满足等保 2.0 审计要求。

一个 Go 编写的 Windows 事件日志采集转发程序，配套一个 Python 图形控制台。支持从 **Windows 7 到 Windows 11**、**Server 2003 到 Server 2025** 的全版本，具备断网缓存补发、自动选内核、等保合规字段留存等能力。

---

## ✨ 特性

- **全版本兼容**：Win7 ~ Win11、Server 2003 ~ 2025；PowerShell 2.0 语法，自动探测 `Get-WinEvent` / `Get-EventLog`
- **等保合规**：默认采集 Security 安全日志（登录 4624/4625、特权 4672、账户变更 4720 等），保留原始时间、主机、来源、事件 ID、级别
- **可靠送达**：TCP 传输 + 发送失败落盘 + 恢复后自动补发，绝不因发送失败丢日志
- **单文件分发**：一个 exe 内含图形控制台、两个内核、默认配置；运行时按架构自动释放并选用对应内核
- **Win7 可运行**：启动器用 Python 3.8 32 位打包，32/64 位系统通吃
- **Windows 服务**：支持安装为开机自启服务，依赖 EventLog 服务，含完整的启停/重启控制

---

## 🚀 快速开始

### 方式一：单文件启动器（推荐）

1. 从 [Releases 页面](https://github.com/slok2024/WinLog2Syslog/releases) 下载 **`WinLog2Syslog.exe`**，放到任意目录
   - 直链：[WinLog2Syslog.exe](https://github.com/slok2024/WinLog2Syslog/releases/download/20261219/WinLog2Syslog.exe)
2. 双击运行，首次会自动释放以下文件到同目录：
   ```
   winlog2syslog_386.exe
   winlog2syslog_amd64.exe
   config.json
   ```
3. 在界面里填写群晖 NAS 的 IP 和端口，点击 **保存配置**
4. 点击 **发送测试** 验证连通性
5. 点击 **安装服务** → **启动服务**，以后台常驻运行

> 安装服务、管理服务需要以**管理员身份**运行。

### 方式二：直接使用内核 exe

```powershell
# 修改 config.json 后，直接前台运行（按回车停止）
winlog2syslog_amd64.exe -config config.json

# 发送一条测试日志
winlog2syslog_amd64.exe -config config.json -test

# 安装并启动为系统服务
winlog2syslog_amd64.exe -config config.json -service install
winlog2syslog_amd64.exe -service start

# 服务管理：start | stop | restart | status | uninstall
```

---

## 🖥️ 系统兼容性

| Windows 版本 | 采集接口 | 内核 | 备注 |
|---|---|---|---|
| Win7 ~ Win11 | Get-WinEvent（自动） | 按架构选 | Win7 默认 PowerShell 2.0 即可 |
| Server 2008 ~ 2025 | Get-WinEvent（自动） | 按架构选 | 含 Server 2025 |
| Server 2003 | Get-EventLog（自动回退） | 386 | 需先装 PowerShell 2.0 + .NET 2.0/3.5 |

内核按系统架构自动选择：

| 系统架构 | 选用内核 |
|---|---|
| 64 位 | `winlog2syslog_amd64.exe` |
| 32 位 | `winlog2syslog_386.exe` |
| 32 位启动器运行在 64 位系统（Wow64） | `winlog2syslog_amd64.exe` |

启动器 PE 头 `Subsystem 5.1`，兼容 XP 以上，因此 Win7 可放心运行。

---

## 📋 群晖 NAS 配置

1. 安装并打开 **Log Center（日志中心）**
2. **接收日志** → 确认有监听规则。每条规则**只能单选一种格式（BSD/IETF）+ 一种协议（UDP/TCP）**
   - 推荐 **TCP + BSD(RFC3164) + 514**，可靠且通用
3. **日志保留策略** → 设为 **180 天以上**（等保硬要求）
4. 建议开启日志存档，指向有冗余的共享文件夹

> ⚠️ **跨网段注意**：如果 Windows 主机与 NAS 不在同一网段，UDP 报文会被静默丢弃（程序显示发送成功但 NAS 收不到）。**跨网段务必使用 TCP**。

验证：在 Log Center **概述**页表格中查找主机名为你配置的 hostname（或你配置的 hostname）、程序名为 `WinEventLog` 的日志行。

---

## ⚙️ 配置说明

`config.json` 示例：

```json
{
  "server": "192.168.1.100",
  "port": 514,
  "protocol": "tcp",
  "format": "rfc3164",
  "facility": 3,
  "hostname": "MY-PC",
  "app_name": "WinEventLog",
  "channels": ["Security", "System", "Application"],
  "exclude_event_ids": [7036, 7045],
  "min_level": 0,
  "poll_interval_sec": 3,
  "reliable": true,
  "spool_dir": "spool",
  "max_spool_mb": 100,
  "legacy_mode": "auto",
  "max_events_per_poll": 500
}
```

| 字段 | 说明 |
|---|---|
| `server` / `port` | 群晖 NAS 的 IP 与 syslog 端口 |
| `protocol` | `udp` / `tcp` / `tls`，**跨网段推荐 tcp** |
| `format` | `rfc3164`（BSD，通用）或 `rfc5424`（IETF） |
| `facility` | syslog facility，3 = daemon |
| `hostname` | 日志中显示的主机名，留空则自动取本机计算机名 |
| `channels` | 采集通道，默认 `Security, System, Application`（**Security 是等保审计核心，勿删**） |
| `exclude_event_ids` | 排除的噪音事件 ID |
| `min_level` | 0=全部；1=严重 2=错误 3=警告 4=信息 |
| `reliable` | `true`=发送失败落盘补发，强烈建议开启 |
| `spool_dir` / `max_spool_mb` | 断网缓存目录与上限 |
| `legacy_mode` | `auto` 自动探测采集接口，一般不用改 |

---

## 🏗️ 工作原理

```mermaid
flowchart LR
    A[Windows 事件日志\nSecurity/System/Application] --> B[Go 内核\n按架构自动选择]
    B --> C{PowerShell 能力探测}
    C -->|Get-WinEvent 可用| D[现代接口]
    C -->|仅 Get-EventLog| E[经典接口]
    D --> F[统一 UTC 时间戳\nRFC3164/5424 封装]
    E --> F
    F --> G{TCP 发送成功?}
    G -->|是| H[群晖 Log Center]
    G -->|否| I[本地 spool 落盘]
    I -->|恢复后补发| H
    H --> J[NAS 留存 180 天+]
```

---

## 🔨 从源码构建

### 内核（Go）

```bash
# Go 1.21+，依赖 golang.org/x/sys
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o winlog2syslog_amd64.exe .
GOOS=windows GOARCH=386   go build -ldflags="-s -w" -o winlog2syslog_386.exe .
```

### 单文件启动器（Python）

必须用 **Python 3.8 32 位 + PyInstaller 5.13.2**，否则生成的程序无法在 Win7 运行（Python 3.9+ 放弃 Win7 支持）。

```powershell
pip install "pyinstaller==5.13.2"

py -3.8-32 -m PyInstaller --noconfirm --onefile --windowed `
  --name "WinLog2Syslog" `
  --add-data "%CD%\winlog2syslog_386.exe;." `
  --add-data "%CD%\winlog2syslog_amd64.exe;." `
  --add-data "%CD%\config.json;." `
  --distpath .\dist --workpath .\build --specpath .\build `
  manager.py
```

> `--add-data` 必须用绝对路径（`%CD%`），否则资源会被解析到 build 子目录导致打包失败。

---

## 📁 目录结构

仓库源码：
```
.
├── README.md                  # 本文档
├── config.json                # 默认配置
├── main.go                    # 内核源码（Go）
├── manager.py                 # 图形控制台源码（Python）
├── go.mod / go.sum            # Go 依赖
├── 打包命令.txt               # 重新打包命令
└── 使用与合规说明.md          # 详细部署与等保说明
```

可执行文件在 [Releases](https://github.com/slok2024/WinLog2Syslog/releases) 下载：
```
WinLog2Syslog.exe              # 单文件启动器（推荐，含控制台+双内核+配置）
winlog2syslog_amd64.exe        # 64 位内核（单独使用）
winlog2syslog_386.exe          # 32 位内核（单独使用）
```

---

## 🔐 合规说明

满足《网络安全法》第二十一条及 GB/T 22239-2019（等保 2.0）关于网络日志留存不少于六个月（180 天）、审计记录包含日期时间/用户/事件类型/结果的要求：

- ✅ 采集 Security 安全日志，覆盖登录/注销/特权分配/账户变更/审计清理等关键事件
- ✅ 每条消息保留原始事件时间（UTC）、主机名、来源、事件 ID、级别
- ✅ 断网落盘、恢复补发，不丢审计记录
- ✅ 本地运行日志超 10MB 自动轮转
- ⚠️ 180 天留存需在群晖 Log Center 端设置，程序只负责可靠送达

---

## 🛠️ 故障排查

| 现象 | 原因与处理 |
|---|---|
| NAS 收不到日志，但程序显示 `sent` 成功 | 跨网段 UDP 被丢弃，改用 TCP |
| `An instance of the service is already running` | 已修复；旧版本停止后立即启动会撞车，请更新 |
| 概述页看不到自己的主机日志 | 日志刷得快被挤出前 50 条，用搜索或调大每页条数 |
| `fetch xxx failed` | 检查 PowerShell 是否可用、通道名、读取权限 |
| `queued=N for retry` | NAS 短暂不可达，会自动补发，属正常自愈 |
| Server 2003 无法采集 | 需先安装 PowerShell 2.0 + .NET 2.0/3.5 |
| 读不到 Security 日志 | 以管理员/服务方式运行，并开启系统审核策略 |

---

## 📄 License

MIT License. 可自由使用、修改、分发。

> 本项目用于合法的日志审计与合规场景，请遵守所在地区的法律法规。
