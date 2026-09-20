<div align="center">

# 📡 WireWatch

[Documentation](#-documentation) | [Quick Start](#-quick-start) | [Contributing](#-contributing) | [License](LICENSE)

</div>

<div align="center">

[中文](README.md) | [English](README_EN.md)

</div>

<div align="center">

![License](https://img.shields.io/github/license/zaynzhu/WireWatch?style=for-the-badge)
![Stars](https://img.shields.io/github/stars/zaynzhu/WireWatch?style=for-the-badge)
![Forks](https://img.shields.io/github/forks/zaynzhu/WireWatch?style=for-the-badge)
![Issues](https://img.shields.io/github/issues/zaynzhu/WireWatch?style=for-the-badge)
![Last Commit](https://img.shields.io/github/last-commit/zaynzhu/WireWatch?style=for-the-badge)
![Release](https://img.shields.io/github/v/release/zaynzhu/WireWatch?style=for-the-badge)

</div>

---

本地 HTTP/HTTPS 中间人代理 + 实时仪表盘，用来**看清你正在用的 AI 编码工具到底往外发了什么**——对话内容、请求头、敏感字段，全部明文化、可视化、可审计。

> [!TIP]
> WireWatch 起一个本地代理（端口 18888），用自签 CA 解密 HTTPS，把经过代理的所有请求实时推给一个 React 仪表盘。
> 它会自动标记反常请求（扫描路径、4xx/5xx、罕见域名）和可疑回传字段（token、设备标识、地理位置、用户 ID），
> 敏感值在仪表盘里自动打码，不会成为第二个泄露源。

---

## ✨ Features

- **HTTPS 中间人解密** -- 基于 http-mitm-proxy，自动生成自签 CA，动态签发域名证书，明文化所有 HTTPS 出站
- **实时仪表盘** -- React 手写表格 + 按域名聚合的柱状图，WebSocket 推送，刷新页面不丢历史
- **请求详情面板** -- 点开任意请求查看完整请求/响应头与体，gzip/br 自动解压，SSE 拼成可读对话，敏感值先打码再展示
- **反常请求标记** -- 扫描路径、非成功状态码、异常大小、罕见域名、非常规方法，红/灰分级，不淹没真实信号
- **敏感字段检测** -- 识别 token / 设备标识 / 地理位置 / 用户 ID / 机器名等回传，鉴权头豁免，只标真可疑
- **SSE 流式拼接** -- 把 Claude 的流式响应（`text/event-stream`）拼成可读文本，仪表盘直接看到工具的回复内容
- **WebSocket 采集** -- 通用 WS 流量能力，为用 WebSocket 的工具预留
- **无感接入** -- PowerShell 自适应函数，照常敲 `claude` 即自动走代理审计，不用手敲环境变量
- **跨平台** -- Windows / macOS / Linux 通用，证书安装指引分平台

---

## 🚀 Quick Start

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

启动后代理监听 `18888`，仪表盘开在 `http://localhost:5173`。首次启动会自动生成自签 CA 到 `.mitm-ca/`。

让目标工具走代理（以 Claude Code 为例，PowerShell）：

```powershell
# 一键把自适应 claude 函数装到 PowerShell profile
.\setup\install-profile.ps1
# 重开终端后，照常使用 claude 即自动审计
claude --dangerously-skip-permissions
```

---

## 📦 Installation

### npm（项目源码）

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

### 启动后端 + 仪表盘

```bash
npm run dev          # 同时起代理(18888) + Vite 仪表盘(5173)
npm run dev:proxy    # 只起代理
npm run dev:dash     # 只起仪表盘
```

### Requirements

- Node.js >= 18
- npm
- 目标工具需支持 `HTTPS_PROXY` 环境变量（Claude Code 实测支持）

---

## 💡 Usage

### 审计 Claude Code 的真实出站

```powershell
# 装一次自适应函数（永久生效）
.\setup\install-profile.ps1
# 重开终端，WireWatch 在跑时 claude 自动走代理
claude --dangerously-skip-permissions
```

仪表盘会实时显示：发往对话端点的请求、遥测请求、敏感字段回传（如 `device_id`）、claude 的流式回复内容。

### 手动让任意 Node 工具走代理

```bash
# 跨平台启动辅助脚本（macOS/Linux 用 .sh，Windows 用 .ps1）
./run-target.sh node your-tool.js
```

### curl 验证解密链路

```bash
# 明文 HTTP
curl -x http://localhost:18888 http://example.com
# HTTPS 解密（需装 CA 或 --cacert）
curl -x http://localhost:18888 --cacert .mitm-ca/certs/ca.pem https://example.com
```

---

## 📚 Documentation

| Topic | Description |
|-------|-------------|
| [代理端口与 CA](proxy/server.js) | 代理服务主体，启动时写运行时配置到 `~/.wirewatch/runtime.json` |
| [敏感字段规则](proxy/analyzer.js) | 反常信号集 + LEAK 规则 + 脱敏摘要 + SSE 解析 |
| [CA 安装指引](proxy/ca-guide.js) | 跨平台证书安装（Windows certutil / macOS Keychain / Linux ca-certificates） |
| [自适应 claude 函数](setup/claude-ww.ps1) | 读 runtime.json 自动注入代理环境变量 |
| [仪表盘组件](dashboard/src) | 表格、柱状图、WebSocket 重连补发 |

---

## ⚠️ 已知边界

- **证书钉扎（pinning）的工具抓不到** -- http-mitm-proxy 无法绕过硬编码证书指纹的程序
- **系统代理模式（非 TUN）下上游不走 Clash** -- Node 不读系统代理，WireWatch 上游直连，境外目标可能连不上；用 TUN 模式则完全兼容
- **目标工具必须读 `HTTPS_PROXY`** -- 不读环境变量的工具走不了代理；Claude Code 实测会读
- **CA 私钥安全** -- `.mitm-ca/` 含 CA 私钥，被窃可伪造任意 HTTPS，已加入 `.gitignore`，勿外传

---

## 🤝 Contributing

欢迎贡献！请按以下流程：

1. Fork 仓库
2. 新建分支（`git checkout -b feature/your-feature`）
3. 提交（`git commit -m 'feat: 添加某功能'`）
4. 推送（`git push origin feature/your-feature`）
5. 发起 Pull Request

### Development Setup

```bash
git clone https://github.com/zaynzhu/WireWatch.git
cd WireWatch
npm install
npm run dev
```

---

## ⭐ Star History

<a href="https://star-history.com/#zaynzhu/WireWatch&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=zaynzhu/WireWatch&type=Date" />
 </picture>
</a>

---

## 🙏 Contributors

<a href="https://github.com/zaynzhu/WireWatch/graphs/contributors">
 <img src="https://contrib.rocks/image?repo=zaynzhu/WireWatch" />
</a>

---

## 📄 License

本项目基于 [MIT License](LICENSE) 开源——详见 [LICENSE](LICENSE) 文件。