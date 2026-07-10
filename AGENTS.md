# AGENTS.md

WireWatch 项目规则手册（与 `CLAUDE.md` 同等效力，面向下一位 agent 开发者）。
README 面向外部用户（安装/用法），本文只放下次开发**必须知道**的项目内部规则，不复述 README。

## 这是什么

本地 HTTPS 中间人代理 + React 仪表盘，审计 AI 编码工具的出站流量（对话内容、请求头、敏感字段）。本地开发工具，非生产服务。

## 项目结构

- `proxy/server.js` -- 代理主体（http-mitm-proxy + WS 推送 + ws 补发历史 + WS frame 采集）
- `proxy/analyzer.js` -- 分析纯函数（反常信号 + LEAK 规则 + 脱敏摘要 + SSE 解析），与传输层解耦，改 TLS 入口不动它
- `proxy/ca-guide.js` -- 跨平台 CA 安装指引
- `dashboard/src/` -- Vite+React 前端（表格/柱状图，ws 重连补发）
- `setup/claude-ww.ps1` + `install-profile.ps1` -- 自适应 claude 函数 + 一键安装
- `.mitm-ca/` -- CA 与私钥，**gitignore，禁区**

## 常用命令与验证

```bash
npm run dev          # 同时起代理(18888) + 仪表盘(5173)
npm run dev:proxy    # 只起代理
npm run dev:dash     # 只起仪表盘
# 验证：明文回归
curl -x http://localhost:18888 http://example.com
# 验证：HTTPS 解密
curl -x http://localhost:18888 --ssl-no-revoke --cacert .mitm-ca/certs/ca.pem https://example.com
```

## 端口约定

代理 `18888`、WebSocket `18889`、仪表盘 `5173`。改端口只改 `server.js` 顶部 `PROXY_PORT`/`WS_PORT` 常量，重启后 `~/.wirewatch/runtime.json` 自动更新，自适应函数与前端不用动。

## 反常判定口径（改要四处同步）

"硬反常"才触发红色高亮/计数/仅看反常，**排除**：`RARE`、`TELEMETRY_BLOCKED`、`WS_SEND`、`WS_RECV`。这四个常量分布在四处，任何一处口径变化都要同步：
- `proxy/server.js` 的 `isAbnormal()`
- `dashboard/src/App.jsx` 的 onmessage 反常计数
- `dashboard/src/components/RequestTable.jsx` 的 `abnormal` 高亮 + `shown` 过滤

## 敏感字段规则

- **鉴权头豁免**：`AUTH_HEADERS`（authorization/cookie/x-api-key 等）里的 token 是正常凭证，不标 LEAK。
- **只标业务体可疑回传**：LEAK_RULES 关键字刻意收窄（去掉过宽的 auth/key/user/uid/host/node）。`matchName` 用分隔符匹配避免 `max_tokens` 等子串误伤。
- **遥测弱化**：`TELEMETRY_HOSTS`（当前 `api.anthropic.com`）的 4XX 降为 `TELEMETRY_BLOCKED` 灰色，因其中转环境永远被拒、非真异常。
- 发现新端点/字段要加规则，改 `analyzer.js` 这几组常量即可。

## 易踩坑

- http-mitm-proxy 默认 `host:'localhost'` 在 Windows 绑 IPv6 `[::1]`，curl 走 IPv4 连不上 → 必须 `host:'0.0.0.0'`。
- Node 内置 `fetch`(undici) **不读 `HTTPS_PROXY`**，目标脚本需显式 `EnvHttpProxyAgent`（见 `run-target.sh` 示例）。
- Windows curl 用 schannel 后端，自签 CA 报"吊销状态未知" → `--ssl-no-revoke` 或装系统 CA。
- 系统代理模式（非 TUN）下 Node 不读系统代理，WireWatch 上游直连不走 Clash，境外目标连不上 → 用 Clash TUN 模式。
- 证书钉扎（pinning）的工具抓不到，http-mitm-proxy 无法绕过。
- `scanText` 的 `decodeURIComponent` 必须容错，响应体含非法 `%` 转义会崩代理；`onResponseEnd` 包 try/catch。

## 图片输入（TMPI）

主模型（如 glm）纯文本不收图片。截图/视觉任务走 model-router，不直接喂主模型。详见 `CLAUDE.md` 的 TMPI 段。

## 已知未验证/不承诺

- WebSocket 采集（`onWebSocketFrame`）端到端未验证（公网 wss 不可达 + 本地证书链复杂）；Claude Code 用 SSE 不走 WS，故无日常影响。
- 目标工具是否走 `HTTPS_PROXY` 取决于工具自身，不保证所有工具可被审计。