# WireWatch 项目规则

项目规则手册，面向下一位 agent 开发者。
README 面向外部用户（安装/用法），本文只放下次开发**必须知道**的项目内部规则，不复述 README。

## 这是什么

本地 HTTPS 中间人代理 + React 仪表盘，审计 AI 编码工具的出站流量（对话内容、请求头、敏感字段）。本地开发工具，非生产服务。

## 项目结构

- `proxy/server.js` -- 代理主体（http-mitm-proxy + WS 推送 + ws 补发历史 + WS frame 采集 + /detail 详情接口 + 分析侧解压）
- `proxy/analyzer.js` -- 分析纯函数（反常信号 + LEAK 规则 + 脱敏摘要 + SSE 解析 + buildDetail 详情构建），与传输层解耦，改 TLS 入口不动它
- `proxy/ca-guide.js` -- 跨平台 CA 安装指引
- `dashboard/src/` -- Vite+React 前端（表格/柱状图，ws 重连补发，请求详情面板）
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

## 详情面板口径

- **数据流**：`emitRecord` 时 `buildDetail` 脱敏入库（`detailStore`，24MB 字节预算 LRU，单侧 body 64KB 截断），前端点开行按需 `GET 127.0.0.1:18889/detail/:id`，404 则降级 500 字摘要。接口仅绑回环 + CORS `*`（仪表盘跨端口 fetch 需要），详情含完整头/体，**绝不能改成绑 0.0.0.0**。
- **分析侧解压**：gzip/deflate/br 响应转发字节不动，`decodeForScan` 解压副本供摘要/详情；改传输层别把解压挪进转发链路。
- **掩码层级**：鉴权头值保留前 12 字符（`Bearer sk-an…[MASKED · 原长 N 字符]`）；LEAK 命中值整体替换 `MASKED_*`；body 内回显的鉴权字段值由 `AUTH_BODY_VALUE_RE` 兜底打码（仅影响详情展示，不影响 flags）。前端 `highlightMasked` 依赖这些掩码字面量，改措辞要同步。
- 详情缺失时的降级 UI 由 `DetailPanel` 的 `miss` 状态处理，勿删。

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

## 已知未验证/不承诺

- WebSocket 采集（`onWebSocketFrame`）端到端未验证（公网 wss 不可达 + 本地证书链复杂）；Claude Code 用 SSE 不走 WS，故无日常影响。
- 目标工具是否走 `HTTPS_PROXY` 取决于工具自身，不保证所有工具可被审计。

---

<!-- TMPI:BEGIN text-model-project-init -->
## 图片输入与视觉任务规则（TMPI）

当前主模型可能不支持图片输入。本项目必须按纯文本主模型约束处理所有视觉任务。

任何截图、验证码、图片、图表、浏览器截图、UI 自动化截图、OCR 任务，都不得直接作为图片内容、base64、image payload、MCP image block 发送给主模型。

尤其禁止以下行为：

1. 使用 Playwright、Chrome DevTools、Superpowers Chrome 等工具后，将截图结果直接返回给主模型。
2. 将本地图片文件直接读取为 image input。
3. 将图片转成 base64 放入上下文。
4. 将工具生成的 screenshot/image artifact 作为视觉消息继续传给主模型。
5. 在当前主模型不支持图片时，尝试让主模型直接“看图”“识图”“读截图”。

遇到视觉任务时，必须使用 model-router skill：

1. 图片、截图、图表必须先保存为本地文件路径，例如 `.model-router/images/xxx.png`。
2. 主模型只能接收图片路径，不能接收图片内容。
3. 使用 model-router 调用支持视觉输入的模型进行识别。
4. 后续只基于视觉模型返回的文本结果继续分析。
5. 如果某个工具只能返回图片内容，不能保存为本地路径，则必须暂停并说明原因，不得继续调用主模型。

建议流程：

```bash
python skills/model-router/scripts/model_router.py prepare
python skills/model-router/scripts/model_router.py route --task has_image_input --image .model-router/images/example.png --prompt "请识别图片内容并返回纯文本结果"
```

如果 model-router skill 不在项目内的 `skills/model-router/` 路径，应先定位已安装的 model-router skill 目录，再按其实际脚本路径执行。

用户以后如果说“看图”“截图”“识别这张图”“分析 UI 截图”，必须先要求提供本地图片路径，或者将截图保存到 `.model-router/images/`，不得直接把图片内容送入主模型。
<!-- TMPI:END text-model-project-init -->