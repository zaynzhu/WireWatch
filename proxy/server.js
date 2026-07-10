// WireWatch 第二阶段：HTTP + HTTPS 中间人解密代理 + WebSocket 推送
// 代理端口 18888（同一端口既转发明文 HTTP，又解密 HTTPS CONNECT），WebSocket 端口 18889
// analyze 管线与第一阶段一致，只把代理入口从手写 http 换成 http-mitm-proxy

import path from 'node:path'
import os from 'node:os'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { WebSocketServer } from 'ws'
import { Proxy } from 'http-mitm-proxy'
import { analyze } from './analyzer.js'
import { caInstallGuide } from './ca-guide.js'

const PROXY_PORT = 18888
const WS_PORT = 18889

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const CA_DIR = path.join(__dirname, '..', '.mitm-ca') // CA 与域名证书存放目录
// 运行时配置文件（用户目录下，供 claude 启动函数读取端口与 CA 路径）
const RUNTIME_FILE = path.join(os.homedir(), '.wirewatch', 'runtime.json')

// 全局状态
let reqId = 0
let totalSeen = 0 // 总捕获数（全量，重连补发给前端）
let abnormalSeen = 0 // 总反常数（全量）
const RECENT_CAP = 500 // 历史缓冲上限（与表格上限一致）
const recentRecords = [] // 最近 N 条记录，新连接补发用
const hostCounts = new Map() // host -> 累计请求数（柱状图 + RARE 判定，全量）
const wsClients = new Set()

// 判断一条记录是否算“硬反常”（与前端高亮口径一致，排除 RARE / TELEMETRY_BLOCKED）
function isAbnormal(record) {
  return record.flags.some((f) => f !== 'RARE' && f !== 'TELEMETRY_BLOCKED' && f !== 'WS_SEND' && f !== 'WS_RECV')
}

// WebSocket 服务
const wss = new WebSocketServer({ port: WS_PORT })
wss.on('connection', (ws) => {
  // 先补发历史快照，避免重连/刷新丢数据
  ws.send(JSON.stringify({
    type: 'replay',
    records: recentRecords, // 正序老→新
    totalSeen,
    abnormalSeen,
    hostCounts: Object.fromEntries(hostCounts)
  }))
  wsClients.add(ws)
  ws.on('close', () => wsClients.delete(ws))
  console.log(`[ws] 客户端已连接，当前 ${wsClients.size} 个`)
})

function broadcast(record) {
  totalSeen++
  if (isAbnormal(record)) abnormalSeen++
  recentRecords.push(record)
  if (recentRecords.length > RECENT_CAP) recentRecords.shift()
  const msg = JSON.stringify(record)
  for (const ws of wsClients) {
    if (ws.readyState === ws.OPEN) ws.send(msg)
  }
}

// 解析 host/path：解密后 clientToProxyRequest.url 是相对路径，host 从库解析的 proxyToServerRequestOptions 取
function resolveTarget(ctx) {
  const opts = ctx.proxyToServerRequestOptions
  const port = opts.port || (ctx.isSSL ? 443 : 80)
  const defaultPort = ctx.isSSL ? 443 : 80
  // 保留端口（与第一阶段一致）；默认端口不附加
  const host = defaultPort === port ? opts.host : `${opts.host}:${port}`
  const path = opts.path || '/'
  return { host, path, method: opts.method || ctx.clientToProxyRequest.method }
}

const proxy = new Proxy()

// 请求开始：记录时间戳与 id，挂到 ctx
proxy.onRequest((ctx, callback) => {
  ctx._wwStart = Date.now()
  ctx._wwId = ++reqId
  ctx._wwReqChunks = []
  return callback()
})

// 旁路收集请求体 chunk，原样放行
proxy.onRequestData((ctx, chunk, callback) => {
  ctx._wwReqChunks.push(chunk)
  return callback(null, chunk)
})

proxy.onRequestEnd((ctx, callback) => {
  ctx._wwReqBody = Buffer.concat(ctx._wwReqChunks)
  return callback()
})

// 响应阶段：准备收集响应体
proxy.onResponse((ctx, callback) => {
  ctx._wwResChunks = []
  return callback()
})

proxy.onResponseData((ctx, chunk, callback) => {
  ctx._wwResChunks.push(chunk)
  return callback(null, chunk)
})

// 响应结束：采集 + 分析 + 推送
proxy.onResponseEnd((ctx, callback) => {
  try { emitRecord(ctx) }
  catch (e) { console.error(`[proxy] emitRecord 异常: ${e.message}`) }
  return callback()
})

function emitRecord(ctx, isErr = false) {
  const req = ctx.clientToProxyRequest
  const res = ctx.serverToProxyResponse
  const { host, path, method } = resolveTarget(ctx)
  const reqBody = ctx._wwReqBody || Buffer.alloc(0)
  const resBody = Buffer.concat(ctx._wwResChunks || [])
  const reqSize = reqBody.length + headerByteLength(req.rawHeaders)
  const respSize = resBody.length + (res ? headerByteLength(res.rawHeaders) : 0)
  const status = res ? res.statusCode : 0
  const duration = ctx._wwStart ? Date.now() - ctx._wwStart : 0

  // 更新 host 计数 + RARE
  const prevCount = hostCounts.get(host) || 0
  hostCounts.set(host, prevCount + 1)
  const rare = !isErr && prevCount === 0

  const record = analyze({
    id: ctx._wwId,
    method,
    host,
    path,
    reqHeaders: req.headers,
    resHeaders: res ? res.headers : {},
    reqSize,
    respSize,
    status,
    duration,
    ts: ctx._wwStart || Date.now(),
    reqBody,
    reqContentType: req.headers['content-type'],
    resBody,
    resContentType: res ? res.headers['content-type'] : '',
    rare
  })

  broadcast(record)
  const tag = isErr ? 'ERR' : `${status}`
  console.log(`[proxy] ${method} ${host}${path} ${tag} ${duration}ms flags=[${record.flags.join(',')}]`)
}

// 错误：生成 status=0 记录
proxy.onError((ctx, err, errorKind) => {
  if (!ctx || !ctx._wwId) {
    console.error(`[proxy] 错误（无 ctx）: ${errorKind} ${err?.message}`)
    return
  }
  try {
    emitRecord(ctx, true)
  } catch (e) {
    console.error(`[proxy] emitRecord 失败: ${e.message}`)
  }
})

// WebSocket 流量采集：每个 frame 生成一条记录推给仪表盘
// Claude Code 用 SSE 不走 WS，这里是为“其他用 WS 的工具”做通用支持
proxy.onWebSocketFrame((ctx, type, fromServer, message, flags, callback) => {
  try {
    // 解析 WS 目标 host/path
    let wsHost = '', wsPath = '/'
    const creq = ctx.connectRequest
    if (creq && creq.url) {
      // CONNECT 请求 url 形如 "host:port"
      wsHost = String(creq.url)
    }
    const wsOpts = ctx.proxyToServerWebSocketOptions
    if (wsOpts && wsOpts.url) {
      try {
        const u = new URL(wsOpts.url)
        wsHost = u.host
        wsPath = u.pathname + u.search
      } catch { /* url 非标准时用 connectRequest 的 host */ }
    }

    // message 是 ws RawData（Buffer / Buffer[] / string）
    let body
    if (Buffer.isBuffer(message)) body = message
    else if (Array.isArray(message)) body = Buffer.concat(message.map((b) => Buffer.isBuffer(b) ? b : Buffer.from(String(b))))
    else body = Buffer.from(String(message))

    const id = ++reqId
    const start = Date.now()
    const record = analyze({
      id,
      method: 'WS',
      host: wsHost,
      path: wsPath,
      reqHeaders: {},
      resHeaders: {},
      reqSize: body.length,
      respSize: 0,
      status: 200, // WS frame 无状态码，占位
      duration: 0,
      ts: start,
      reqBody: body,
      reqContentType: type === 'binary' ? '' : 'application/json',
      rare: false
    })
    // 方向标记：fromServer=true = 服务器→客户端
    record.flags = [fromServer ? 'WS_RECV' : 'WS_SEND', ...record.flags]
    broadcast(record)
    console.log(`[ws-frame] ${wsHost}${wsPath} ${fromServer ? '←' : '→'} ${type} ${body.length}B flags=[${record.flags.join(',')}]`)
  } catch (e) {
    console.error(`[proxy] WS frame 采集异常: ${e.message}`)
  }
  return callback()
})

proxy.listen({ port: PROXY_PORT, host: '0.0.0.0', sslCaDir: CA_DIR }, (err) => {
  if (err) {
    console.error('代理启动失败:', err)
    process.exit(1)
  }
  const caCertPath = proxy.ca.getCACertPath()

  // 写运行时配置，供 claude 启动函数读取（端口/CA 路径变了也自动跟上）
  try {
    fs.mkdirSync(path.dirname(RUNTIME_FILE), { recursive: true })
    fs.writeFileSync(RUNTIME_FILE, JSON.stringify({
      port: PROXY_PORT,
      ws: WS_PORT,
      ca: caCertPath,
      pid: process.pid,
      startedAt: Date.now()
    }, null, 2))
    console.log(`运行时配置已写入: ${RUNTIME_FILE}`)
  } catch (e) {
    console.error(`运行时配置写入失败: ${e.message}`)
  }

  console.log(`WireWatch 第二阶段已启动（HTTP + HTTPS 解密）：`)
  console.log(`  代理:  http://localhost:${PROXY_PORT}  （明文 HTTP + HTTPS 解密同端口）`)
  console.log(`  WebSocket: ws://localhost:${WS_PORT}`)
  console.log(`  仪表盘:  http://localhost:5173  (npm run dev)`)
  console.log('')
  console.log(caInstallGuide(caCertPath))
  console.log('')
  console.log(`明文测试: curl -x http://localhost:${PROXY_PORT} http://example.com`)
  console.log(`HTTPS 测试: curl -x http://localhost:${PROXY_PORT} --cacert "${caCertPath}" https://example.com`)
})

// 估算 header 字节数（rawHeaders 是 [name, value, name, value, ...]）
function headerByteLength(rawHeaders) {
  if (!rawHeaders) return 0
  let n = 0
  for (let i = 0; i < rawHeaders.length; i += 2) {
    n += rawHeaders[i].length + 2 // ": "
    n += (rawHeaders[i + 1] || '').length + 2 // \r\n
  }
  return n
}