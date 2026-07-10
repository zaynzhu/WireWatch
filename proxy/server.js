// WireWatch 第一阶段：明文 HTTP 代理 + WebSocket 推送
// 代理端口 18888，WebSocket 端口 18889
// 第二阶段在此基础加 HTTPS 解密：代理入口换 TLS 终结，analyze 不变，推送管线不变

import http from 'node:http'
import { WebSocketServer } from 'ws'
import { analyze } from './analyzer.js'

const PROXY_PORT = 18888
const WS_PORT = 18889

// 全局状态
let reqId = 0
const hostCounts = new Map() // host -> 累计请求数（用于柱状图 + RARE 判定）
const wsClients = new Set()

// WebSocket 服务
const wss = new WebSocketServer({ port: WS_PORT })
wss.on('connection', (ws) => {
  wsClients.add(ws)
  ws.on('close', () => wsClients.delete(ws))
  console.log(`[ws] 客户端已连接，当前 ${wsClients.size} 个`)
})

function broadcast(record) {
  const msg = JSON.stringify(record)
  for (const ws of wsClients) {
    if (ws.readyState === ws.OPEN) ws.send(msg)
  }
}

// HTTP 代理服务
const proxy = http.createServer((req, res) => {
  // CONNECT（HTTPS 隧道）一律拒绝，第一阶段不处理
  if (req.method === 'CONNECT') {
    res.writeHead(405, { 'Content-Type': 'text/plain' })
    res.end('WireWatch: HTTPS 解密未启用（第一阶段只处理明文 HTTP）')
    return
  }

  const start = Date.now()
  const id = ++reqId

  // 解析目标：代理请求的请求行是绝对 URI
  let targetUrl
  try {
    targetUrl = new URL(req.url) // 绝对 URI 形式
  } catch {
    // 相对路径，用 Host 头兜底
    const host = req.headers.host
    if (!host) {
      res.writeHead(400, { 'Content-Type': 'text/plain' })
      res.end('WireWatch: 无法解析目标，缺少 Host')
      return
    }
    targetUrl = new URL(req.url, `http://${host}`)
  }

  const host = targetUrl.host // 保留端口
  const path = targetUrl.pathname + targetUrl.search // 含 query

  // buffer 请求体
  const reqChunks = []
  req.on('data', (c) => reqChunks.push(c))
  req.on('end', () => {
    const reqBody = Buffer.concat(reqChunks)
    const reqSize = reqBody.length + headerByteLength(req.rawHeaders)

    // 转发请求到目标
    const upstream = http.request({
      method: req.method,
      hostname: targetUrl.hostname,
      port: targetUrl.port || 80,
      path,
      headers: req.headers
    }, (upRes) => {
      // buffer 响应体（为了计算大小；body 本阶段不入记录，但留口子）
      const resChunks = []
      upRes.on('data', (c) => resChunks.push(c))
      upRes.on('end', () => {
        const resBody = Buffer.concat(resChunks)
        const respSize = resBody.length + headerByteLength(upRes.rawHeaders)
        const duration = Date.now() - start

        // 更新 host 计数
        const prevCount = hostCounts.get(host) || 0
        hostCounts.set(host, prevCount + 1)
        const rare = prevCount === 0 // 之前从未出现过 = 罕见

        // 生成记录
        const record = analyze({
          id,
          method: req.method,
          host,
          path,
          reqHeaders: req.headers,
          resHeaders: upRes.headers,
          reqSize,
          respSize,
          status: upRes.statusCode,
          duration,
          ts: start,
          reqBody,
          reqContentType: req.headers['content-type'],
          rare
        })

        broadcast(record)
        console.log(`[proxy] ${req.method} ${host}${path} ${upRes.statusCode} ${duration}ms flags=[${record.flags.join(',')}]`)

        // 回传响应给客户端
        res.writeHead(upRes.statusCode, upRes.headers)
        res.end(resBody)
      })
      upRes.on('error', () => {
        const duration = Date.now() - start
        const record = analyze({
          id, method: req.method, host, path,
          reqHeaders: req.headers, resHeaders: {},
          reqSize: reqBody.length, respSize: 0,
          status: 0, duration, ts: start,
          reqBody, reqContentType: req.headers['content-type'], rare: false
        })
        broadcast(record)
        res.writeHead(502, { 'Content-Type': 'text/plain' })
        res.end('WireWatch: 上游错误')
      })
    })
    upstream.on('error', () => {
      const duration = Date.now() - start
      hostCounts.set(host, (hostCounts.get(host) || 0) + 1)
      const record = analyze({
        id, method: req.method, host, path,
        reqHeaders: req.headers, resHeaders: {},
        reqSize: reqBody.length, respSize: 0,
        status: 0, duration, ts: start,
        reqBody, reqContentType: req.headers['content-type'], rare: false
      })
      broadcast(record)
      console.log(`[proxy] 上游错误 ${host}${path} flags=[${record.flags.join(',')}]`)
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' })
        res.end('WireWatch: 无法连接上游')
      }
    })
    upstream.write(reqBody)
    upstream.end()
  })
  req.on('error', () => {/* 客户端断开，忽略 */})
})

proxy.listen(PROXY_PORT, () => {
  console.log(`WireWatch 第一阶段已启动：`)
  console.log(`  HTTP 代理:  http://localhost:${PROXY_PORT}`)
  console.log(`  WebSocket:  ws://localhost:${WS_PORT}`)
  console.log(`  仪表盘:     http://localhost:5173  (npm run dev)`)
  console.log(`测试: curl -x http://localhost:${PROXY_PORT} http://example.com`)
})

// 估算 header 字节数（rawHeaders 是 [name, value, name, value, ...]）
function headerByteLength(rawHeaders) {
  let n = 0
  for (let i = 0; i < rawHeaders.length; i += 2) {
    n += rawHeaders[i].length + 2 // ": "
    n += (rawHeaders[i + 1] || '').length + 2 // \r\n
  }
  return n
}