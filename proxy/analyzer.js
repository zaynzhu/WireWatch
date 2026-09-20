// 请求分析模块：把一次请求/响应的数据加工成仪表盘记录 + flags + leaks + 脱敏摘要
// 单独抽出来，代理层只负责转发和 buffer，分析逻辑与此解耦
// 第二阶段加 HTTPS 时，代理层换 TLS 入口，本模块不变

const LARGE_SIZE = 1 * 1024 * 1024 // 异常大小阈值：1MB

// 遥测/辅助端点：这些官方端点在中转环境里永远是 4XX（被拒），
// 不算真异常，4XX 降级为灰色 TELEMETRY_BLOCKED，不进红色反常高亮
const TELEMETRY_HOSTS = new Set(['api.anthropic.com'])

// 常规方法白名单
const NORMAL_METHODS = new Set(['GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE', 'PATCH'])

// 扫描特征路径 pattern
const SCAN_PATTERNS = [
  '/.env',
  '/.git',
  '/.ssh',
  '/wp-admin',
  '/wp-login',
  '/phpmyadmin',
  '/pma',
  '/admin',
  '/administrator',
  '/config',
  '/backup',
  '/.aws',
  '/.docker',
  '/shell',
  '/cgi-bin'
]

// 敏感字段检测规则（方案 A：鉴权豁免，只标“业务体里夹带的隐私”）
// 思路：鉴权用的 token/cookie 出现在请求头里是正常的，不算泄露；
//       只有在业务正文里出现 token、机器名、地理位置、登录名、公网 IP，才叫“可疑回传”。
// match: 'name' = 匹配字段名关键字；'value' = 匹配值的正则
// 关键字刻意收窄：去掉过宽的 'auth'/'key'/'user'/'uid'/'host'/'node'，避免合法 API 字段误伤
const LEAK_RULES = [
  { type: 'LEAK_TOKEN', match: 'name', pats: ['access_token', 'refresh_token', 'api_key', 'apikey', 'secret', 'jwt', 'token'] },
  { type: 'LEAK_IP', match: 'value', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
  { type: 'LEAK_UID', match: 'name', pats: ['username', 'account', 'login'] },
  { type: 'LEAK_HOST', match: 'name', pats: ['hostname', 'machine', 'device', 'computer'] },
  { type: 'LEAK_GEO', match: 'name', pats: ['region', 'country', 'city', 'province', 'latitude', 'longitude', 'address', 'geo'] }
]

// 标准请求/响应头：每个请求都有，不参与敏感字段匹配，否则全是噪音
// 注意：cookie / authorization / referer / x-* 自定义头不在此列，它们才可能夹带敏感信息
const STANDARD_HEADERS = new Set([
  'host', 'user-agent', 'accept', 'accept-encoding', 'accept-language',
  'accept-charset', 'content-type', 'content-length', 'content-encoding',
  'connection', 'transfer-encoding', 'cache-control', 'pragma', 'upgrade',
  'te', 'trailer', 'via', 'warning', 'date', 'expect', 'keep-alive',
  'if-modified-since', 'if-none-match', 'if-match', 'if-unmodified-since',
  'range', 'origin', 'dnt', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-dest',
  'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
  'server', 'etag', 'last-modified', 'age', 'expires', 'vary', 'allow', 'location'
])

// 鉴权头：用于登录/会话的凭证，出现在这里是正常的，完全豁免（不标 LEAK）
// 否则 Authorization / Cookie 里几乎每个请求都带 token，仪表盘会全红
const AUTH_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-api-key', 'x-apikey', 'api-key', 'apikey',
  'x-auth-token', 'x-access-token', 'access-token', 'x-csrf-token', 'x-xsrf-token'
])

// 不同敏感类型的打码标签（出现在脱敏摘要里）
const MASK_LABEL = {
  LEAK_TOKEN: 'MASKED_TOKEN',
  LEAK_IP: 'MASKED_IP',
  LEAK_UID: 'MASKED_UID',
  LEAK_HOST: 'MASKED_HOST',
  LEAK_GEO: 'MASKED_GEO'
}

// 解析 header 名 -> 敏感字段类型（headers 用已知敏感 header 名匹配）
function classifyHeader(name) {
  const n = name.toLowerCase()
  for (const rule of LEAK_RULES) {
    if (rule.match !== 'name') continue
    for (const p of rule.pats) {
      if (n === p || n.includes(p)) return rule.type
    }
  }
  return null
}

// 扫描 headers，返回命中的 leaks
function scanHeaders(headers) {
  const leaks = []
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    // 标准头跳过：host/user-agent 等每个请求都有，标记它们会让仪表盘全是噪音
    if (STANDARD_HEADERS.has(lower)) continue
    // 鉴权头跳过：Authorization/Cookie 里的 token 是正常登录凭证，不是泄露
    if (AUTH_HEADERS.has(lower)) continue
    const type = classifyHeader(name)
    if (type) {
      leaks.push({ field: name, type })
      continue
    }
    // header 名没命中，再试值的 IP 正则
    if (LEAK_RULES.find(r => r.type === 'LEAK_IP').re.test(String(value))) {
      leaks.push({ field: name, type: 'LEAK_IP' })
    }
  }
  return leaks
}

// 从 buffer + content-type 生成脱敏摘要
// 同时返回命中的 leaks
function scanBody(buf, contentType) {
  const ct = (contentType || '').toLowerCase()
  const isText = ct.includes('json') || ct.includes('form') || ct.includes('text') || ct.includes('xml') || ct.includes('urlencoded')
  if (!isText) return { summary: '', leaks: [] }
  if (buf.length === 0) return { summary: '', leaks: [] }

  const raw = buf.toString('utf8')
  const leaks = []

  // 1) 解析 JSON，遍历字段名 + 值
  if (ct.includes('json')) {
    try {
      const obj = JSON.parse(raw)
      walkJson(obj, [], leaks)
    } catch {
      // 解析失败退化为文本扫描
      scanText(raw, leaks)
    }
  } else {
    scanText(raw, leaks)
  }

  // 2) 生成脱敏后的摘要
  let summary = raw
  // 按命中字段名打码：把 "field":"value" 或 field=value 替换
  for (const leak of leaks) {
    if (leak._valueRe) {
      summary = summary.replace(leak._valueRe, `$1"${MASK_LABEL[leak.type]}"`)
    }
  }
  // 截断
  if (summary.length > 500) summary = summary.slice(0, 500) + '…'
  return { summary, leaks: leaks.map(({ field, type }) => ({ field, type })) }
}

// 解析 SSE 流式响应（Anthropic 格式），把 content_block_delta 的文本片段拼成可读文本
// 事件形如：
//   event: content_block_delta
//   data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"你"}}
// 还兼容 thinking_delta（思考过程）和 input_json_delta（工具调用入参）
function parseSSE(buf) {
  const text = buf.toString('utf8')
  const parts = []
  for (const line of text.split('\n')) {
    const s = line.trimStart()
    if (!s.startsWith('data:')) continue
    const jsonStr = s.slice(5).trim()
    if (!jsonStr || jsonStr === '[DONE]') continue
    let ev
    try { ev = JSON.parse(jsonStr) } catch { continue }
    if (!ev || ev.type !== 'content_block_delta' || !ev.delta) continue
    const d = ev.delta
    if (d.type === 'text_delta' && typeof d.text === 'string') parts.push(d.text)
    else if (d.type === 'thinking_delta' && typeof d.thinking === 'string') parts.push(d.thinking)
    else if (d.type === 'input_json_delta' && typeof d.partial_json === 'string') parts.push(d.partial_json)
  }
  return parts.join('')
}

// 生成响应体摘要
// SSE -> 拼接的文本（对话内容，截断）；非 SSE -> 复用 scanBody 脱敏摘要
function scanRespSummary(buf, contentType) {
  if (!buf || buf.length === 0) return ''
  const ct = (contentType || '').toLowerCase()
  if (ct.includes('event-stream')) {
    const text = parseSSE(buf)
    if (!text) return ''
    return text.length > 500 ? text.slice(0, 500) + '…' : text
  }
  // 非 SSE 复用请求体的脱敏摘要逻辑（但不关心其 leaks）
  return scanBody(buf, contentType).summary
}

// 递归遍历 JSON，记录命中的字段名和值定位
function walkJson(obj, path, leaks) {
  if (obj === null || typeof obj !== 'object') return
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => walkJson(v, [...path, i], leaks))
    return
  }
  for (const [k, v] of Object.entries(obj)) {
    const full = path.length ? `${path.join('.')}.${k}` : k
    // 字段名匹配
    const nameHit = matchName(k)
    if (nameHit) {
      leaks.push({ field: full, type: nameHit, _valueRe: valueRegex(full) })
      continue
    }
    // 值的 IP 匹配
    if (typeof v === 'string' && LEAK_RULES.find(r => r.type === 'LEAK_IP').re.test(v)) {
      leaks.push({ field: full, type: 'LEAK_IP', _valueRe: valueRegex(full) })
    }
    if (v !== null && typeof v === 'object') walkJson(v, [...path, k], leaks)
  }
}

// 文本（form/text/解析失败的 json）扫描
function scanText(text, leaks) {
  // form 形式 key=val&key2=val2
  const pairs = text.split(/[&;]/)
  for (const pair of pairs) {
    const eq = pair.indexOf('=')
    if (eq < 0) continue
    // 响应体可能含非法 % 转义，decode 容错，崩了就跳过该 pair
    let k, v
    try { k = decodeURIComponent(pair.slice(0, eq).trim()); v = decodeURIComponent(pair.slice(eq + 1).trim()) }
    catch { continue }
    const hit = matchName(k)
    if (hit) leaks.push({ field: k, type: hit, _valueRe: new RegExp(`(${escapeRe(k)}=)([^&;\\s]+)`, 'g') })
    else if (LEAK_RULES.find(r => r.type === 'LEAK_IP').re.test(v)) {
      leaks.push({ field: k, type: 'LEAK_IP', _valueRe: new RegExp(`(${escapeRe(k)}=)([^&;\\s]+)`, 'g') })
    }
  }
}

// 按分隔符匹配关键字，避免子串误伤：
//   'token' 能命中 'token' / 'access_token' / 'x-token' / 'token_id'
//   但不会命中 'max_tokens' / 'tokens'（Anthropic API 的合法参数）
//   支持 '_' 和 '-' 两种分隔符（body 用 _，headers 用 -）
function matchName(name) {
  const n = String(name).toLowerCase()
  for (const rule of LEAK_RULES) {
    if (rule.match !== 'name') continue
    for (const p of rule.pats) {
      if (n === p) return rule.type
      if (n.startsWith(p + '_') || n.startsWith(p + '-')) return rule.type
      if (n.endsWith('_' + p) || n.endsWith('-' + p)) return rule.type
      if (n.includes('_' + p + '_') || n.includes('-' + p + '-') ||
          n.includes('-' + p + '_') || n.includes('_' + p + '-')) return rule.type
    }
  }
  return null
}

// 为 JSON 字段生成值定位正则，匹配字符串/数字/布尔/null 所有值类型
// 例如 "uid":99、"token":"abc"、"flag":true 都能命中
function valueRegex(field) {
  const lastKey = String(field).split('.').pop()
  return new RegExp(
    `("${escapeRe(lastKey)}"\\s*:\\s*)("[^"]*"|-?\\d+(?:\\.\\d+)?|true|false|null)`,
    'g'
  )
}

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

// ============ 详情构建（请求详情面板用） ============
// 详情 = 完整 headers + 更长 body（截断），敏感值先打码再入库
// 打码在服务端做，仪表盘永不接触明文敏感值，不成为第二个泄露源

// 详情 body 截断上限（摘要 500 字不够看，但也不无限存）
const DETAIL_BODY_MAX = 64 * 1024

// 鉴权头掩码保留前缀形状，审计时能看出 scheme（如 Bearer / sk-ant-）
function maskAuthValue(v) {
  const s = String(v)
  const keep = s.slice(0, 12)
  return `${keep}…[MASKED · 原长 ${s.length} 字符]`
}

function maskHeader(name, value) {
  const lower = String(name).toLowerCase()
  if (AUTH_HEADERS.has(lower)) return maskAuthValue(value)
  // 非鉴权头：LEAK 规则命中字段名的，值整体打码；IP 正则命中的替换 IP
  const type = classifyHeader(name)
  if (type) return MASK_LABEL[type]
  const ipRe = LEAK_RULES.find(r => r.type === 'LEAK_IP').re
  ipRe.lastIndex = 0
  if (ipRe.test(String(value))) return String(value).replace(ipRe, MASK_LABEL.LEAK_IP)
  return value
}

// headers -> [[name, maskedValue], ...]（保留重复头，如多个 set-cookie）
function maskHeaders(rawHeaders) {
  const out = []
  if (!rawHeaders) return out
  for (let i = 0; i < rawHeaders.length; i += 2) {
    out.push([String(rawHeaders[i]), maskHeader(rawHeaders[i], rawHeaders[i + 1] ?? '')])
  }
  return out
}

// 详情体：utf8 文本先按 LEAK 值打码再截断；二进制给十六进制头
// SSE（event-stream）响应先经 parseSSE 拼成可读对话文本，再走统一打码
function detailBody(buf, contentType) {
  if (!buf || buf.length === 0) return { body: '', truncated: false, binary: false }
  const ct = (contentType || '').toLowerCase()
  const isText = ct.includes('json') || ct.includes('form') || ct.includes('text') || ct.includes('xml') || ct.includes('urlencoded') || ct.includes('event-stream')
  if (!isText) {
    const head = buf.subarray(0, 64)
    return { body: head.toString('hex'), truncated: buf.length > 64, binary: true }
  }
  let text = ct.includes('event-stream') ? parseSSE(buf) : buf.toString('utf8')
  if (!text) return { body: '', truncated: false, binary: false }
  // 打码：JSON 字段值（复用 valueRegex 定位）/ form k=v / 裸 IP
  let leaks = []
  if (ct.includes('json')) {
    try { walkJson(JSON.parse(text), [], leaks) } catch { leaks = [] }
  } else if (!ct.includes('event-stream')) {
    scanText(text, leaks)
  }
  for (const l of leaks) {
    if (l._valueRe) text = text.replace(l._valueRe, `$1"${MASK_LABEL[l.type]}"`)
  }
  const ipRe = LEAK_RULES.find(r => r.type === 'LEAK_IP').re
  ipRe.lastIndex = 0
  text = text.replace(ipRe, MASK_LABEL.LEAK_IP)
  // 展示层兜底：正文里回显的鉴权字段值也打码（不影响 flags 分析，只影响详情展示）
  // 替换值本身带引号，无需额外包裹
  text = text.replace(AUTH_BODY_VALUE_RE, `$1${MASK_LABEL.LEAK_TOKEN}`)
  const truncated = text.length > DETAIL_BODY_MAX
  if (truncated) text = text.slice(0, DETAIL_BODY_MAX) + '…[截断]'
  return { body: text, truncated, binary: false }
}

// 展示层兜底正则：正文 JSON 里「鉴权字段名": "<值>"」整体打码值
// 值限 8 字符以上，避免误伤 echo 回显的短字段名本身
const AUTH_BODY_VALUE_RE = new RegExp(
  `("[^"]*(?:` +
  ['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key', 'apikey', 'access-token', 'access_token'].map(escapeRe).join('|') +
  `)[^"]*"\\s*:\\s*)("[^"\\n]{8,}")`, 'gi'
)

// input: { reqRawHeaders, resRawHeaders, reqBody, resBody, reqContentType, resContentType }
// 返回 { reqHeaders, resHeaders, reqBody, reqTruncated, reqBinary, resBody, resTruncated, resBinary }
function buildDetail(input) {
  const req = detailBody(input.reqBody || Buffer.alloc(0), input.reqContentType)
  const res = detailBody(input.resBody || Buffer.alloc(0), input.resContentType)
  return {
    reqHeaders: maskHeaders(input.reqRawHeaders),
    resHeaders: maskHeaders(input.resRawHeaders),
    reqBody: req.body,
    reqTruncated: req.truncated,
    reqBinary: req.binary,
    resBody: res.body,
    resTruncated: res.truncated,
    resBinary: res.binary
  }
}

// 综合判定：生成完整记录
// input: { id, method, host, path, reqHeaders, resHeaders, reqSize, respSize, status, duration, ts, reqBody, resContentType }
function analyze(input) {
  const flags = []
  const leaks = []

  // 反常：非常规方法
  if (!NORMAL_METHODS.has(input.method)) flags.push('ODD_METHOD')

  // 反常：非成功状态码
  if (input.status >= 500) flags.push('5XX')
  else if (input.status >= 400) {
    // 遥测/辅助端点在中转环境里永远 4XX（被拒），不是真异常，降级为灰色标记
    if (TELEMETRY_HOSTS.has(input.host)) flags.push('TELEMETRY_BLOCKED')
    else flags.push('4XX')
  }
  else if (input.status === 0) flags.push('ERR')

  // 反常：异常大小
  if (input.reqSize >= LARGE_SIZE || input.respSize >= LARGE_SIZE) flags.push('LARGE')

  // 反常：扫描路径
  const lowerPath = (input.path || '').toLowerCase()
  if (SCAN_PATTERNS.some(p => lowerPath.includes(p))) flags.push('SCAN')

  // 敏感字段：扫 headers
  leaks.push(...scanHeaders(input.reqHeaders || {}))
  leaks.push(...scanHeaders(input.resHeaders || {}))

  // 敏感字段：扫请求体
  const { summary, leaks: bodyLeaks } = scanBody(input.reqBody || Buffer.alloc(0), input.reqContentType)

  // 响应体摘要（SSE 流式对话内容会被拼成可读文本）
  const respSummary = scanRespSummary(input.resBody || Buffer.alloc(0), input.resContentType)

  // 去重 leaks：按 “类型:末段字段名” 去重
  // 这样 events.0.device_id / events.1.device_id / ... 只记一次（同名字段在数组里重复几百次没意义）
  const seen = new Set()
  const dedupLeaks = []
  for (const l of [...leaks, ...bodyLeaks]) {
    const lastSeg = String(l.field).split(/[.[\]]/).pop() || l.field
    const k = `${l.type}:${lastSeg}`
    if (seen.has(k)) continue
    seen.add(k)
    dedupLeaks.push(l)
  }
  for (const l of dedupLeaks) flags.push(l.type)

  // 反常：罕见 host（由调用方传入，因为它需要全局计数）
  if (input.rare) flags.push('RARE')

  // flags 去重（多个 leaks 可能命中同一类型，如 user-agent 和 x-user-id 都是 LEAK_UID）
  const dedupFlags = [...new Set(flags)]

  return {
    id: input.id,
    method: input.method,
    host: input.host,
    path: input.path,
    reqSize: input.reqSize,
    respSize: input.respSize,
    status: input.status,
    duration: input.duration,
    ts: input.ts,
    flags: dedupFlags,
    leaks: dedupLeaks,
    bodySummary: summary,
    respSummary
  }
}

export { analyze, LARGE_SIZE, buildDetail, DETAIL_BODY_MAX }