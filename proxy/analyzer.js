// 请求分析模块：把一次请求/响应的数据加工成仪表盘记录 + flags + leaks + 脱敏摘要
// 单独抽出来，代理层只负责转发和 buffer，分析逻辑与此解耦
// 第二阶段加 HTTPS 时，代理层换 TLS 入口，本模块不变

const LARGE_SIZE = 1 * 1024 * 1024 // 异常大小阈值：1MB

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

// 敏感字段检测规则
// match: 'name' = 匹配字段名关键字；'value' = 匹配值的正则
const LEAK_RULES = [
  { type: 'LEAK_TOKEN', match: 'name', pats: ['token', 'key', 'secret', 'auth', 'jwt', 'access_token', 'refresh_token', 'apikey', 'api_key'] },
  { type: 'LEAK_IP', match: 'value', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
  { type: 'LEAK_UID', match: 'name', pats: ['user', 'uid', 'userid', 'user_id', 'account', 'login', 'username'] },
  { type: 'LEAK_HOST', match: 'name', pats: ['host', 'hostname', 'machine', 'device', 'node', 'computer'] },
  { type: 'LEAK_GEO', match: 'name', pats: ['region', 'area', 'country', 'city', 'province', 'geo', 'latitude', 'longitude', 'address'] }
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
    const k = decodeURIComponent(pair.slice(0, eq).trim())
    const v = decodeURIComponent(pair.slice(eq + 1).trim())
    const hit = matchName(k)
    if (hit) leaks.push({ field: k, type: hit, _valueRe: new RegExp(`(${escapeRe(k)}=)([^&;\\s]+)`, 'g') })
    else if (LEAK_RULES.find(r => r.type === 'LEAK_IP').re.test(v)) {
      leaks.push({ field: k, type: 'LEAK_IP', _valueRe: new RegExp(`(${escapeRe(k)}=)([^&;\\s]+)`, 'g') })
    }
  }
}

function matchName(name) {
  const n = String(name).toLowerCase()
  for (const rule of LEAK_RULES) {
    if (rule.match !== 'name') continue
    for (const p of rule.pats) {
      if (n === p || n.includes(p)) return rule.type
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

// 综合判定：生成完整记录
// input: { id, method, host, path, reqHeaders, resHeaders, reqSize, respSize, status, duration, ts, reqBody, resContentType }
function analyze(input) {
  const flags = []
  const leaks = []

  // 反常：非常规方法
  if (!NORMAL_METHODS.has(input.method)) flags.push('ODD_METHOD')

  // 反常：非成功状态码
  if (input.status >= 500) flags.push('5XX')
  else if (input.status >= 400) flags.push('4XX')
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

  // 去重 leaks（headers + body 可能有同字段）
  const seen = new Set()
  const dedupLeaks = []
  for (const l of [...leaks, ...bodyLeaks]) {
    const k = `${l.type}:${l.field}`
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
    bodySummary: summary
  }
}

export { analyze, LARGE_SIZE }