import React from 'react'

const WS_PORT = 18889
const DETAIL_URL = `http://127.0.0.1:${WS_PORT}/detail`

const FLAG_META = {
  SCAN: { label: 'SCAN', cls: 'SCAN' },
  ODD_METHOD: { label: 'ODD METHOD', cls: 'ODD_METHOD' },
  ERR: { label: 'ERR', cls: 'ERR' },
  LARGE: { label: 'LARGE', cls: 'LARGE' },
  RARE: { label: 'RARE', cls: 'RARE' },
  TELEMETRY_BLOCKED: { label: '遥测被拒', cls: 'TELEMETRY_BLOCKED' },
  WS_SEND: { label: 'WS→', cls: 'WS_SEND' },
  WS_RECV: { label: 'WS←', cls: 'WS_RECV' },
  LEAK_TOKEN: { label: 'LEAK:TOKEN', cls: 'LEAK_TOKEN' },
  LEAK_IP: { label: 'LEAK:IP', cls: 'LEAK_IP' },
  LEAK_UID: { label: 'LEAK:UID', cls: 'LEAK_UID' },
  LEAK_HOST: { label: 'LEAK:HOST', cls: 'LEAK_HOST' },
  LEAK_GEO: { label: 'LEAK:GEO', cls: 'LEAK_GEO' }
}

function fmtTs(ms) {
  const d = new Date(ms)
  const pad = (n, l = 2) => String(n).padStart(l, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`
}

function fmtSize(n) {
  if (n < 1024) return `${n}B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}KB`
  return `${(n / 1024 / 1024).toFixed(2)}MB`
}

function statusClass(s) {
  if (s >= 500 || s === 0) return 's5'
  if (s >= 400) return 's4'
  if (s >= 300) return 's3'
  return 's2'
}

// 把脱敏摘要里的 MASKED_xxx 包一层高亮 span
function highlightSummary(summary) {
  if (!summary) return null
  const parts = []
  const re = /(MASKED_TOKEN|MASKED_IP|MASKED_UID|MASKED_HOST|MASKED_GEO|MASKED · 原长 \d+ 字符)/g
  let last = 0
  let m
  let i = 0
  while ((m = re.exec(summary)) !== null) {
    if (m.index > last) parts.push(summary.slice(last, m.index))
    parts.push(<span key={i++} className="masked">{m[1]}</span>)
    last = m.index + m[0].length
  }
  if (last < summary.length) parts.push(summary.slice(last))
  return parts
}

function HeadersTable({ headers }) {
  if (!headers || headers.length === 0) return <div className="detail-empty">（无）</div>
  return (
    <table className="detail-headers">
      <tbody>
        {headers.map(([name, value], i) => (
          <tr key={i}>
            <td className="h-name">{name}</td>
            <td className="h-val">{highlightMasked(String(value))}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// 头值里 MASKED_xxx 或 鉴权掩码（前缀…[MASKED · 原长 N 字符]）高亮
function highlightMasked(v) {
  if (!v.includes('MASKED')) return v
  const re = /(MASKED_[A-Z]+|[^\s]*…\[MASKED · 原长 \d+ 字符\])/g
  const parts = []
  let last = 0
  let m
  let i = 0
  while ((m = re.exec(v)) !== null) {
    if (m.index > last) parts.push(v.slice(last, m.index))
    parts.push(<span key={i++} className="masked">{m[1]}</span>)
    last = m.index + m[0].length
  }
  if (last < v.length) parts.push(v.slice(last))
  return parts
}

function BodyBlock({ label, text, truncated, binary }) {
  if (!text) return null
  return (
    <div className="detail-body-block">
      <div className="sum-label">
        {label}
        {binary && <span className="detail-badge">二进制（十六进制前 64 字节）</span>}
        {truncated && <span className="detail-badge">已截断（64KB 上限）</span>}
      </div>
      <pre>{highlightMasked(highlightSummary(text) ?? text)}</pre>
    </div>
  )
}

// 请求详情面板：点开行时按需拉取 /detail/:id（服务端已脱敏），失败降级为 500 字摘要
function DetailPanel({ id, bodySummary, respSummary }) {
  const [state, setState] = React.useState({ status: 'loading', detail: null })

  React.useEffect(() => {
    let dead = false
    setState({ status: 'loading', detail: null })
    fetch(`${DETAIL_URL}/${id}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((d) => { if (!dead) setState({ status: 'ok', detail: d }) })
      .catch(() => { if (!dead) setState({ status: 'miss', detail: null }) })
    return () => { dead = true }
  }, [id])

  if (state.status === 'loading') return <div className="detail-loading">详情加载中…</div>
  if (state.status === 'miss') {
    return (
      <>
        <div className="detail-warn">⚠ 详情已过保留窗口，以下为 500 字脱敏摘要</div>
        <BodyBlock label="请求体摘要（敏感值已打码）：" text={bodySummary} />
        {respSummary && <BodyBlock label="响应体摘要：" text={respSummary} />}
      </>
    )
  }
  const d = state.detail
  return (
    <>
      <div className="detail-warn">⚠ 详情已按 LEAK 规则打码，未必覆盖全部敏感内容，请勿外传</div>
      <div className="detail-cols">
        <div>
          <div className="sum-label">请求头</div>
          <HeadersTable headers={d.reqHeaders} />
        </div>
        <div>
          <div className="sum-label">响应头</div>
          <HeadersTable headers={d.resHeaders} />
        </div>
      </div>
      <BodyBlock label="请求体（敏感值已打码）：" text={d.reqBody} truncated={d.reqTruncated} binary={d.reqBinary} />
      <BodyBlock label="响应体（敏感值已打码）：" text={d.resBody} truncated={d.resTruncated} binary={d.resBinary} />
    </>
  )
}

export default function RequestTable({ rows, abnormalOnly, onToggleAbnormal, abnormalCount, totalSeen }) {
  const [expanded, setExpanded] = React.useState(new Set())

  const toggleRow = (id) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const shown = abnormalOnly ? rows.filter((r) => r.flags.some((f) => f !== 'RARE' && f !== 'TELEMETRY_BLOCKED' && f !== 'WS_SEND' && f !== 'WS_RECV')) : rows

  return (
    <div className="table-panel">
      <h2>请求流（最新在顶部，最多 500 条）</h2>
      <div className="tbl-scroll">
        <table className="req">
          <thead>
            <tr>
              <th style={{ width: 96 }}>时间</th>
              <th style={{ width: 56 }}>方法</th>
              <th style={{ width: 160 }}>Host</th>
              <th>Path</th>
              <th style={{ width: 48 }}>状态</th>
              <th style={{ width: 70 }}>大小</th>
              <th style={{ width: 54 }}>耗时</th>
              <th>标记</th>
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 && (
              <tr className="empty">
                <td colSpan={8}>
                  {totalSeen === 0
                    ? '等待请求… 用 curl -x http://localhost:18888 http://example.com 发起一个'
                    : '当前过滤下无请求'}
                </td>
              </tr>
            )}
            {shown.map((r) => {
              // 只“硬异常”才红：遥测被拒、罕见域名不触发高亮
              const abnormal = r.flags.some((f) => f !== 'RARE' && f !== 'TELEMETRY_BLOCKED' && f !== 'WS_SEND' && f !== 'WS_RECV')
              const isOpen = expanded.has(r.id)
              return (
                <React.Fragment key={r.id}>
                  <tr className={abnormal ? 'abnormal' : ''} style={{ cursor: 'pointer' }} onClick={() => toggleRow(r.id)}>
                    <td className="ts">{fmtTs(r.ts)}</td>
                    <td><span className={`method ${r.method}`}>{r.method}</span></td>
                    <td className="col-host" title={r.host}>{r.host}</td>
                    <td className="col-path">{r.path}</td>
                    <td><span className={`status ${statusClass(r.status)}`}>{r.status || '—'}</span></td>
                    <td>{fmtSize(r.respSize)}</td>
                    <td>{r.duration}ms</td>
                    <td>
                      <div className="flags">
                        {r.flags.map((f) => {
                          const meta = FLAG_META[f]
                          if (!meta) return <span key={f} className="chip">{f}</span>
                          return <span key={f} className={`chip ${meta.cls}`}>{meta.label}</span>
                        })}
                      </div>
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="summary-row">
                      <td colSpan={8}>
                        <DetailPanel id={r.id} bodySummary={r.bodySummary} respSummary={r.respSummary} />
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}