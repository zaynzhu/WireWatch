import React from 'react'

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
  const re = /(MASKED_TOKEN|MASKED_IP|MASKED_UID|MASKED_HOST|MASKED_GEO)/g
  let last = 0
  let m
  let i = 0
  while ((m = re.exec(summary)) !== null) {
    if (m.index > last) parts.push(summary.slice(last, m.index))
    const cls = m[1].replace('MASKED_', 'leak-').toLowerCase()
      .replace('token', 'token').replace('ip', 'ip').replace('uid', 'uid')
      .replace('host', 'host').replace('geo', 'geo')
    parts.push(<span key={i++} className={cls}>{m[1]}</span>)
    last = m.index + m[0].length
  }
  if (last < summary.length) parts.push(summary.slice(last))
  return parts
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
              const hasSummary = r.bodySummary || r.respSummary
              const isOpen = expanded.has(r.id)
              return (
                <React.Fragment key={r.id}>
                  <tr
                    className={abnormal ? 'abnormal' : ''}
                    style={{ cursor: hasSummary ? 'pointer' : 'default' }}
                    onClick={() => hasSummary && toggleRow(r.id)}
                  >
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
                  {isOpen && hasSummary && (
                    <tr className="summary-row">
                      <td colSpan={8}>
                        <div className="sum-label">请求体摘要（敏感值已打码）：</div>
                        <pre>{r.bodySummary ? highlightSummary(r.bodySummary) : '(无请求体)'}</pre>
                        {r.respSummary && (
                          <>
                            <div className="sum-label" style={{ marginTop: 8 }}>响应体摘要：</div>
                            <pre>{highlightSummary(r.respSummary)}</pre>
                          </>
                        )}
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