import React from 'react'
import RequestTable from './components/RequestTable.jsx'
import HostBarChart from './components/HostBarChart.jsx'

const WS_URL = 'ws://127.0.0.1:18889'
const MAX_ROWS = 500

export default function App() {
  const [rows, setRows] = React.useState([])          // 表格行（最新在顶部，上限 500）
  const [hostCounts, setHostCounts] = React.useState({}) // 域名聚合（所有历史，无上限）
  const [abnormalOnly, setAbnormalOnly] = React.useState(false)
  const [abnormalCount, setAbnormalCount] = React.useState(0)
  const [totalSeen, setTotalSeen] = React.useState(0)
  const [conn, setConn] = React.useState('connecting')
  const wsRef = React.useRef(null)
  const retryRef = React.useRef(0)

  React.useEffect(() => {
    let stopped = false
    function connect() {
      const ws = new WebSocket(WS_URL)
      wsRef.current = ws

      ws.onopen = () => {
        if (stopped) return
        retryRef.current = 0
        setConn('ok')
      }
      ws.onmessage = (ev) => {
        if (stopped) return
        let data
        try {
          data = JSON.parse(ev.data)
        } catch {
          return
        }
        // 历史补发：用快照初始化状态，避免重连/刷新丢数据
        if (data.type === 'replay') {
          const records = Array.isArray(data.records) ? data.records : []
          setTotalSeen(data.totalSeen || 0)
          setAbnormalCount(data.abnormalSeen || 0)
          setHostCounts(data.hostCounts || {})
          // records 是正序老→新，转成最新在顶部
          setRows(records.slice().reverse().slice(0, MAX_ROWS))
          return
        }
        // 实时记录
        const rec = data
        setTotalSeen((n) => n + 1)
        // 反常计数同样排除 RARE / TELEMETRY_BLOCKED（与表格高亮口径一致）
        if (rec.flags && rec.flags.some((f) => f !== 'RARE' && f !== 'TELEMETRY_BLOCKED' && f !== 'WS_SEND' && f !== 'WS_RECV')) {
          setAbnormalCount((n) => n + 1)
        }
        // 表格：最新在顶部，上限 500
        setRows((prev) => [rec, ...prev].slice(0, MAX_ROWS))
        // 域名聚合：累加
        setHostCounts((prev) => {
          const next = { ...prev }
          next[rec.host] = (next[rec.host] || 0) + 1
          return next
        })
      }
      ws.onclose = () => {
        if (stopped) return
        setConn('bad')
        // 指数退避重连
        const delay = Math.min(1000 * 2 ** retryRef.current, 16000)
        retryRef.current += 1
        setTimeout(connect, delay)
      }
      ws.onerror = () => {
        // 触发 close 重连，这里不额外处理
      }
    }
    connect()
    return () => {
      stopped = true
      if (wsRef.current) wsRef.current.close()
    }
  }, [])

  return (
    <div className="app">
      <div className="topbar">
        <h1>WireWatch</h1>
        <span className={`conn ${conn === 'ok' ? 'ok' : 'bad'}`}>
          {conn === 'ok' ? '● 已连接' : conn === 'connecting' ? '● 连接中…' : '● 已断开（重连中）'}
        </span>
        <span className="stat">已捕获 <b>{totalSeen}</b> 条</span>
        <span className="stat">反常 <span className="abn">{abnormalCount}</span> 条</span>
        <span className="spacer" />
        <label className="toggle">
          <input
            type="checkbox"
            checked={abnormalOnly}
            onChange={(e) => setAbnormalOnly(e.target.checked)}
          />
          仅看反常
        </label>
      </div>

      <div className="grid">
        <RequestTable
          rows={rows}
          abnormalOnly={abnormalOnly}
          onToggleAbnormal={() => setAbnormalOnly((v) => !v)}
          abnormalCount={abnormalCount}
          totalSeen={totalSeen}
        />
        <HostBarChart hostCounts={hostCounts} />
      </div>
    </div>
  )
}