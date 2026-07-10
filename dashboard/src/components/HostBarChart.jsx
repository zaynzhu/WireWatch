import React from 'react'

// 按域名聚合的请求计数柱状图：统计所有历史请求，显示 Top 10 降序
export default function HostBarChart({ hostCounts }) {
  const entries = Object.entries(hostCounts)
  entries.sort((a, b) => b[1] - a[1])
  const top = entries.slice(0, 10)
  const max = top.length ? top[0][1] : 1

  return (
    <div className="chart-panel">
      <h2>域名聚合 · Top 10（累计）</h2>
      <div className="chart">
        {top.length === 0 && <div className="empty">暂无数据</div>}
        {top.map(([host, count]) => (
          <div className="bar-row" key={host} title={host}>
            <div className="bar-host">{host}</div>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${(count / max) * 100}%` }} />
            </div>
            <div className="bar-count">{count}</div>
          </div>
        ))}
      </div>
    </div>
  )
}