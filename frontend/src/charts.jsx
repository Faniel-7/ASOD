import { useState } from 'react'
import { Card } from './ui'
export function Donut({ list }) {
  const n = ['ALLOW', 'REJECT', 'REVIEW'].map(d => [d, list.filter(r => r.decision === d).length])
  const pct = c => Math.round(c / list.length * 100)
  const a = n[0][1] / (list.length || 1) * 100, b = a + n[1][1] / (list.length || 1) * 100
  return <Card title="Decision distribution">{!list.length ? <p className="muted">No data yet.</p> : <div className="donut-row">
    <div className="donut" role="img" aria-label={n.map(([d, c]) => `${d} ${c}`).join(', ')} style={{ background: `conic-gradient(var(--ALLOW) 0 ${a}%,var(--REJECT) 0 ${b}%,var(--REVIEW) 0)` }} />
    <ul className="legend">{n.map(([d, c]) => <li key={d}><i className={d} />{d}: {c} ({pct(c)}%)</li>)}</ul></div>}</Card>
}
export function Activity({ list }) {
  const [days, setDays] = useState(7)
  const size = days === 1 ? 24 : days, step = days * 864e5 / size, start = Date.now() - days * 864e5
  const bins = Array(size).fill(0)
  list.forEach(r => { const i = Math.floor((r.time - start) / step); if (i >= 0) bins[Math.min(i, size - 1)]++ })
  const max = Math.max(1, ...bins), pts = bins.map((v, i) => `${i / (size - 1) * 600},${110 - v / max * 100}`).join(' ')
  return <Card title="Analyses over time">
    <div className="row">{[[1, '24 hours'], [7, '7 days'], [30, '30 days']].map(([d, t]) => <button key={d} aria-pressed={days === d} onClick={() => setDays(d)}>{t}</button>)}</div>
    {bins.some(Boolean) ? <><svg viewBox="0 0 600 115" preserveAspectRatio="none" role="img" aria-label={`${bins.reduce((s, v) => s + v, 0)} analyses`}><polyline points={pts} /></svg><p className="muted">Peak per {days === 1 ? 'hour' : 'day'}: {max}</p></> : <p className="muted">No analyses in this period.</p>}
  </Card>
}
