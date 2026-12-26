import { useCallback, useEffect, useState } from 'react'
import { LayoutGrid, ScanLine, History as Hist, ShieldAlert, Activity, Settings as Cog, Info, PanelLeft, Sun, Moon, Ellipsis } from 'lucide-react'
import { health } from './api'
import * as P from './pages'
const NAV = [['Overview', LayoutGrid], ['Message Analyzer', ScanLine], ['Analysis History', Hist], ['Security Findings', ShieldAlert], ['System Status', Activity], ['Settings', Cog], ['About ASOD', Info]]
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch { return d } }
const safeHistory = value => Array.isArray(value) ? value.filter(r => r && typeof r === 'object' && ['ALLOW', 'REJECT', 'REVIEW'].includes(r.decision) && Array.isArray(r.reasons) && typeof r.time === 'number') : []
const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)) } catch { /* storage unavailable */ } }

export default function App() {
  const [page, setPage] = useState(0), [mini, setMini] = useState(false), [more, setMore] = useState(false)
  const [theme, setTheme] = useState(() => load('asod-theme', 'dark'))
  const [list, setList] = useState(() => safeHistory(load('asod-history', [])))
  const [result, setResult] = useState(null)
  const [status, setStatus] = useState({ ok: null, text: 'Checking…' })
  useEffect(() => { document.documentElement.dataset.theme = theme; save('asod-theme', theme) }, [theme])
  useEffect(() => save('asod-history', list), [list])
  const check = useCallback(async () => {
    try { await health(); setStatus({ ok: true, text: 'Connected', last: Date.now() }) }
    catch (e) { setStatus(s => ({ ok: false, text: 'Unavailable', last: s.last, error: e.message })) }
  }, [])
  useEffect(() => { check(); const id = setInterval(check, 30000); return () => clearInterval(id) }, [check])
  const go = i => { setPage(i); setMore(false); window.scrollTo(0, 0) }
  const open = r => { setResult(r); go(1) }
  const add = r => { setList(l => [r, ...l].slice(0, 500)); setResult(r) }
  const clear = () => { if (window.confirm('Clear all analysis history in this browser?')) { setList([]); setResult(null) } }
  const flip = () => setTheme(theme === 'dark' ? 'light' : 'dark')
  const item = (i, label) => { const [name, Icon] = NAV[i]; return <button key={name} type="button" className="nav" aria-label={name} title={name} aria-current={page === i ? 'page' : undefined} onClick={() => go(i)}><Icon size={20} /><span>{label || name}</span></button> }
  const props = { list, open, status, check, add, result, setResult, clear, theme, flip }
  const Page = [P.Overview, P.Analyzer, P.History, P.Findings, P.Status, P.Settings, P.About][page]
  return <div className={'app' + (mini ? ' mini' : '')}>
    <nav className="side"><b className="brand"><ShieldAlert size={24} /><span>ASOD</span></b>
      <p>Anti-SMS-of-Death</p>{[0, 1, 2, 3].map(i => item(i))}{[4, 5, 6].map(i => item(i))}
      <button className="nav collapse" onClick={() => setMini(!mini)} aria-label="Collapse sidebar"><PanelLeft size={20} /><span>Collapse</span></button></nav>
    <main><header><h1>{NAV[page][0]}</h1><span className={'conn ' + (status.ok ? 'ALLOW' : status.ok === false ? 'REJECT' : '')}>● {status.text}</span>
      <button onClick={flip} aria-label="Switch theme">{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button></header>
      <Page {...props} /></main>
    {more && <div className="sheet" id="mobile-more-menu" role="group" aria-label="More navigation">{[4, 5, 6].map(i => item(i))}</div>}
    <nav className="bottom">{item(0)}{item(2, 'History')}<span className="scan">{item(1, 'Analyze')}</span>{item(3, 'Findings')}
      <button type="button" className="nav" aria-expanded={more} aria-current={page >= 4 ? 'page' : undefined} aria-controls="mobile-more-menu" onClick={() => setMore(!more)}><Ellipsis size={20} /><span>More</span></button></nav>
  </div>
}
