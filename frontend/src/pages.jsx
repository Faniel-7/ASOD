import { useState } from 'react'
import { API, processMessage } from './api'
import { Card, Records, Result, Badge, META } from './ui'
import { Donut, Activity } from './charts'
const TYPES = ['binary_sms', 'wap_push']

export function Overview({ list, open, status, ...rest }) {
  const cards = [['Total analyzed', null, 'All saved analyses'], ['Allowed', 'ALLOW', 'Passed checks'], ['Rejected', 'REJECT', 'Invalid or malformed'], ['Review', 'REVIEW', 'Needs attention']]
  return <><Analyzer {...rest} />
    <Card title="The three decisions">{Object.entries(META).map(([d, m]) => <p key={d}><Badge d={d} /> {m[1]}</p>)}</Card>
    <div className="stats">{cards.map(([t, d, s]) => <Card key={t}><p>{t}</p><strong className={d}>{list.filter(r => !d || r.decision === d).length}</strong><small>{s}</small></Card>)}</div>
    <div className="two"><Donut list={list} /><Activity list={list} /></div>
    <div className="two">{['Finding severity', 'Finding category'].map(t => <Card key={t} title={t}><p className="muted">Not available. The backend does not return this information.</p></Card>)}</div>
    <Card title="Recent activity"><Records list={list.slice(0, 5)} open={open} /></Card>
    <Card title="Connection"><p>{status.text}</p></Card></>
}
export function Analyzer({ add, result, setResult }) {
  const empty = { type: 'binary_sms', content: '', length: '' }
  const [f, setF] = useState(empty), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const set = k => e => setF({ ...f, [k]: e.target.value })
  const clean = f.content.replace(/\s/g, '')
  const valid = clean.length > 0 && clean.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(clean)
  async function submit(e) {
    e.preventDefault(); setResult(null)
    if (!f.type.trim()) return setError('Choose or enter a message type.')
    if (!valid) return setError('Enter valid Base64 text.')
    if (!/^\d+$/.test(f.length)) return setError('Declared length must be a whole number, 0 or more.')
    setError(''); setBusy(true)
    try {
      const out = await processMessage({ message_type: f.type.trim(), content_base64: clean, declared_length: Number(f.length) })
      add({ ...out, id: crypto.randomUUID?.() || String(Date.now()), time: Date.now(), type: f.type.trim(), length: Number(f.length) })
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return <div className="two top"><Card title="Message"><form className="stack" onSubmit={submit} noValidate>
    <label>Message type<select value={f.type} onChange={set('type')}>{TYPES.map(t => <option key={t} value={t}>{t}</option>)}</select></label>
    <label>Message content (Base64)<textarea rows="8" value={f.content} onChange={set('content')} spellCheck="false" />{valid && <small>Decoded size: {atob(clean).length} bytes</small>}</label>
    <label>Declared length (bytes)<input inputMode="numeric" value={f.length} onChange={set('length')} /></label>
    {error && <p className="error" role="alert">{error}</p>}
    <div className="row"><button className="primary" disabled={busy}>{busy ? 'Analyzing…' : 'Analyze'}</button><button type="button" disabled={busy} onClick={() => { setF(empty); setError(''); setResult(null) }}>Clear</button></div>
  </form></Card><Card title="Result">{result ? <Result r={result} /> : <p className="muted">{busy ? 'Waiting for the backend…' : 'The decision and reasons appear here.'}</p>}</Card></div>
}
export function History({ list, open, clear }) {
  const [q, setQ] = useState(''), [d, setD] = useState(''), [t, setT] = useState(''), [day, setDay] = useState('')
  const shown = list.filter(r => (!d || r.decision === d) && (!t || r.type === t) && (!day || new Date(r.time).toLocaleDateString('en-CA') === day) && (`${r.type || ''} ${(r.reasons || []).join(' ')}`).toLowerCase().includes(q.toLowerCase()))
  return <><div className="filters"><input aria-label="Search" placeholder="Search type or reason" value={q} onChange={e => setQ(e.target.value)} />
    <select aria-label="Decision" value={d} onChange={e => setD(e.target.value)}><option value="">All decisions</option><option>ALLOW</option><option>REJECT</option><option>REVIEW</option></select>
    <select aria-label="Message type" value={t} onChange={e => setT(e.target.value)}><option value="">All types</option>{[...new Set(list.map(r => r.type))].map(x => <option key={x}>{x}</option>)}</select>
    <input aria-label="Date" type="date" value={day} onChange={e => setDay(e.target.value)} /></div>
    <Card title="Saved in this browser only"><Records list={shown} open={open} /><button onClick={clear} disabled={!list.length}>Clear history</button></Card></>
}
export function Findings({ list, open }) {
  const [q, setQ] = useState('')
  const items = list.flatMap(r => (r.reasons || []).map((text, i) => ({ r, text, key: `${r.id || r.time}-${i}` }))).filter(x => x.text.toLowerCase().includes(q.toLowerCase()))
  return <><input aria-label="Search findings" placeholder="Search reasons" value={q} onChange={e => setQ(e.target.value)} />
    <Card title="Reasons returned by the backend"><p className="muted">Finding codes, severity and category are not provided by the API, so they cannot be filtered.</p>
      {items.length ? <ul className="records">{items.map(x => <li key={x.key}><span><b>{x.text}</b><small>{x.r.type}, {x.r.decision}</small></span><button onClick={() => open(x.r)}>View analysis</button></li>)}</ul> : <p className="muted">No reasons to show.</p>}</Card></>
}
export const Status = ({ status, check }) => <Card title="System status">
  <p>Backend: {status.text}</p><p>Frontend: running</p><p>Last successful check: {status.last ? new Date(status.last).toLocaleString() : 'none yet'}</p>
  {status.error && <p className="error">{status.error}</p>}<button onClick={check}>Check again</button>
  <p className="muted">A healthy API does not mean the telecom network is secure.</p></Card>
export const Settings = ({ theme, flip, clear }) => <><Card title="Appearance"><button onClick={flip}>Use {theme === 'dark' ? 'light' : 'dark'} mode</button></Card>
  <Card title="Connection"><p>API base address: <code>{API}</code></p></Card>
  <Card title="Local data"><p>History is stored in this browser. Message content is not saved.</p><button onClick={clear}>Clear history</button></Card>
  <Card title="Application"><p>ASOD frontend 0.1.0</p></Card></>
export const About = () => <>{[['What ASOD is', 'A defensive tool that inspects binary SMS and WAP Push message structures. It does not send messages or attack devices.'], ['Why it matters', 'Malformed structures can be unsafe for software that processes them.'], ['How it works', 'The backend analyzes the structure, validates protocol data and returns a decision with reasons.'], ['The decisions', 'ALLOW: passed the current checks. REJECT: invalid or malformed. REVIEW: needs further inspection.'], ['Limits', 'A result covers only the current checks. ALLOW is not a guarantee of safety.']].map(([t, x]) => <Card key={t} title={t}><p>{x}</p></Card>)}</>
