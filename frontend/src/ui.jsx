import { Check, X, TriangleAlert } from 'lucide-react'
export const META = { ALLOW: [Check, 'Passed the current checks'], REJECT: [X, 'Invalid or malformed'], REVIEW: [TriangleAlert, 'Needs further inspection'] }
export const Card = ({ title, children, className = '' }) => <section className={'card ' + className}>{title && <h2>{title}</h2>}{children}</section>
export const Badge = ({ d }) => { const Icon = META[d][0]; return <span className={'badge ' + d}><Icon size={14} />{d}</span> }
export function Result({ r }) {
  const Icon = META[r.decision][0]
  const copy = () => navigator.clipboard?.writeText(`${r.decision}\n${r.reasons.join('\n')}`)
  return <div className="stack" aria-live="polite">
    <div className={'verdict ' + r.decision}><Icon size={32} /><div><strong>{r.decision}</strong><p>{META[r.decision][1]}</p></div></div>
    <p className="muted">{r.type}, {r.length} bytes declared, {new Date(r.time).toLocaleString()}</p>
    {r.reasons?.length ? <ul>{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p>The backend returned no reasons.</p>}
    <button onClick={copy}>Copy result</button>
  </div>
}
export function Records({ list, open }) {
  if (!list.length) return <p className="muted">No analyses yet. Analyze a message to see it here.</p>
  return <ul className="records">{list.map(r => <li key={r.id}><span><b>{r.type}</b><small>{new Date(r.time).toLocaleString()}, reasons: {r.reasons.length}</small></span><Badge d={r.decision} /><button onClick={() => open(r)}>View</button></li>)}</ul>
}
