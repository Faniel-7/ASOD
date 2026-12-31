export const API = import.meta.env.VITE_API_BASE_URL || '/api'
async function call(path, options) {
  let res
  try { res = await fetch(API + path, { ...options, signal: AbortSignal.timeout(10000) }) }
  catch { throw new Error('Cannot reach the backend. Check that it is running, then try again.') }
  if (!res.ok) {
    const body = await res.json().catch(() => null)
    const detail = Array.isArray(body?.detail) ? body.detail.map(d => d.msg).join('; ') : body?.detail
    throw new Error(`The backend returned ${res.status}. ${detail || ''}`)
  }
  return res.json().catch(() => ({}))
}
export const health = () => call('/health')
export async function processMessage(payload) {
  const data = await call('/messages/process', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
  const decision = String(data.decision).toUpperCase()
  if (!['ALLOW', 'REJECT', 'REVIEW'].includes(decision)) throw new Error('The backend sent an unknown decision.')
  return { decision, reasons: (data.reasons || []).map(r => typeof r === 'string' ? r : JSON.stringify(r)) }
}
