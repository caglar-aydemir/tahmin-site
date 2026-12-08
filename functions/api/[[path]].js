// Cloudflare Pages Function: üyelik + veri servisi. KV bağlaması adı: DB. Ortam değişkeni: ADMIN_TOKEN.
const enc = new TextEncoder()
const DAY = 86400
const ITERS = 100000 // Workers'ın PBKDF2 üst sınırı
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  })
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((x) => x.toString(16).padStart(2, '0')).join('')
const ALPHA = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789'
const tempPassword = (n = 10) => [...crypto.getRandomValues(new Uint8Array(n))].map((x) => ALPHA[x % ALPHA.length]).join('')
const eq = (a, b) => {
  a = String(a); b = String(b)
  if (a.length !== b.length) return false
  let r = 0
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return r === 0
}
async function hashPw(pw, saltB64, iters = ITERS) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: iters }, key, 256)
  return b64(bits)
}
const norm = (u) => String(u || '').trim().toLowerCase()
const validUser = (u) => /^[a-z0-9._-]{3,24}$/.test(u)
const todayTR = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Istanbul' }).format(new Date())
const readBody = async (req) => { try { return await req.json() } catch { return {} } }
const cookieOf = (req, name) => {
  const m = (req.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'))
  return m ? m[1] : null
}
const setCookie = (v, maxAge) => `sid=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`

async function makeRecord(password, initial) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)))
  return { salt, iters: ITERS, hash: await hashPw(password, salt), initial: initial ? password : null, created: new Date().toISOString(), changed: null }
}
async function session(env, req) {
  const sid = cookieOf(req, 'sid')
  if (!sid || !/^[0-9a-f]{64}$/.test(sid)) return null
  const s = await env.DB.get('s:' + sid, 'json')
  if (!s) return null
  const rec = await env.DB.get('u:' + s.u, 'json')   // silinen üyenin oturumu da düşer
  return rec ? { sid, u: s.u, rec } : null
}
function isAdmin(env, req) {
  const t = env.ADMIN_TOKEN
  if (!t || t.length < 20) return false
  const h = req.headers.get('Authorization') || ''
  return h.startsWith('Bearer ') && eq(h.slice(7), t)
}
const ROLES = ['member', 'super', 'admin']
const roleOf = (env, u, rec) => (adminNames(env).has(u) ? 'admin' : ROLES.includes(rec?.role) ? rec.role : 'member')
const adminNames = (env) => new Set(String(env.ADMIN_USERS || '').split(',').map(norm).filter(Boolean))
async function listUsers(env) {
  const out = []
  let cursor
  do {
    const r = await env.DB.list({ prefix: 'u:', cursor })
    for (const k of r.keys) {
      const rec = await env.DB.get(k.name, 'json')
      if (rec) out.push({ username: k.name.slice(2), initial: rec.initial, created: rec.created, changed: rec.changed, role: roleOf(env, k.name.slice(2), rec), fixed: adminNames(env).has(k.name.slice(2)) })
    }
    cursor = r.list_complete ? undefined : r.cursor
  } while (cursor)
  return out.sort((a, b) => a.username.localeCompare(b.username))
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url)
  const path = url.pathname.replace(/^\/api\/?/, '').replace(/\/$/, '')
  const m = request.method
  if (!env.DB) return json({ error: 'KV bağlı değil (DB)' }, 500)
  try {
    // Değiştiren her istekte özel başlık şart: başka sitelerden gelen formlar/istekler geçemez
    if (m !== 'GET' && !request.headers.get('X-Requested-With') && !request.headers.get('Authorization')) return json({ error: 'yasak' }, 403)

    /* ------------------------------ yönetici uçları ------------------------------ */
    if (path.startsWith('admin/')) {
      let by = isAdmin(env, request) ? '*' : null
      if (!by) { const ss = await session(env, request); if (ss && roleOf(env, ss.u, ss.rec) === 'admin') by = ss.u }
      if (!by) return json({ error: 'yetkisiz' }, 401)
      if (path === 'admin/users' && m === 'GET') return json({ users: await listUsers(env) })
      if (path === 'admin/users' && m === 'POST') {
        const b = await readBody(request); const u = norm(b.username); const pw = String(b.password || '')
        if (!validUser(u)) return json({ error: 'Kullanıcı adı 3-24 karakter: harf, rakam, . _ -' }, 400)
        if (pw.length < 8) return json({ error: 'Şifre en az 8 karakter olmalı' }, 400)
        if (await env.DB.get('u:' + u)) return json({ error: 'Bu kullanıcı adı var' }, 409)
        const rec = await makeRecord(pw, true)
        if (ROLES.includes(b.role)) rec.role = b.role
        await env.DB.put('u:' + u, JSON.stringify(rec))
        return json({ ok: true })
      }
      if (path === 'admin/reset' && m === 'POST') {
        const b = await readBody(request); const u = norm(b.username)
        const old = await env.DB.get('u:' + u, 'json')
        if (!old) return json({ error: 'Kullanıcı yok' }, 404)
        const pw = String(b.password || '') || tempPassword()
        if (pw.length < 8) return json({ error: 'Şifre en az 8 karakter olmalı' }, 400)
        const nrec = await makeRecord(pw, true)
        if (old.role) nrec.role = old.role
        await env.DB.put('u:' + u, JSON.stringify(nrec))
        await env.DB.delete('f:' + u)
        return json({ ok: true, password: pw })
      }
      if (path === 'admin/role' && m === 'POST') {
        const b = await readBody(request); const ru = norm(b.username)
        if (!ROLES.includes(b.role)) return json({ error: 'Geçersiz yetki' }, 400)
        if (ru === by) return json({ error: 'Kendi yetkini değiştiremezsin' }, 400)
        if (adminNames(env).has(ru)) return json({ error: 'Bu hesabın admin yetkisi sabit (wrangler.jsonc)' }, 400)
        const rec = await env.DB.get('u:' + ru, 'json')
        if (!rec) return json({ error: 'Kullanıcı yok' }, 404)
        rec.role = b.role
        await env.DB.put('u:' + ru, JSON.stringify(rec))
        return json({ ok: true })
      }
      if (path === 'admin/delete' && m === 'POST') {
        const b = await readBody(request); const du = norm(b.username)
        if (du === by) return json({ error: 'Kendi hesabını silemezsin' }, 400)
        await env.DB.delete('u:' + du); await env.DB.delete('c:' + du); return json({ ok: true })
      }
      if (path === 'admin/data-full' && m === 'PUT') {
        const text = await request.text()
        if (text.length > 5_000_000) return json({ error: 'çok büyük' }, 413)
        const d = JSON.parse(text)
        if (!d || !Array.isArray(d.items)) return json({ error: 'geçersiz veri' }, 400)
        await env.DB.put('data_full', text)
        return json({ ok: true, count: d.items.length })
      }
      if (path === 'admin/data' && m === 'PUT') {
        const text = await request.text()
        if (text.length > 5_000_000) return json({ error: 'çok büyük' }, 413)
        const d = JSON.parse(text)
        if (!d || d.mode !== 'public' || !Array.isArray(d.items)) return json({ error: 'geçersiz veri' }, 400)
        await env.DB.put('data', text)
        return json({ ok: true, count: d.items.length })
      }
      return json({ error: 'bulunamadı' }, 404)
    }

    /* ------------------------------ üye uçları ------------------------------ */
    if (path === 'login' && m === 'POST') {
      const b = await readBody(request); const u = norm(b.username); const pw = String(b.password || '')
      const fk = 'f:' + u
      const fails = parseInt((await env.DB.get(fk)) || '0', 10)
      if (fails >= 5) return json({ error: 'Çok fazla hatalı deneme. 15 dakika sonra tekrar dene.' }, 429)
      const rec = validUser(u) ? await env.DB.get('u:' + u, 'json') : null
      const ok = rec ? eq(await hashPw(pw, rec.salt, rec.iters), rec.hash) : (await hashPw(pw, 'AAAAAAAAAAAAAAAAAAAAAA==', ITERS), false)
      if (!ok) {
        if (validUser(u)) await env.DB.put(fk, String(fails + 1), { expirationTtl: 900 })
        return json({ error: 'Kullanıcı adı veya şifre hatalı' }, 401)
      }
      await env.DB.delete(fk)
      const sid = hex(32)
      await env.DB.put('s:' + sid, JSON.stringify({ u }), { expirationTtl: 30 * DAY })
      return json({ ok: true, user: u, initial: !!rec.initial }, 200, { 'Set-Cookie': setCookie(sid, 30 * DAY) })
    }
    if (path === 'logout' && m === 'POST') {
      const s = await session(env, request)
      if (s) await env.DB.delete('s:' + s.sid)
      return json({ ok: true }, 200, { 'Set-Cookie': setCookie('', 0) })
    }
    const s = await session(env, request)
    if (!s) return json({ error: 'giriş gerekli' }, 401)
    const role = roleOf(env, s.u, s.rec)
    const adm = role === 'admin'
    if (path === 'me' && m === 'GET') return json({ user: s.u, initial: !!s.rec.initial, admin: adm, role })
    if (path === 'data' && m === 'GET') {
      if (adm) {
        const full = await env.DB.get('data_full', 'json')
        if (full) return json({ ...full, today: todayTR() })
      }
      const d = (await env.DB.get('data', 'json')) || { mode: 'public', generated: null, leagues: {}, items: [], live: null, backtest: [], goal_markets: [] }
      const today = todayTR()
      const last = new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Istanbul' }).format(new Date(Date.now() + (role === 'member' ? 0 : 3) * 86400000))
      return json({ ...d, today, items: d.items.filter((i) => i.date >= today && i.date <= last) })
    }
    if (path === 'coupons' && m === 'GET') {
      const c = (await env.DB.get('c:' + s.u, 'json')) || []
      return json({ coupons: Array.isArray(c) ? c : [] })
    }
    if (path === 'coupons' && m === 'PUT') {
      const text = await request.text()
      if (text.length > 400_000) return json({ error: 'çok büyük' }, 413)
      let b; try { b = JSON.parse(text) } catch { return json({ error: 'geçersiz' }, 400) }
      const list = Array.isArray(b?.coupons) ? b.coupons.slice(0, 200) : null
      if (!list) return json({ error: 'geçersiz' }, 400)
      await env.DB.put('c:' + s.u, JSON.stringify(list))
      return json({ ok: true, count: list.length })
    }
    if (path === 'password' && m === 'POST') {
      const b = await readBody(request); const oldPw = String(b.old || ''); const nw = String(b.new || '')
      if (!eq(await hashPw(oldPw, s.rec.salt, s.rec.iters), s.rec.hash)) return json({ error: 'Mevcut şifre yanlış' }, 400)
      if (nw.length < 8) return json({ error: 'Yeni şifre en az 8 karakter olmalı' }, 400)
      const rec = await makeRecord(nw, false)
      rec.created = s.rec.created; rec.changed = new Date().toISOString(); if (s.rec.role) rec.role = s.rec.role
      await env.DB.put('u:' + s.u, JSON.stringify(rec))
      return json({ ok: true })
    }
    return json({ error: 'bulunamadı' }, 404)
  } catch (e) {
    return json({ error: 'sunucu hatası' }, 500)
  }
}
