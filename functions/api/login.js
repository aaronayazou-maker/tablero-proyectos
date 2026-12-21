// Cloudflare Pages Function: /api/login
// Requiere una base D1 vinculada con el nombre de variable: DB

const SESSION_DURATION_MS = 8 * 60 * 60 * 1000; // 8 horas

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i += 1) result |= a[i] ^ b[i];
  return result === 0;
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return base64UrlEncode(new Uint8Array(digest));
}

// Formato esperado:
// pbkdf2_sha256$210000$SALT_BASE64URL$HASH_BASE64URL
async function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash || '').split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;

    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;

    const salt = base64UrlDecode(parts[2]);
    const expected = base64UrlDecode(parts[3]);
    const passwordKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const derived = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      passwordKey,
      expected.length * 8
    );
    return constantTimeEqual(new Uint8Array(derived), expected);
  } catch (_) {
    return false;
  }
}

function getBearerToken(request) {
  const header = request.headers.get('Authorization') || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

async function getSession(request, env) {
  const token = getBearerToken(request);
  if (!token) return null;

  const tokenHash = await sha256Base64Url(token);
  const session = await env.DB.prepare(`
    SELECT s.token_hash, s.user_id, s.expires_at, u.username
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
      AND julianday(s.expires_at) > julianday('now')
      AND u.is_active = 1
  `).bind(tokenHash).first();

  if (!session) return null;
  return { token, tokenHash, userId: session.user_id, username: session.username, expiresAt: session.expires_at };
}

export async function onRequestGet({ request, env }) {
  try {
    const session = await getSession(request, env);
    if (!session) return json({ authenticated: false }, 401);
    return json({ authenticated: true, username: session.username, expiresAt: session.expiresAt });
  } catch (error) {
    console.error('GET /api/login error:', error);
    return json({ authenticated: false, error: 'No se pudo verificar la sesión.' }, 500);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const username = String(body?.username || '').trim();
    const password = String(body?.password || '');

    if (!username || !password || username.length > 120 || password.length > 200) {
      return json({ error: 'Usuario o contraseña inválidos.' }, 400);
    }

    const user = await env.DB.prepare(`
      SELECT id, username, password_hash
      FROM users
      WHERE username = ? COLLATE NOCASE AND is_active = 1
    `).bind(username).first();

    const valid = user ? await verifyPassword(password, user.password_hash) : false;
    if (!valid) return json({ error: 'Usuario o contraseña incorrectos.' }, 401);

    const tokenBytes = new Uint8Array(32);
    crypto.getRandomValues(tokenBytes);
    const token = base64UrlEncode(tokenBytes);
    const tokenHash = await sha256Base64Url(token);
    const expiresAt = new Date(Date.now() + SESSION_DURATION_MS).toISOString();

    await env.DB.prepare(`
      INSERT INTO sessions (token_hash, user_id, expires_at)
      VALUES (?, ?, ?)
    `).bind(tokenHash, user.id, expiresAt).run();

    // Limpieza ocasional de sesiones vencidas.
    await env.DB.prepare(`DELETE FROM sessions WHERE julianday(expires_at) <= julianday('now')`).run();

    return json({ token, username: user.username, expiresAt });
  } catch (error) {
    console.error('POST /api/login error:', error);
    return json({ error: 'No se pudo iniciar sesión.' }, 500);
  }
}

export { getSession, sha256Base64Url };
