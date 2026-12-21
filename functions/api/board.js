// Cloudflare Pages Function: /api/board
// Requiere una base D1 vinculada con el nombre de variable: DB

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return base64UrlEncode(new Uint8Array(digest));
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
  return {
    tokenHash,
    userId: session.user_id,
    username: session.username,
    expiresAt: session.expires_at
  };
}

function isValidPayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  if (!Array.isArray(payload.schedule)) return false;
  if (!Array.isArray(payload.chapters)) return false;
  if (!Array.isArray(payload.notes)) return false;
  return true;
}

export async function onRequestGet({ env }) {
  try {
    const row = await env.DB.prepare(`
      SELECT payload, updated_at, updated_by
      FROM board
      WHERE id = 1
    `).first();

    if (!row) {
      return json({ payload: null, updatedAt: null, updatedBy: null });
    }

    let payload;
    try {
      payload = JSON.parse(row.payload);
    } catch (_) {
      return json({ error: 'Los datos publicados no tienen un formato válido.' }, 500);
    }

    return json({
      payload,
      updatedAt: row.updated_at,
      updatedBy: row.updated_by
    });
  } catch (error) {
    console.error('GET /api/board error:', error);
    return json({ error: 'No se pudo cargar el tablero.' }, 500);
  }
}

export async function onRequestPut({ request, env }) {
  try {
    const session = await getSession(request, env);
    if (!session) return json({ error: 'Sesión inválida o vencida.' }, 401);

    const body = await request.json();
    const payload = body?.payload;
    if (!isValidPayload(payload)) {
      return json({ error: 'El contenido del tablero no tiene el formato esperado.' }, 400);
    }

    const payloadText = JSON.stringify(payload);
    // Evita guardar accidentalmente un contenido exageradamente grande.
    if (payloadText.length > 5_000_000) {
      return json({ error: 'El tablero supera el tamaño permitido.' }, 413);
    }

    const updatedAt = new Date().toISOString();

    await env.DB.prepare(`
      INSERT INTO board (id, payload, updated_at, updated_by)
      VALUES (1, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        payload = excluded.payload,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by
    `).bind(payloadText, updatedAt, session.username).run();

    await env.DB.prepare(`
      INSERT INTO board_revisions (payload, updated_at, updated_by)
      VALUES (?, ?, ?)
    `).bind(payloadText, updatedAt, session.username).run();

    return json({ updatedAt, updatedBy: session.username });
  } catch (error) {
    console.error('PUT /api/board error:', error);
    return json({ error: 'No se pudieron guardar los cambios.' }, 500);
  }
}
