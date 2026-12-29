/**
 * MeshTalk Cloudflare Worker
 *
 * Bind the D1 database as env.DB and add ADMIN_SECRET as a Worker Secret.
 * Existing D1 tables expected:
 *   devices(device_id, token_hash, created_at, revoked_at)
 *   messages(id, sender_id, recipient_id, ciphertext, created_at, expires_at, delivered_at)
 *
 * This API stores opaque ciphertext only. It does NOT implement end-to-end
 * encryption; clients must encrypt before calling /send.
 */
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Device-Id",
  "Access-Control-Max-Age": "86400"
};

function reply(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store" }
  });
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return [...data].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function authenticate(request, env) {
  const deviceId = request.headers.get("X-Device-Id") || "";
  const authorization = request.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!deviceId || !token || deviceId.length > 128 || token.length < 32) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT device_id FROM devices WHERE device_id = ? AND token_hash = ? AND revoked_at IS NULL"
  ).bind(deviceId, tokenHash).first();
  return row ? deviceId : null;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (!env.DB) return reply({ error: "D1 binding DB is missing" }, 500);

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (path === "/register" && request.method === "POST") {
        const body = await request.json().catch(() => null);
        if (!body || typeof body.adminSecret !== "string" ||
            typeof body.deviceId !== "string" ||
            body.deviceId.length < 16 || body.deviceId.length > 128) {
          return reply({ error: "Invalid registration data" }, 400);
        }
        if (!env.ADMIN_SECRET || body.adminSecret !== env.ADMIN_SECRET) {
          return reply({ error: "Unauthorized" }, 401);
        }

        const token = randomToken(32);
        const tokenHash = await sha256Hex(token);
        await env.DB.prepare(
          "INSERT INTO devices (device_id, token_hash, created_at, revoked_at) VALUES (?, ?, unixepoch(), NULL) " +
          "ON CONFLICT(device_id) DO UPDATE SET token_hash = excluded.token_hash, created_at = unixepoch(), revoked_at = NULL"
        ).bind(body.deviceId, tokenHash).run();

        return reply({ token }, 200);
      }

      if (path === "/key" && request.method === "POST") {
        const deviceId = await authenticate(request, env);
        if (!deviceId) return reply({ error: "Unauthorized" }, 401);
        const body = await request.json().catch(() => null);
        const publicKey = body?.publicKey;
        if (typeof publicKey !== "string" || publicKey.length < 40 ||
            publicKey.length > 128 || !/^[A-Za-z0-9_+/-]+={0,2}$/.test(publicKey)) {
          return reply({ error: "Invalid publicKey" }, 400);
        }
        await env.DB.prepare(
          "UPDATE devices SET public_key = ? WHERE device_id = ? AND revoked_at IS NULL"
        ).bind(publicKey, deviceId).run();
        return reply({ saved: true }, 200);
      }

      if (path === "/key" && request.method === "GET") {
        const requesterId = await authenticate(request, env);
        if (!requesterId) return reply({ error: "Unauthorized" }, 401);
        const targetId = url.searchParams.get("deviceId") || "";
        if (!targetId || targetId.length > 128) return reply({ error: "Invalid deviceId" }, 400);
        const row = await env.DB.prepare(
          "SELECT public_key AS publicKey FROM devices WHERE device_id = ? AND revoked_at IS NULL"
        ).bind(targetId).first();
        if (!row || !row.publicKey) return reply({ error: "Public key not found" }, 404);
        return reply({ deviceId: targetId, publicKey: row.publicKey }, 200);
      }

      if (path === "/send" && request.method === "POST") {
        const senderId = await authenticate(request, env);
        if (!senderId) return reply({ error: "Unauthorized" }, 401);
        const body = await request.json().catch(() => null);
        const recipientId = body?.recipientId;
        const ciphertext = body?.ciphertext;
        if (typeof recipientId !== "string" || recipientId.length < 16 ||
            recipientId.length > 128 || typeof ciphertext !== "string" ||
            ciphertext.length < 1 || ciphertext.length > 12000) {
          return reply({ error: "Invalid recipientId or ciphertext" }, 400);
        }
        const id = typeof body.id === "string" && /^[a-zA-Z0-9_-]{8,128}$/.test(body.id)
          ? body.id : randomToken(16);
        const expiresAt = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;
        await env.DB.prepare(
          "INSERT INTO messages (id, sender_id, recipient_id, ciphertext, expires_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(id, senderId, recipientId, ciphertext, expiresAt).run();
        return reply({ accepted: true, messageId: id, expiresAt }, 201);
      }

      if (path === "/inbox" && request.method === "GET") {
        const recipientId = await authenticate(request, env);
        if (!recipientId) return reply({ error: "Unauthorized" }, 401);
        const rows = await env.DB.prepare(
          "SELECT id, sender_id AS senderId, ciphertext, created_at AS createdAt, expires_at AS expiresAt " +
          "FROM messages WHERE recipient_id = ? AND delivered_at IS NULL AND expires_at > unixepoch() " +
          "ORDER BY created_at ASC LIMIT 100"
        ).bind(recipientId).all();
        return reply({ messages: rows.results || [] }, 200);
      }

      if (path === "/ack" && request.method === "POST") {
        const recipientId = await authenticate(request, env);
        if (!recipientId) return reply({ error: "Unauthorized" }, 401);
        const body = await request.json().catch(() => null);
        const ids = Array.isArray(body?.messageIds) ? body.messageIds.slice(0, 100) : [];
        if (!ids.length || ids.some(id => typeof id !== "string" || id.length > 128)) {
          return reply({ error: "Invalid messageIds" }, 400);
        }
        const placeholders = ids.map(() => "?").join(",");
        const result = await env.DB.prepare(
          `UPDATE messages SET delivered_at = unixepoch() WHERE recipient_id = ? AND delivered_at IS NULL AND id IN (${placeholders})`
        ).bind(recipientId, ...ids).run();
        return reply({ acknowledged: result.meta?.changes || 0 }, 200);
      }

      if (path === "/health" && request.method === "GET") {
        return reply({ ok: true, service: "MeshTalk relay API" }, 200);
      }

      return reply({ error: "Not found" }, 404);
    } catch (error) {
      return reply({ error: "Request failed" }, 500);
    }
  }
};
