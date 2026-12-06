import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const config = { path: ["/oauth/shopier/start", "/oauth/shopier/callback", "/oauth/shopier/exchange", "/oauth/shopier/refresh"] };
const origin = "https://irkinne-os-site.netlify.app";
const callback = origin + "/oauth/shopier/callback";
const scopes = ["orders:read", "products:read", "discounts:read", "payouts:read", "refunds:read"];
const tokenUrl = "https://api.shopier.com:8443/v1/oauth2/token";
const proof = /^[A-Za-z0-9_-]{43}$/;
const opaque = /^[A-Za-z0-9_.~+/-]{8,3500}={0,2}$/;
const cookieName = "__Host-irkinne-shopier";
const cookieFlags = "; Path=/; HttpOnly; Secure; SameSite=Lax";
const safe = { "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'" };
const equal = (a, b) => typeof a === "string" && typeof b === "string" &&
  Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const digest = text => createHash("sha256").update(text).digest("base64url");
const respond = (status, text, headers = {}) => new Response(text, { status, headers: { ...safe, ...headers } });
const json = (status, payload) => respond(status, JSON.stringify(payload), { "content-type": "application/json; charset=utf-8" });

function seal(key, kind, data) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from("irkinne-shopier-v1:" + kind));
  const body = Buffer.concat([cipher.update(JSON.stringify(data)), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
}
function unseal(key, kind, text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]{39,6000}$/.test(text)) return null;
  try {
    const data = Buffer.from(text, "base64url");
    if (data.toString("base64url") !== text) return null;
    const cipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
    cipher.setAAD(Buffer.from("irkinne-shopier-v1:" + kind));
    cipher.setAuthTag(data.subarray(12, 28));
    const payload = JSON.parse(Buffer.concat([cipher.update(data.subarray(28)), cipher.final()]));
    return Number.isSafeInteger(payload.exp) && payload.exp > Date.now() ? payload : null;
  } catch {
    return null;
  }
}
function one(url, key) {
  const values = url.searchParams.getAll(key);
  return values.length === 1 ? values[0] : "";
}
function rejectCallback() {
  return respond(400, "Geçerli bir IRKINNE OS yetkilendirme oturumu bulunamadı.",
    { "set-cookie": cookieName + "=; Max-Age=0" + cookieFlags });
}
async function readBody(body, max) {
  if (!body) throw new Error("body");
  const reader = body.getReader();
  const chunks = [];
  let bytes = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(Buffer.concat(chunks));
      bytes += value.byteLength;
      if (bytes > max) throw new Error("size");
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
function validScopes(value) {
  if (value === undefined) return true;
  if (typeof value !== "string") return false;
  const granted = value.split(/\s+/).filter(Boolean);
  return new Set(granted).size === scopes.length && scopes.every(scope => granted.includes(scope));
}
async function token(fetcher, env, key, params, priorRefresh) {
  try {
    const response = await fetcher(tokenUrl, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(8000),
      headers: { "accept": "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ...params, client_id: env.SHOPIER_CLIENT_ID, client_secret: env.SHOPIER_CLIENT_SECRET })
    });
    if (!response.ok) return json(response.status === 400 || response.status === 401 ? 401 : 502, { error: "shopier_token" });
    const data = await readBody(response.body, 24000);
    const refresh = data.refresh_token ?? priorRefresh;
    if (typeof data.access_token !== "string" || typeof refresh !== "string" || !opaque.test(data.access_token) || !opaque.test(refresh) || String(data.token_type).toLowerCase() !== "bearer" ||
        !Number.isSafeInteger(data.expires_in) || data.expires_in < 1 || data.expires_in > 86400 * 366 || !validScopes(data.scope)) {
      return json(502, { error: "shopier_response" });
    }
    return json(200, { accessToken: data.access_token, expiresIn: data.expires_in,
      renewal: seal(key, "refresh", { refresh, exp: Date.now() + 60 * 86400000 }) });
  } catch {
    return json(502, { error: "shopier_unavailable" });
  }
}

export function makeHandler(env, fetcher = fetch) {
  return async request => {
    const url = new URL(request.url);
    const operation = url.pathname;
    if (url.origin !== origin) return json(404, { error: "unknown_origin" });
    if (operation === "/oauth/shopier/callback" && request.method === "GET" && !url.search) return rejectCallback();
    const secret = env.SHOPIER_OAUTH_SEAL_KEY;
    if (!proof.test(secret ?? "") || !opaque.test(env.SHOPIER_CLIENT_ID ?? "") || !opaque.test(env.SHOPIER_CLIENT_SECRET ?? "")) {
      return json(503, { error: "shopier_not_configured" });
    }
    const key = Buffer.from(secret, "base64url");
    if (key.toString("base64url") !== secret) return json(503, { error: "shopier_not_configured" });
    if (operation === "/oauth/shopier/start" && request.method === "GET") {
      const challenge = one(url, "challenge");
      if (!proof.test(challenge)) return json(400, { error: "invalid_challenge" });
      const session = randomBytes(32).toString("base64url");
      const state = seal(key, "state", { challenge, browser: digest(session), exp: Date.now() + 600000 });
      const authorize = new URL("https://developer.shopier.com/v1/oauth2/authorize");
      authorize.search = new URLSearchParams({ client_id: env.SHOPIER_CLIENT_ID, redirect_uri: callback, response_type: "code", scope: scopes.join(" "), state });
      return respond(303, null, { location: authorize.href, "set-cookie": cookieName + "=" + session + "; Max-Age=600" + cookieFlags });
    }
    if (operation === "/oauth/shopier/callback" && request.method === "GET") {
      const code = one(url, "code"), state = unseal(key, "state", one(url, "state"));
      const cookies = request.headers.get("cookie")?.split(/;\s*/).filter(pair => pair.startsWith(cookieName + "=")) ?? [];
      const session = cookies.length === 1 ? cookies[0].slice(cookieName.length + 1) : "";
      if (!state || !proof.test(session) || !equal(state.browser, digest(session)) || !opaque.test(code) || url.searchParams.has("error")) {
        return rejectCallback();
      }
      const ticket = seal(key, "exchange", { code, challenge: state.challenge, exp: Math.min(state.exp, Date.now() + 120000) });
      const html = '<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="robots" content="noindex"><title>IRKINNE OS</title>'
        + '<h1>Shopier hesabını bağla</h1><p>Tek kullanımlık bağlantı kodunu iki dakika içinde IRKINNE OS uygulamasına yapıştır.</p>'
        + '<label for="ticket">Bağlantı kodu</label><textarea id="ticket" readonly rows="6" cols="60">' + ticket + '</textarea></html>';
      return respond(200, html, { "content-type": "text/html; charset=utf-8", "set-cookie": cookieName + "=; Max-Age=0" + cookieFlags });
    }
    const post = operation === "/oauth/shopier/exchange" || operation === "/oauth/shopier/refresh";
    if (!post || request.method !== "POST" || url.search || request.headers.get("origin") ||
        !/^application\/json(?:;|$)/i.test(request.headers.get("content-type") ?? "")) return json(400, { error: "bad_request" });
    let body;
    try { body = await readBody(request.body, 9000); } catch { return json(400, { error: "bad_request" }); }
    if (operation.endsWith("/exchange")) {
      const claim = unseal(key, "exchange", body?.ticket);
      if (!claim || !proof.test(body?.verifier ?? "") || !equal(claim.challenge, digest(body.verifier))) {
        return json(401, { error: "invalid_session" });
      }
      return token(fetcher, env, key, { grant_type: "authorization_code", code: claim.code, redirect_uri: callback });
    }
    const renewal = unseal(key, "refresh", body?.renewal);
    if (!renewal) return json(401, { error: "invalid_session" });
    return token(fetcher, env, key, { grant_type: "refresh_token", refresh_token: renewal.refresh }, renewal.refresh);
  };
}
export default makeHandler(process.env);
