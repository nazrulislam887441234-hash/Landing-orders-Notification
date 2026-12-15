/**
 * GHOTI MARKET — Telegram Order Notification Cloudflare Worker
 * Endpoint: POST https://order-notification.ghotimarket.com/orders/{OrderId}
 * FAST + ERROR LOGS to Firestore collection: logs
 */

const ORDER_ID_REGEX = /^[A-Za-z0-9_-]{10,64}$/;
const BOT_TOKEN_REGEX = /^\d{5,15}:[A-Za-z0-9_-]{20,}$/;
const CHAT_ID_REGEX = /^-?\d{5,20}$/;

const FETCH_TIMEOUT_MS = 5000;
const RATE_LIMIT_MAX_REQUESTS = 20;
const RATE_LIMIT_WINDOW_MS = 60_000;

let cachedAccessToken = null;
let cachedTokenExpiry = 0;

function jsonResponse(body, status, origin, env) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  applyCorsHeaders(headers, origin, env);
  return new Response(JSON.stringify(body), { status, headers });
}

function applyCorsHeaders(headers, origin, env) {
  const allowedList = (env.ALLOWED_ORIGINS || "https://www.ghotimarket.com,https://ghotimarket.com,https://landing.ghotimarket.com")
    .split(",").map(s => s.trim()).filter(Boolean);
  if (origin && (allowedList.includes("*") || allowedList.includes(origin))) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Vary", "Origin");
  } else if (allowedList.length > 0) {
    headers.set("Access-Control-Allow-Origin", allowedList[0]);
  }
  headers.set("Access-Control-Allow-Methods", "POST, OPTIONS");
  headers.set("Access-Control-Allow-Headers", "Content-Type");
  headers.set("Access-Control-Max-Age", "86400");
}

function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function pemToArrayBuffer(pem) {
  const normalized = pem.replace(/\\n/g, "\n");
  const base64 = normalized
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try { return await fetch(url, { ...options, signal: controller.signal }); }
  finally { clearTimeout(timer); }
}

async function getGoogleAccessToken(env) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (cachedAccessToken && nowSec < cachedTokenExpiry - 60) return cachedAccessToken;
  const clientEmail = env.FIREBASE_CLIENT_EMAIL;
  const privateKeyPem = env.FIREBASE_PRIVATE_KEY;
  if (!clientEmail || !privateKeyPem) throw new Error("Missing Firebase service account credentials");
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claimSet = base64UrlEncode(JSON.stringify({
    iss: clientEmail,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: nowSec, exp: nowSec + 3600
  }));
  const signingInput = `${header}.${claimSet}`;
  const keyBuffer = pemToArrayBuffer(privateKeyPem);
  const cryptoKey = await crypto.subtle.importKey("pkcs8", keyBuffer, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", cryptoKey, new TextEncoder().encode(signingInput));
  const jwt = `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
  const tokenRes = await fetchWithTimeout("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt })
  });
  if (!tokenRes.ok) throw new Error(`Google OAuth token exchange failed: ${tokenRes.status}`);
  const tokenData = await tokenRes.json();
  cachedAccessToken = tokenData.access_token;
  cachedTokenExpiry = nowSec + (Number(tokenData.expires_in) || 3600);
  return cachedAccessToken;
}

function decodeFirestoreValue(val) {
  if (!val || typeof val !== "object") return null;
  if ("stringValue" in val) return val.stringValue;
  if ("integerValue" in val) return Number(val.integerValue);
  if ("doubleValue" in val) return Number(val.doubleValue);
  if ("booleanValue" in val) return Boolean(val.booleanValue);
  if ("timestampValue" in val) return val.timestampValue;
  if ("nullValue" in val) return null;
  if ("arrayValue" in val) return (val.arrayValue.values || []).map(decodeFirestoreValue);
  if ("mapValue" in val) {
    const fields = val.mapValue.fields || {};
    const obj = {};
    for (const [k, v] of Object.entries(fields)) obj[k] = decodeFirestoreValue(v);
    return obj;
  }
  return null;
}

function decodeFirestoreDocument(docJson) {
  const fields = docJson?.fields || {};
  const result = {};
  for (const [key, val] of Object.entries(fields)) result[key] = decodeFirestoreValue(val);
  return result;
}

async function getFirestoreDocument(env, accessToken, collectionPath, docId) {
  const projectId = env.FIREBASE_PROJECT_ID;
  if (!projectId) throw new Error("Missing FIREBASE_PROJECT_ID");
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/${collectionPath}/${encodeURIComponent(docId)}`;
  const res = await fetchWithTimeout(url, { method: "GET", headers: { Authorization: `Bearer ${accessToken}` } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Firestore GET ${collectionPath} failed: ${res.status}`);
  return decodeFirestoreDocument(await res.json());
}

// --- NEW: গ্যারান্টি লগ লিখবে ---
async function writeErrorLog(env, accessToken, { orderId, landingUserId, step, error }) {
  try {
    const projectId = env.FIREBASE_PROJECT_ID;
    if (!projectId) return;
    const logId = `${orderId}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    // PATCH না, POST + documentId — এইটা ১০০% ডকুমেন্ট বানায়
    const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/logs?documentId=${encodeURIComponent(logId)}`;
    const nowIso = new Date().toISOString();
    const res = await fetchWithTimeout(url, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          orderId: { stringValue: String(orderId || "") },
          landingUserId: { stringValue: String(landingUserId || "") },
          step: { stringValue: String(step || "unknown") },
          error: { stringValue: String(error || "Unknown error").slice(0, 1000) },
          createdAt: { timestampValue: nowIso },
          source: { stringValue: "order-notification-worker" }
        }
      })
    }, 4000);
    if (!res.ok) console.error("Log write failed status:", res.status, await res.text());
  } catch (e) {
    console.error("Log write failed:", e.message);
  }
}

// লগের জন্য আলাদা করে Token নিবে — আগের Token ফেইল করলেও লগ যাইবো
function logInBackground(ctx, env, logData) {
  if (!ctx?.waitUntil) return;
  ctx.waitUntil((async () => {
    try {
      const token = await getGoogleAccessToken(env);
      await writeErrorLog(env, token, logData);
    } catch (e) { console.error("Background log failed:", e.message); }
  })());
}

function escapeHtml(value) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function formatBdt(amount) {
  const num = Number(amount);
  const safe = Number.isFinite(num) ? num : 0;
  return "৳ " + safe.toLocaleString("bn-BD", { maximumFractionDigits: 2 });
}
function formatText(value, fallback = "উল্লেখ করা হয়নি") {
  const str = String(value ?? "").trim();
  return str ? escapeHtml(str) : fallback;
}
function buildTelegramMessage(orderId, order) {
  const variants = Array.isArray(order.selectedVariants) && order.selectedVariants.length > 0
    ? order.selectedVariants.map(v => `${escapeHtml(v?.name || "")}: ${escapeHtml(v?.value || "")}`).join(", ") : "";
  const deliveryText = order.freeDelivery ? "৳ ০ (ফ্রি ডেলিভারি)" : `${formatBdt(order.deliveryCharge)}${order.deliveryLocation ? ` (${escapeHtml(order.deliveryLocation)})` : ""}`;
  const lines = [
    "🛍️ <b>GHOTI MARKET — নতুন অর্ডার!</b>", "",
    "আপনার ল্যান্ডিং পেজে একটি নতুন অর্ডার এসেছে।", "━━━━━━━━━━━━━━",
    "👤 <b>কাস্টমারের তথ্য</b>",
    `নাম: ${formatText(order.name)}`, `মোবাইল: <code>${formatText(order.phone)}</code>`, "",
    "📍 <b>ডেলিভারি ঠিকানা</b>",
    `বিভাগ: ${formatText(order.vibag)}`, `জেলা: ${formatText(order.jela)}`,
    `থানা/উপজেলা: ${formatText(order.thanaUpajela)}`, `সম্পূর্ণ ঠিকানা: ${formatText(order.fullAddress)}`, "━━━━━━━━━━━━━━",
    "🛒 <b>অর্ডারের তথ্য</b>",
    `অর্ডার আইডি: <code>${escapeHtml(orderId)}</code>`, `পণ্য: ${formatText(order.productName)}`
  ];
  if (variants) lines.push(`ভ্যারিয়েন্ট: ${variants}`);
  lines.push(
    `পরিমাণ: ${Number(order.quantity || 1).toLocaleString("bn-BD")} টি`,
    `পণ্যের মূল্য: ${formatBdt(order.price)}`,
    `ভ্যারিয়েন্ট মূল্য: ${formatBdt(order.variantExtraPrice)}`,
    `ডেলিভারি চার্জ: ${deliveryText}`,
    `<b>সর্বমোট মূল্য: ${formatBdt(order.totalPrice)}</b>`, "",
    `অর্ডার নোট: ${formatText(order.orderNote, "নেই")}`, "━━━━━━━━━━━━━━",
    `অর্ডার স্ট্যাটাস: <b>${formatText(order.status, "pending")}</b>`, "",
    "অর্ডারটি বিস্তারিত দেখতে GHOTI MARKET অ্যাপ অথবা Seller Dashboard-এ প্রবেশ করুন।", "",
    "<b>GHOTI MARKET</b>", "আপনার কেনা-বেচার বিশ্বস্ত ঠিকানা."
  );
  return lines.join("\n");
}

async function sendTelegramNotification(botToken, chatId, messageHtml) {
  const url = `https://api.telegram.org/bot${botToken}/sendMessage`;
  const res = await fetchWithTimeout(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text: messageHtml, parse_mode: "HTML", disable_web_page_preview: true })
  });
  if (!res.ok) throw new Error(`Telegram API returned status ${res.status}`);
  const data = await res.json();
  if (!data.ok) throw new Error("Telegram API rejected message");
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") {
      const headers = new Headers();
      applyCorsHeaders(headers, origin, env);
      return new Response(null, { status: 204, headers });
    }
    if (request.method !== "POST") {
      return jsonResponse({ success: false, message: "Notification could not be sent" }, 405, origin, env);
    }
    const url = new URL(request.url);
    const match = url.pathname.match(/^\/orders\/([^/]+)\/?$/);
    if (!match) return jsonResponse({ success: false, message: "Notification could not be sent" }, 404, origin, env);
    const orderId = decodeURIComponent(match[1]).trim();
    if (!ORDER_ID_REGEX.test(orderId)) {
      return jsonResponse({ success: false, message: "Notification could not be sent" }, 400, origin, env);
    }

    // Token একবারই নেওয়া হবে, সব জায়গায় reuse — দ্রুত করার জন্য promise বানিয়ে রাখলাম
    const tokenPromise = getGoogleAccessToken(env);

    // FAST: Rate Limit + Lock একসাথে (Promise.all)
    let lockStub = null;
    try {
      const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
      const rateId = env.RATE_LIMITER.idFromName(clientIp);
      const lockId = env.ORDER_LOCK.idFromName(orderId);
      lockStub = env.ORDER_LOCK.get(lockId);
      const [rateRes, lockRes] = await Promise.all([
        env.RATE_LIMITER.get(rateId).fetch("https://internal/check", { method: "POST" }).catch(() => ({ status: 200 })),
        lockStub.fetch("https://internal/acquire", { method: "POST" })
      ]);
      if (rateRes.status === 429) {
        ctx.waitUntil(lockStub.fetch("https://internal/release", { method: "POST" }).catch(() => {}));
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 429, origin, env);
      }
      const lockState = await lockRes.json();
      if (lockState.status === "already_sent") {
        return jsonResponse({ success: true, message: "Telegram notification sent successfully" }, 200, origin, env);
      }
      if (lockState.status === "in_progress") {
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 409, origin, env);
      }
    } catch (rateErr) {
      console.error("Rate limiter / Lock error:", rateErr.message);
    }

    const releaseLockBg = () => {
      if (lockStub && ctx?.waitUntil) ctx.waitUntil(lockStub.fetch("https://internal/release", { method: "POST" }).catch(() => {}));
    };

    let landingUserId = "";
    try {
      const accessToken = await tokenPromise;

      const orderData = await getFirestoreDocument(env, accessToken, "landing_order", orderId);
      if (!orderData) {
        logInBackground(ctx, env, tokenPromise, { orderId, landingUserId: "", step: "get_landing_order", error: "landing_order document not found (404)" });
        releaseLockBg();
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 404, origin, env);
      }

      landingUserId = String(orderData.landingUserId || "").trim();
      if (!landingUserId || landingUserId.includes("/")) {
        logInBackground(ctx, env, tokenPromise, { orderId, landingUserId, step: "validate_landingUserId", error: `Invalid landingUserId: ${landingUserId}` });
        releaseLockBg();
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 400, origin, env);
      }

      const telegramConfig = await getFirestoreDocument(env, accessToken, "notification_telegrams", landingUserId);

      // ⚠️ তোমার নিয়ম: কারো Telegram সেটাপ না থাকলে লগ লিখবে না — চুপচাপ ফেরত যাবে
      if (!telegramConfig) {
        releaseLockBg();
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 404, origin, env);
      }

      const botToken = String(telegramConfig.TELEGRAM_BOT_TOKEN || "").trim();
      const chatId = String(telegramConfig.TELEGRAM_CHAT_ID || "").trim();

      // ⚠️ Token/ChatId ভুল ফরম্যাট হলেও এটা সেটাপের সমস্যা — লগ লিখবে না
      if (!BOT_TOKEN_REGEX.test(botToken) || !CHAT_ID_REGEX.test(chatId)) {
        releaseLockBg();
        return jsonResponse({ success: false, message: "Notification could not be sent" }, 400, origin, env);
      }

      const messageHtml = buildTelegramMessage(orderId, orderData);
      await sendTelegramNotification(botToken, chatId, messageHtml);

      // Lock complete ব্যাকগ্রাউন্ডে — রেসপন্স আটকাবে না
      if (lockStub && ctx?.waitUntil) ctx.waitUntil(lockStub.fetch("https://internal/complete", { method: "POST" }).catch(() => {}));
      return jsonResponse({ success: true, message: "Telegram notification sent successfully" }, 200, origin, env);

    } catch (err) {
      console.error("Order notification processing error:", err.message);
      // আসল সমস্যা হলে logs-এ লিখবে
      logInBackground(ctx, env, tokenPromise, { orderId, landingUserId, step: "send_notification", error: err.message });
      releaseLockBg();
      return jsonResponse({ success: false, message: "Notification could not be sent" }, 500, origin, env);
    }
  }
};

/* Durable Object 1: Atomic Order Idempotency Lock */
export class OrderNotificationLock {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const url = new URL(request.url);
    const current = await this.state.storage.get("status");
    if (url.pathname === "/acquire") {
      if (current === "sent") return Response.json({ status: "already_sent" });
      if (current === "in_progress") {
        const startedAt = (await this.state.storage.get("startedAt")) || 0;
        if (Date.now() - startedAt < 25_000) return Response.json({ status: "in_progress" });
      }
      await this.state.storage.put("status", "in_progress");
      await this.state.storage.put("startedAt", Date.now());
      return Response.json({ status: "acquired" });
    }
    if (url.pathname === "/complete") {
      await this.state.storage.put("status", "sent");
      await this.state.storage.put("sentAt", Date.now());
      return Response.json({ ok: true });
    }
    if (url.pathname === "/release") {
      if (current !== "sent") {
        await this.state.storage.delete("status");
        await this.state.storage.delete("startedAt");
      }
      return Response.json({ ok: true });
    }
    return new Response("Not Found", { status: 404 });
  }
}

/* Durable Object 2: Per-IP Sliding Window Rate Limiter */
export class RateLimiter {
  constructor(state) { this.state = state; }
  async fetch() {
    const now = Date.now();
    const record = (await this.state.storage.get("hits")) || [];
    const recent = record.filter(ts => now - ts < RATE_LIMIT_WINDOW_MS);
    if (recent.length >= RATE_LIMIT_MAX_REQUESTS) return new Response("Too Many Requests", { status: 429 });
    recent.push(now);
    await this.state.storage.put("hits", recent);
    return new Response("OK", { status: 200 });
  }
}
