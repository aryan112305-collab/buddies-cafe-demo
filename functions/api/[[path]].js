// MenuKart Admin ID system — Cloudflare Pages Function (Workers runtime)
// Handles /api/* . Storage: Cloudflare D1 binding named "DB".
//
// Rules implemented here:
// - No self-registration, no OTP. Only an admin can create IDs.
// - Admin creates an ID with username (unique, required) + password;
//   mobile number is optional (unique when present, null when absent).
// - Login takes ONE identifier field (username OR mobile number) + password.
// - Max 2 admins total. First 2 admins are seeded once, only when the users
//   table is empty, from environment secrets (see admin-backend/README.md).
// - Per-user permissions; every protected endpoint checks them server-side.
// - Passwords: PBKDF2 (Web Crypto) with per-user salt. Session tokens are
//   stored only as SHA-256 hashes, with expiry.

const ALL_PERMISSIONS = [
  "view_demos", // demos dekhna
  "custom_preview", // custom preview banana
  "send_whatsapp", // whatsapp bhejna
  "admin_panel", // admin panel (ID banana / permission dena)
];

const MAX_ADMINS = 2;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 din
const PBKDF2_ITERATIONS = 100000;
const MIN_PASSWORD_LENGTH = 8;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minute
const SESSION_COOKIE = "menukart_session";

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function nowMs() {
  return Date.now();
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function randomHex(byteCount) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(byteCount)));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return bytesToHex(new Uint8Array(digest));
}

async function hashPassword(password, saltHex, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: hexToBytes(saltHex),
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

async function makePasswordRecord(password) {
  const salt = randomHex(16);
  const hash = await hashPassword(password, salt, PBKDF2_ITERATIONS);
  return { hash, salt, iterations: PBKDF2_ITERATIONS };
}

async function verifyPassword(password, user) {
  const candidate = await hashPassword(
    password,
    user.password_salt,
    user.password_iterations
  );
  return timingSafeEqual(candidate, user.password_hash);
}

// Mobile number normalize: "+91 98765 43210" / "09876543210" / "9876543210"
// sab ek hi form (10 digit) me save hote hain.
function normalizePhone(raw) {
  if (typeof raw !== "string" && typeof raw !== "number") return null;
  let digits = String(raw).replace(/[^\d]/g, "");
  if (digits.length === 12 && digits.startsWith("91")) digits = digits.slice(2);
  if (digits.length === 11 && digits.startsWith("0")) digits = digits.slice(1);
  if (!/^\d{10}$/.test(digits)) return null;
  return digits;
}

// Optional phone: khali/missing -> null (theek hai), diya gaya lekin galat
// format -> undefined (error). Phone ho to unique, na ho to null save hota hai.
function normalizeOptionalPhone(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return null;
  const phone = normalizePhone(raw);
  return phone === null ? undefined : phone;
}

// Username: 3-30 chars, letters/digits/dot/underscore/hyphen.
// Pure-number username allowed nahi, warna mobile number se confusion hoga.
function normalizeUsername(raw) {
  if (typeof raw !== "string") return null;
  const username = raw.trim();
  if (!/^[A-Za-z0-9._-]{3,30}$/.test(username)) return null;
  if (/^\d+$/.test(username)) return null;
  return username;
}

function cleanPermissions(input) {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) return null;
  const out = [];
  for (const p of input) {
    if (!ALL_PERMISSIONS.includes(p)) return null;
    if (!out.includes(p)) out.push(p);
  }
  return out;
}

function parsePermissions(user) {
  if (user.role === "admin") return [...ALL_PERMISSIONS];
  try {
    const parsed = JSON.parse(user.permissions || "[]");
    return Array.isArray(parsed)
      ? parsed.filter((p) => ALL_PERMISSIONS.includes(p))
      : [];
  } catch {
    return [];
  }
}

function hasPermission(user, permission) {
  if (user.role === "admin") return true;
  return parsePermissions(user).includes(permission);
}

function publicUser(user, primaryId) {
  return {
    is_primary: !!primaryId && user.id === primaryId,
    id: user.id,
    username: user.username,
    phone: user.phone,
    name: user.name || "",
    role: user.role,
    is_admin: user.role === "admin",
    permissions: parsePermissions(user),
    disabled: !!user.disabled,
    created_at: user.created_at,
    updated_at: user.updated_at,
  };
}

// ---------------------------------------------------------------------------
// CORS — website (same origin / pages.dev) + app (file:// => Origin: null)
// Auth Bearer token se hota hai, isliye app ke liye "*" theek hai.
// Apni website ke origin ko reflect karke cookie bhi allow karte hain.
// ---------------------------------------------------------------------------

function corsHeaders(request) {
  const origin = request.headers.get("Origin");
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
  if (
    origin &&
    /^https:\/\/([a-z0-9-]+\.)*pages\.dev$/i.test(origin)
  ) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
  } else {
    // file:// app (Origin: null), WebView, ya koi aur origin — Bearer token
    // based auth, cookie par nirbhar nahi.
    headers["Access-Control-Allow-Origin"] = "*";
  }
  return headers;
}

function jsonResponse(request, status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

function errorResponse(request, status, code, message, extra = {}) {
  return jsonResponse(request, status, { ok: false, error: code, message, ...extra });
}

// ---------------------------------------------------------------------------
// Database schema + first-time admin bootstrap
// ---------------------------------------------------------------------------

let schemaReady = null;

function ensureSchema(db) {
  if (!schemaReady) {
    schemaReady = (async () => {
      const statements = [
        `CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          username TEXT NOT NULL,
          phone TEXT UNIQUE,
          name TEXT NOT NULL DEFAULT '',
          password_hash TEXT NOT NULL,
          password_salt TEXT NOT NULL,
          password_iterations INTEGER NOT NULL,
          role TEXT NOT NULL DEFAULT 'user',
          permissions TEXT NOT NULL DEFAULT '[]',
          disabled INTEGER NOT NULL DEFAULT 0,
          failed_attempts INTEGER NOT NULL DEFAULT 0,
          created_by TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        )`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
           ON users (lower(username))`,
        `CREATE TABLE IF NOT EXISTS sessions (
          token_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        )`,
        `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)`,
        `CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        )`,        `CREATE TABLE IF NOT EXISTS login_attempts (
          identifier TEXT PRIMARY KEY,
          failed_count INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL
        )`,
      ];
      for (const sql of statements) {
        await db.prepare(sql).run();
      }
      // Migration: purani table me phone NOT NULL tha. Phone ab optional hai,
      // isliye aisi table ko nullable phone ke saath dobara banao (data rakho).
      const tableRow = await db
        .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'")
        .first();
      if (tableRow && /phone\s+TEXT\s+NOT\s+NULL/i.test(tableRow.sql || "")) {
        const rebuild = [
          `CREATE TABLE users_new (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            phone TEXT UNIQUE,
            name TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            password_iterations INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            permissions TEXT NOT NULL DEFAULT '[]',
            disabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            created_by TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
          )`,
          `INSERT INTO users_new (id, username, phone, name, password_hash,
             password_salt, password_iterations, role, permissions, disabled,
             failed_attempts, created_by, created_at, updated_at)
           SELECT id, username, phone, name, password_hash, password_salt,
             password_iterations, role, permissions, disabled,
             failed_attempts, created_by, created_at, updated_at FROM users`,
          `DROP TABLE users`,
          `ALTER TABLE users_new RENAME TO users`,
          `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
             ON users (lower(username))`,
        ];
        for (const sql of rebuild) {
          await db.prepare(sql).run();
        }
      }
    })().catch((err) => {
      schemaReady = null; // agli request par dobara try ho
      throw err;
    });
  }
  return schemaReady;
}

// Pehla admin (bootstrap me sabse pehle bana) permanent hai: uski
// permission/role koi nahi badal sakta, band/delete bhi nahi.
async function primaryAdminId(db) {
  const row = await db
    .prepare(
      "SELECT id FROM users WHERE created_by = 'bootstrap' ORDER BY rowid ASC LIMIT 1"
    )
    .first();
  return row ? row.id : null;
}

// Dusri admin (ADMIN2) ka Admin tick ek baar galti se hat gaya tha
// (tick badalte hi turant apply ho jata tha). Ek hi baar marammat:
// ADMIN2 username wali ID admin na ho aur admin ki jagah khali ho to
// use wapas admin banao. Flag ke baad dobara nahi chalega, taaki aage
// jaan-bujh kar kiya badlaav ulta na ho.
async function repairSecondAdminOnce(env) {
  const db = env.DB;
  const flag = await db
    .prepare("SELECT value FROM settings WHERE key = 'admin2_repaired'")
    .first();
  if (flag) return;
  const username = normalizeUsername(env.ADMIN2_USERNAME || "");
  if (username) {
    const user = await db
      .prepare("SELECT * FROM users WHERE lower(username) = ?")
      .bind(username.toLowerCase())
      .first();
    if (user && user.role !== "admin" && (await countAdmins(db)) < MAX_ADMINS) {
      await db
        .prepare(
          "UPDATE users SET role = 'admin', permissions = ?, disabled = 0, updated_at = ? WHERE id = ?"
        )
        .bind(JSON.stringify(ALL_PERMISSIONS), nowMs(), user.id)
        .run();
    }
  }
  await db
    .prepare(
      "INSERT OR IGNORE INTO settings (key, value) VALUES ('admin2_repaired', '1')"
    )
    .run();
}

// Pehle 2 admin sirf tab bante hain jab users table bilkul khali ho,
// aur sirf environment secrets se. Koi credential code me nahi hai.
async function bootstrapAdminsIfNeeded(env) {
  const db = env.DB;
  const row = await db.prepare("SELECT COUNT(*) AS c FROM users").first();
  if (row && row.c > 0) {
    await repairSecondAdminOnce(env);
    return { bootstrapped: true };
  }

  const seeds = [
    {
      username: normalizeUsername(env.ADMIN1_USERNAME || ""),
      phone: normalizeOptionalPhone(env.ADMIN1_PHONE || ""),
      password: env.ADMIN1_PASSWORD || "",
    },
    {
      username: normalizeUsername(env.ADMIN2_USERNAME || ""),
      phone: normalizeOptionalPhone(env.ADMIN2_PHONE || ""),
      password: env.ADMIN2_PASSWORD || "",
    },
  ];

  // Username + password dono admin ke liye zaroori; phone optional hai
  // (dusre admin ka phone nahi hoga, sirf username kaafi hai).
  const secretsOk =
    seeds.every(
      (s) => s.username && s.phone !== undefined && s.password.length > 0
    ) &&
    !(seeds[0].phone && seeds[1].phone && seeds[0].phone === seeds[1].phone) &&
    seeds[0].username.toLowerCase() !== seeds[1].username.toLowerCase();

  if (!secretsOk) {
    return { bootstrapped: false };
  }

  const ts = nowMs();
  for (const seed of seeds) {
    const record = await makePasswordRecord(seed.password);
    // INSERT OR IGNORE: do request ek saath aayein to duplicate nahi banega.
    await db
      .prepare(
        `INSERT OR IGNORE INTO users
           (id, username, phone, name, password_hash, password_salt,
            password_iterations, role, permissions, disabled,
            failed_attempts, created_by, created_at, updated_at)
         VALUES (?, ?, ?, '', ?, ?, ?, 'admin', ?, 0, 0, 'bootstrap', ?, ?)`
      )
      .bind(
        crypto.randomUUID(),
        seed.username,
        seed.phone,
        record.hash,
        record.salt,
        record.iterations,
        JSON.stringify(ALL_PERMISSIONS),
        ts,
        ts
      )
      .run();
  }
  return { bootstrapped: true };
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

function getBearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE && rest.length) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return null;
}

async function getSessionUser(request, env) {
  const token = getBearerToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT s.token_hash AS token_hash, s.expires_at AS expires_at, u.*
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`
  )
    .bind(tokenHash)
    .first();
  if (!row) return null;
  if (row.expires_at <= nowMs() || row.disabled) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(tokenHash)
      .run();
    return null;
  }
  return { user: row, tokenHash };
}

async function requireAuth(request, env) {
  const session = await getSessionUser(request, env);
  if (!session) {
    return {
      error: errorResponse(
        request,
        401,
        "NOT_LOGGED_IN",
        "Pehle login karo, phir ye kaam hoga."
      ),
    };
  }
  return session;
}

function requirePermission(request, user, permission) {
  if (hasPermission(user, permission)) return null;
  return errorResponse(
    request,
    403,
    "PERMISSION_DENIED",
    "Is kaam ki permission tumhari ID par nahi hai. Admin se permission maango.",
    { required_permission: permission }
  );
}

async function readJsonBody(request) {
  try {
    const body = await request.json();
    if (body && typeof body === "object") return body;
    return {};
  } catch {
    return null;
  }
}

async function countAdmins(db, excludeUserId = null) {
  const row = excludeUserId
    ? await db
        .prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND id != ?")
        .bind(excludeUserId)
        .first()
    : await db
        .prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'")
        .first();
  return row ? row.c : 0;
}

async function findUserById(db, id) {
  return db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

async function handleLogin(request, env) {
  const body = await readJsonBody(request);
  if (!body) {
    return errorResponse(request, 400, "BAD_JSON", "Request sahi format me nahi hai.");
  }

  // Ek hi identifier field: username YA mobile number, jo bhi aaye.
  // (Purane/alternate client ke liye username/phone field bhi chalega.)
  const identifierRaw =
    body.identifier ?? body.username ?? body.phone ?? "";
  const password = typeof body.password === "string" ? body.password : "";
  const identifier = String(identifierRaw).trim();

  if (!identifier || !password) {
    return errorResponse(
      request,
      400,
      "MISSING_FIELDS",
      "Username ya mobile number, aur password — dono daalo."
    );
  }

  // Identifier number jaisa hai to phone se dhundho, warna username se.
  const phone = normalizePhone(identifier);
  const rateKey = phone ? `phone:${phone}` : `user:${identifier.toLowerCase()}`;

  // Rate limit: baar-baar galat password par kuch der lock.
  const attempt = await env.DB.prepare(
    "SELECT * FROM login_attempts WHERE identifier = ?"
  )
    .bind(rateKey)
    .first();
  if (attempt && attempt.locked_until > nowMs()) {
    const retryAfterSeconds = Math.ceil((attempt.locked_until - nowMs()) / 1000);
    return errorResponse(
      request,
      429,
      "TOO_MANY_ATTEMPTS",
      "Bahut baar galat password dala gaya. Thodi der baad dobara try karo.",
      { retry_after_seconds: retryAfterSeconds }
    );
  }

  const user = phone
    ? await env.DB.prepare("SELECT * FROM users WHERE phone = ?")
        .bind(phone)
        .first()
    : await env.DB.prepare("SELECT * FROM users WHERE lower(username) = ?")
        .bind(identifier.toLowerCase())
        .first();

  let passwordOk = false;
  if (user) {
    passwordOk = await verifyPassword(password, user);
  } else {
    // User na mile tab bhi utna hi time lo, taaki pata na chale ID hai ya nahi.
    await hashPassword(password, "0".repeat(32), PBKDF2_ITERATIONS);
  }

  if (!user || !passwordOk) {
    const failedCount = (attempt ? attempt.failed_count : 0) + 1;
    const lockedUntil =
      failedCount >= MAX_FAILED_ATTEMPTS ? nowMs() + LOCKOUT_MS : 0;
    await env.DB.prepare(
      `INSERT INTO login_attempts (identifier, failed_count, locked_until, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(identifier) DO UPDATE SET
         failed_count = excluded.failed_count,
         locked_until = excluded.locked_until,
         updated_at = excluded.updated_at`
    )
      .bind(
        rateKey,
        lockedUntil ? 0 : failedCount,
        lockedUntil,
        nowMs()
      )
      .run();
    if (user) {
      await env.DB.prepare(
        "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?"
      )
        .bind(user.id)
        .run();
    }
    if (lockedUntil) {
      return errorResponse(
        request,
        429,
        "TOO_MANY_ATTEMPTS",
        "Bahut baar galat password dala gaya. 15 minute baad dobara try karo.",
        { retry_after_seconds: Math.ceil(LOCKOUT_MS / 1000) }
      );
    }
    return errorResponse(
      request,
      401,
      "WRONG_CREDENTIALS",
      "Username/mobile number ya password galat hai."
    );
  }

  if (user.disabled) {
    return errorResponse(
      request,
      403,
      "ACCOUNT_DISABLED",
      "Ye ID band (disable) hai. Admin se sampark karo."
    );
  }

  // Success: failed attempts saaf, naya session token (DB me sirf hash).
  await env.DB.prepare("DELETE FROM login_attempts WHERE identifier = ?")
    .bind(rateKey)
    .run();
  await env.DB.prepare("UPDATE users SET failed_attempts = 0 WHERE id = ?")
    .bind(user.id)
    .run();

  const token = randomHex(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = nowMs() + SESSION_TTL_MS;
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  )
    .bind(tokenHash, user.id, nowMs(), expiresAt)
    .run();

  return jsonResponse(
    request,
    200,
    {
      ok: true,
      token,
      expires_at: expiresAt,
      user: publicUser(user),
    },
    {
      "Set-Cookie":
        `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/api; ` +
        `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; HttpOnly; Secure; SameSite=Lax`,
    }
  );
}

async function handleLogout(request, env) {
  const token = getBearerToken(request);
  if (token) {
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(tokenHash)
      .run();
  }
  return jsonResponse(
    request,
    200,
    { ok: true, message: "Logout ho gaya." },
    {
      "Set-Cookie": `${SESSION_COOKIE}=; Path=/api; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
    }
  );
}

async function handleMe(request, env) {
  const auth = await requireAuth(request, env);
  if (auth.error) return auth.error;
  return jsonResponse(request, 200, { ok: true, user: publicUser(auth.user) });
}

// App/website kisi feature se pehle server se pooch sakta hai:
// POST /api/check-permission { "permission": "view_demos" }
async function handleCheckPermission(request, env) {
  const auth = await requireAuth(request, env);
  if (auth.error) return auth.error;
  const body = await readJsonBody(request);
  if (!body || !ALL_PERMISSIONS.includes(body.permission)) {
    return errorResponse(
      request,
      400,
      "BAD_PERMISSION",
      `Permission inme se ek honi chahiye: ${ALL_PERMISSIONS.join(", ")}`
    );
  }
  return jsonResponse(request, 200, {
    ok: true,
    permission: body.permission,
    allowed: hasPermission(auth.user, body.permission),
  });
}

async function handleChangePassword(request, env) {
  const auth = await requireAuth(request, env);
  if (auth.error) return auth.error;
  const body = await readJsonBody(request);
  if (!body) {
    return errorResponse(request, 400, "BAD_JSON", "Request sahi format me nahi hai.");
  }
  const currentPassword =
    typeof body.current_password === "string" ? body.current_password : "";
  const newPassword =
    typeof body.new_password === "string" ? body.new_password : "";

  if (!currentPassword || !newPassword) {
    return errorResponse(
      request,
      400,
      "MISSING_FIELDS",
      "Current password aur naya password dono daalo."
    );
  }
  if (newPassword.length < MIN_PASSWORD_LENGTH) {
    return errorResponse(
      request,
      400,
      "WEAK_PASSWORD",
      `Naya password kam se kam ${MIN_PASSWORD_LENGTH} character ka rakho.`
    );
  }
  if (newPassword === currentPassword) {
    return errorResponse(
      request,
      400,
      "SAME_PASSWORD",
      "Naya password purane se alag rakho."
    );
  }

  const ok = await verifyPassword(currentPassword, auth.user);
  if (!ok) {
    return errorResponse(
      request,
      401,
      "WRONG_CURRENT_PASSWORD",
      "Current password galat hai."
    );
  }

  const record = await makePasswordRecord(newPassword);
  await env.DB.prepare(
    `UPDATE users SET password_hash = ?, password_salt = ?,
       password_iterations = ?, failed_attempts = 0, updated_at = ?
     WHERE id = ?`
  )
    .bind(record.hash, record.salt, record.iterations, nowMs(), auth.user.id)
    .run();
  // Baaki sab device logout, sirf ye wala session chalta rahe.
  await env.DB.prepare(
    "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?"
  )
    .bind(auth.user.id, auth.tokenHash)
    .run();

  return jsonResponse(request, 200, {
    ok: true,
    message: "Password badal gaya. Baaki device se logout ho gaya hai.",
  });
}

// --- Admin endpoints (admin_panel permission zaroori) ---

async function requireAdmin(request, env) {
  const auth = await requireAuth(request, env);
  if (auth.error) return auth;
  const denied = requirePermission(request, auth.user, "admin_panel");
  if (denied) return { error: denied };
  return auth;
}

async function handleAdminListUsers(request, env) {
  const auth = await requireAdmin(request, env);
  if (auth.error) return auth.error;
  const result = await env.DB.prepare(
    "SELECT * FROM users ORDER BY created_at ASC, rowid ASC"
  ).all();
  const primaryId = await primaryAdminId(env.DB);
  const users = (result.results || []).map((u) => publicUser(u, primaryId));
  return jsonResponse(request, 200, { ok: true, users });
}

async function handleAdminCreateUser(request, env) {
  const auth = await requireAdmin(request, env);
  if (auth.error) return auth.error;
  const body = await readJsonBody(request);
  if (!body) {
    return errorResponse(request, 400, "BAD_JSON", "Request sahi format me nahi hai.");
  }

  // Admin ID banate time username + password zaroori; mobile number optional.
  const username = normalizeUsername(body.username || "");
  const phone = normalizeOptionalPhone(body.phone);
  const password = typeof body.password === "string" ? body.password : "";
  const name = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "";

  if (!username) {
    return errorResponse(
      request,
      400,
      "BAD_USERNAME",
      "Username 3-30 character ka rakho (letters, number, dot, underscore, hyphen). Sirf number wala username nahi chalega."
    );
  }
  if (phone === undefined) {
    return errorResponse(
      request,
      400,
      "BAD_PHONE",
      "Mobile number diya hai to sahi 10 digit ka daalo, ya khali chhod do."
    );
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return errorResponse(
      request,
      400,
      "WEAK_PASSWORD",
      `Password kam se kam ${MIN_PASSWORD_LENGTH} character ka rakho.`
    );
  }

  const permissions = cleanPermissions(body.permissions);
  if (permissions === null) {
    return errorResponse(
      request,
      400,
      "BAD_PERMISSION",
      `Permission sirf inme se ho sakti hai: ${ALL_PERMISSIONS.join(", ")}`
    );
  }

  // admin_panel permission matlab admin. Admin total 2 se zyada nahi.
  const makeAdmin =
    body.is_admin === true ||
    body.role === "admin" ||
    permissions.includes("admin_panel");
  if (makeAdmin && (await countAdmins(env.DB)) >= MAX_ADMINS) {
    return errorResponse(
      request,
      409,
      "ADMIN_LIMIT",
      `Admin total ${MAX_ADMINS} hi ho sakte hain, aur dono jagah bhari hui hain.`
    );
  }

  const duplicate = phone
    ? await env.DB.prepare(
        "SELECT id FROM users WHERE phone = ? OR lower(username) = ?"
      )
        .bind(phone, username.toLowerCase())
        .first()
    : await env.DB.prepare("SELECT id FROM users WHERE lower(username) = ?")
        .bind(username.toLowerCase())
        .first();
  if (duplicate) {
    return errorResponse(
      request,
      409,
      "ALREADY_EXISTS",
      "Is username ya mobile number par pehle se ID bani hui hai."
    );
  }

  const record = await makePasswordRecord(password);
  const ts = nowMs();
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      `INSERT INTO users
         (id, username, phone, name, password_hash, password_salt,
          password_iterations, role, permissions, disabled,
          failed_attempts, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`
    )
      .bind(
        id,
        username,
        phone,
        name,
        record.hash,
        record.salt,
        record.iterations,
        makeAdmin ? "admin" : "user",
        JSON.stringify(makeAdmin ? ALL_PERMISSIONS : permissions),
        auth.user.id,
        ts,
        ts
      )
      .run();
  } catch {
    return errorResponse(
      request,
      409,
      "ALREADY_EXISTS",
      "Is username ya mobile number par pehle se ID bani hui hai."
    );
  }

  const created = await findUserById(env.DB, id);
  return jsonResponse(request, 201, { ok: true, user: publicUser(created) });
}

async function handleAdminPatchUser(request, env, targetId) {
  const auth = await requireAdmin(request, env);
  if (auth.error) return auth.error;
  const body = await readJsonBody(request);
  if (!body) {
    return errorResponse(request, 400, "BAD_JSON", "Request sahi format me nahi hai.");
  }

  const target = await findUserById(env.DB, targetId);
  if (!target) {
    return errorResponse(request, 404, "USER_NOT_FOUND", "Ye ID mili nahi.");
  }
  // Pehla admin permanent hai: permission, role, band, username, number,
  // password reset — koi badlaav API se bhi nahi hoga.
  if (targetId === (await primaryAdminId(env.DB))) {
    return errorResponse(
      request,
      403,
      "PRIMARY_ADMIN_PROTECTED",
      "Pehla admin permanent hai. Uski permission ya ID koi nahi badal sakta."
    );
  }

  const updates = [];
  const values = [];
  let revokeSessions = false;

  if (body.username !== undefined) {
    const username = normalizeUsername(body.username || "");
    if (!username) {
      return errorResponse(request, 400, "BAD_USERNAME", "Username sahi format me nahi hai.");
    }
    const duplicate = await env.DB.prepare(
      "SELECT id FROM users WHERE lower(username) = ? AND id != ?"
    )
      .bind(username.toLowerCase(), targetId)
      .first();
    if (duplicate) {
      return errorResponse(request, 409, "ALREADY_EXISTS", "Ye username pehle se kisi aur ID par hai.");
    }
    updates.push("username = ?");
    values.push(username);
  }

  if (body.phone !== undefined) {
    // Phone optional hai: null/khali bhejne se number hat jata hai.
    const phone = normalizeOptionalPhone(body.phone);
    if (phone === undefined) {
      return errorResponse(request, 400, "BAD_PHONE", "Mobile number diya hai to sahi 10 digit ka daalo, ya khali chhod do.");
    }
    if (phone) {
      const duplicate = await env.DB.prepare(
        "SELECT id FROM users WHERE phone = ? AND id != ?"
      )
        .bind(phone, targetId)
        .first();
      if (duplicate) {
        return errorResponse(request, 409, "ALREADY_EXISTS", "Ye mobile number pehle se kisi aur ID par hai.");
      }
    }
    updates.push("phone = ?");
    values.push(phone);
  }

  if (body.name !== undefined) {
    updates.push("name = ?");
    values.push(String(body.name).trim().slice(0, 80));
  }

  // Role / permission badlaav
  let nextRole = target.role;
  let nextPermissions = parsePermissions(target);
  if (body.permissions !== undefined) {
    const permissions = cleanPermissions(body.permissions);
    if (permissions === null) {
      return errorResponse(
        request,
        400,
        "BAD_PERMISSION",
        `Permission sirf inme se ho sakti hai: ${ALL_PERMISSIONS.join(", ")}`
      );
    }
    nextPermissions = permissions;
    if (permissions.includes("admin_panel")) nextRole = "admin";
  }
  if (body.is_admin !== undefined || body.role !== undefined) {
    const makeAdmin = body.is_admin === true || body.role === "admin";
    nextRole = makeAdmin ? "admin" : "user";
    if (!makeAdmin) {
      nextPermissions = nextPermissions.filter((p) => p !== "admin_panel");
    }
  }

  if (nextRole === "admin" && target.role !== "admin") {
    if ((await countAdmins(env.DB)) >= MAX_ADMINS) {
      return errorResponse(
        request,
        409,
        "ADMIN_LIMIT",
        `Admin total ${MAX_ADMINS} hi ho sakte hain, aur dono jagah bhari hui hain.`
      );
    }
  }
  if (nextRole !== "admin" && target.role === "admin") {
    if ((await countAdmins(env.DB, targetId)) < 1) {
      return errorResponse(
        request,
        409,
        "LAST_ADMIN",
        "Aakhri admin ko normal user nahi bana sakte, warna ID system band ho jayega."
      );
    }
  }
  if (nextRole === "admin") nextPermissions = [...ALL_PERMISSIONS];

  updates.push("role = ?", "permissions = ?");
  values.push(nextRole, JSON.stringify(nextPermissions));

  if (body.disabled !== undefined) {
    const disabled = body.disabled === true ? 1 : 0;
    if (disabled && target.id === auth.user.id) {
      return errorResponse(request, 400, "CANNOT_DISABLE_SELF", "Apni khud ki ID band nahi kar sakte.");
    }
    if (disabled && target.role === "admin" && (await countAdmins(env.DB, targetId)) < 1) {
      return errorResponse(request, 409, "LAST_ADMIN", "Aakhri admin ki ID band nahi kar sakte.");
    }
    updates.push("disabled = ?");
    values.push(disabled);
    if (disabled) revokeSessions = true;
  }

  // Admin kisi ka password reset kar sakta hai:
  // { "new_password": "..." } ya { "reset_password": "..." } ya { "password": "..." }
  const resetPassword =
    body.new_password ?? body.reset_password ?? body.password;
  if (resetPassword !== undefined) {
    if (typeof resetPassword !== "string" || resetPassword.length < MIN_PASSWORD_LENGTH) {
      return errorResponse(
        request,
        400,
        "WEAK_PASSWORD",
        `Naya password kam se kam ${MIN_PASSWORD_LENGTH} character ka rakho.`
      );
    }
    const record = await makePasswordRecord(resetPassword);
    updates.push(
      "password_hash = ?",
      "password_salt = ?",
      "password_iterations = ?",
      "failed_attempts = 0"
    );
    values.push(record.hash, record.salt, record.iterations);
    revokeSessions = true;
  }

  updates.push("updated_at = ?");
  values.push(nowMs(), targetId);
  await env.DB.prepare(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`)
    .bind(...values)
    .run();

  if (revokeSessions) {
    await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?")
      .bind(targetId)
      .run();
  }
  // Password reset ke baad lock bhi hata do.
  if (resetPassword !== undefined) {
    const fresh = await findUserById(env.DB, targetId);
    await env.DB.prepare(
      "DELETE FROM login_attempts WHERE identifier IN (?, ?)"
    )
      .bind(`phone:${fresh.phone}`, `user:${fresh.username.toLowerCase()}`)
      .run();
  }

  const updated = await findUserById(env.DB, targetId);
  return jsonResponse(request, 200, { ok: true, user: publicUser(updated) });
}

async function handleAdminDeleteUser(request, env, targetId) {
  const auth = await requireAdmin(request, env);
  if (auth.error) return auth.error;

  const target = await findUserById(env.DB, targetId);
  if (!target) {
    return errorResponse(request, 404, "USER_NOT_FOUND", "Ye ID mili nahi.");
  }
  if (targetId === (await primaryAdminId(env.DB))) {
    return errorResponse(
      request,
      403,
      "PRIMARY_ADMIN_PROTECTED",
      "Pehla admin permanent hai. Uski ID delete nahi ho sakti."
    );
  }
  if (target.id === auth.user.id) {
    return errorResponse(request, 400, "CANNOT_DELETE_SELF", "Apni khud ki ID delete nahi kar sakte.");
  }
  if (target.role === "admin" && (await countAdmins(env.DB, targetId)) < 1) {
    return errorResponse(request, 409, "LAST_ADMIN", "Aakhri admin ki ID delete nahi kar sakte.");
  }

  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?")
    .bind(targetId)
    .run();
  await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(targetId).run();
  return jsonResponse(request, 200, {
    ok: true,
    message: "ID delete ho gayi. (Band karna ho to disable zyada surakshit hai.)",
  });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export async function onRequest(context) {
  const { request, env } = context;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(request) });
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, "").replace(/\/$/, "");
  const method = request.method.toUpperCase();

  // DB binding na ho to nakli success kabhi nahi — saaf setup error.
  if (!env || !env.DB || typeof env.DB.prepare !== "function") {
    return errorResponse(
      request,
      503,
      "BACKEND_NOT_SETUP",
      "Backend setup baki hai: Cloudflare Pages project me D1 database ki 'DB' binding jodni hai. Steps: menukart-app/admin-backend/README.md"
    );
  }

  try {
    await ensureSchema(env.DB);
    const { bootstrapped } = await bootstrapAdminsIfNeeded(env);
    if (!bootstrapped) {
      return errorResponse(
        request,
        503,
        "BACKEND_NOT_SETUP",
        "Backend setup baki hai: pehle 2 admin ke 5 secrets (ADMIN1_USERNAME, ADMIN1_PHONE, ADMIN1_PASSWORD, ADMIN2_USERNAME, ADMIN2_PASSWORD; ADMIN2_PHONE optional hai) Cloudflare Pages me set karke dobara deploy karo. Steps: menukart-app/admin-backend/README.md"
      );
    }

    if (path === "health" && method === "GET") {
      return jsonResponse(request, 200, { ok: true, backend: "ready" });
    }
    if (path === "login" && method === "POST") return handleLogin(request, env);
    if (path === "logout" && method === "POST") return handleLogout(request, env);
    if (path === "me" && method === "GET") return handleMe(request, env);
    if (path === "check-permission" && method === "POST") {
      return handleCheckPermission(request, env);
    }
    if (path === "change-password" && method === "POST") {
      return handleChangePassword(request, env);
    }
    if (path === "admin/users" && method === "GET") {
      return handleAdminListUsers(request, env);
    }
    if (path === "admin/users" && method === "POST") {
      return handleAdminCreateUser(request, env);
    }

    const adminUserMatch = path.match(/^admin\/users\/([^/]+)$/);
    if (adminUserMatch && method === "PATCH") {
      return handleAdminPatchUser(request, env, decodeURIComponent(adminUserMatch[1]));
    }
    if (adminUserMatch && method === "DELETE") {
      return handleAdminDeleteUser(request, env, decodeURIComponent(adminUserMatch[1]));
    }

    // Register/OTP jaan-bujh kar nahi hai.
    if (path === "register" || path === "signup" || path === "otp") {
      return errorResponse(
        request,
        404,
        "NOT_AVAILABLE",
        "Khud se ID nahi banti. ID sirf admin banata hai."
      );
    }

    const knownPaths = [
      "health",
      "login",
      "logout",
      "me",
      "check-permission",
      "change-password",
      "admin/users",
    ];
    if (knownPaths.includes(path) || adminUserMatch) {
      return errorResponse(request, 405, "METHOD_NOT_ALLOWED", "Ye tareeka is endpoint par nahi chalta.");
    }
    return errorResponse(request, 404, "NOT_FOUND", "Ye API endpoint nahi hai.");
  } catch (err) {
    return errorResponse(
      request,
      500,
      "SERVER_ERROR",
      "Server par kuch gadbad ho gayi. Thodi der baad dobara try karo."
    );
  }
}
