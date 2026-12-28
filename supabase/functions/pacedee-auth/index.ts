// PaceDee sign-in: username + 6-digit PIN, reset by email link.
// The account password is never the PIN itself: it is HMAC(secret pepper, user id + PIN) (v2; v1 used the service key
// and is upgraded on the next good sign-in),
// computed only here, so the PIN can only be tried through this function, which counts
// wrong tries (5 → locked 15 min). The username lives in app_metadata, which only the server can change.
import { createClient } from "npm:@supabase/supabase-js@2";

const URL_ = Deno.env.get("SUPABASE_URL")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ANON = Deno.env.get("SUPABASE_ANON_KEY")!;
const SITE = "https://jackerthossapon2-art.github.io/buriram-run-coach/";
const ORIGINS = ["https://jackerthossapon2-art.github.io"];
const MAX_FAILS = 5, LOCK_MS = 15 * 60 * 1000;
// best effort (per function instance): once the project's email quota is full, every reset request gets the same
// "not sent" answer until it frees up, so the answer can't tell which accounts exist
let quotaUntil = 0;
const maskEmail = (e: string) => e.replace(/^(.)[^@]*(@.*)$/, "$1***$2");

const admin = createClient(URL_, SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });
const anon = () => createClient(URL_, ANON, { auth: { persistSession: false, autoRefreshToken: false } });

const cors = (o: string | null) => ({
  "Access-Control-Allow-Origin": o && (ORIGINS.includes(o) || /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(o)) ? o : ORIGINS[0],
  "Access-Control-Allow-Headers": "content-type, apikey, authorization, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});

async function hmac(secret: string, msg: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/=+$/, "");
}
let pepper = "";
async function getPepper() {
  if (pepper) return pepper;
  const { data, error } = await admin.from("pd_secret").select("v").eq("k", "pin_pepper").single();
  if (error || !data?.v || data.v.length < 32) throw new Error("pepper missing");
  return (pepper = data.v);
}
// v2: dedicated secret; v1 (legacy): service key, only tried for accounts not yet upgraded
const derive = async (uid: string, pin: string) => "pd2." + await hmac(await getPepper(), "pacedee:" + uid + ":" + pin);
const deriveV1 = async (uid: string, pin: string) => "pd1." + await hmac(SERVICE, "pacedee:" + uid + ":" + pin);
const PIN_RE = /^\d{6}$/;
const weakPin = (p: string) => /^(\d)\1{5}$/.test(p) || "0123456789".includes(p) || "9876543210".includes(p);
const cleanUser = (u: unknown) => String(u ?? "").trim().toLowerCase().replace(/@pacedee$/, "");
const USER_RE = /^[a-z0-9][a-z0-9._]{2,19}$/;
const cleanEmail = (e: unknown) => { const v = String(e ?? "").trim().toLowerCase(); return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v.length <= 200 ? v : ""; };

async function allUsers() {
  const out: any[] = [];
  for (let page = 1; page < 20; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
    if (error) throw error;
    out.push(...data.users);
    if (data.users.length < 1000) break;
  }
  return out;
}
async function findUser(login: string) {
  const users = await allUsers();
  const l = login.trim().toLowerCase();
  if (l.includes("@") && !l.endsWith("@pacedee")) return users.find(u => (u.email || "").toLowerCase() === l) || null;
  const name = cleanUser(l);
  return users.find(u => (u.app_metadata?.pd_username || "") === name) || null;
}
async function session(email: string, password: string) {
  const { data, error } = await anon().auth.signInWithPassword({ email, password });
  if (error || !data.session) return null;
  return { access_token: data.session.access_token, refresh_token: data.session.refresh_token };
}

Deno.serve(async req => {
  const h = { ...cors(req.headers.get("origin")), "Content-Type": "application/json" };
  const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: h });
  if (req.method === "OPTIONS") return new Response("ok", { headers: h });
  if (req.method !== "POST") return reply({ error: "method" }, 405);
  const raw = await req.text();
  if (raw.length > 8000) return reply({ error: "too_large" }, 413);
  let b: any; try { b = JSON.parse(raw); } catch { return reply({ error: "bad_json" }, 400); }

  try {
    switch (b.action) {
      case "register": {
        const email = cleanEmail(b.email), username = cleanUser(b.username), pin = String(b.pin ?? "");
        if (!email) return reply({ error: "bad_email" }, 400);
        if (!USER_RE.test(username)) return reply({ error: "bad_username" }, 400);
        if (!PIN_RE.test(pin)) return reply({ error: "bad_pin" }, 400);
        if (weakPin(pin)) return reply({ error: "weak_pin" }, 400);
        // until the owner's training data has been moved out of run_seed, no new accounts
        const { count: seedLeft } = await admin.from("run_seed").select("path", { count: "exact", head: true });
        if (seedLeft) return reply({ error: "closed" }, 503);
        const users = await allUsers();
        if (users.some(u => (u.email || "").toLowerCase() === email)) return reply({ error: "email_exists" }, 409);
        if (users.some(u => u.app_metadata?.pd_username === username)) return reply({ error: "username_taken" }, 409);
        const dayAgo = Date.now() - 86400000;
        if (users.filter(u => Date.parse(u.created_at) > dayAgo).length >= 20) return reply({ error: "busy" }, 429);
        await getPepper(); // fail before creating the account, never after
        const { data, error } = await admin.auth.admin.createUser({
          email, email_confirm: true, password: crypto.randomUUID() + crypto.randomUUID(),
          app_metadata: { pd_username: username, pd_kdf: 2 },
        });
        if (error || !data.user) return reply({ error: "create_failed" }, 400);
        const pw = await derive(data.user.id, pin);
        await admin.auth.admin.updateUserById(data.user.id, { password: pw });
        return reply({ ok: true, username, session: await session(email, pw) });
      }
      case "login": {
        const pin = String(b.pin ?? "");
        if (!PIN_RE.test(pin) || !String(b.login ?? "").trim()) return reply({ error: "bad_login" }, 400);
        const u = await findUser(String(b.login));
        if (!u) return reply({ error: "bad_login" }, 401);
        const am = u.app_metadata || {};
        if (am.pd_lock_until && Date.parse(am.pd_lock_until) > Date.now()) return reply({ error: "locked", until: am.pd_lock_until }, 423);
        if (!u.app_metadata?.pd_username) return reply({ error: "bad_login" }, 401);
        let s = await session(u.email, await derive(u.id, pin));
        if (!s && am.pd_kdf !== 2) {
          // legacy password: if it matches, move the account to the v2 secret and sign in with that
          const old = await session(u.email, await deriveV1(u.id, pin));
          if (old) {
            const pw = await derive(u.id, pin);
            const { error: ue } = await admin.auth.admin.updateUserById(u.id, { password: pw, app_metadata: { pd_kdf: 2, pd_fails: 0, pd_lock_until: null } });
            s = ue ? old : (await session(u.email, pw)) || old;
          }
        }
        if (s) {
          if (am.pd_fails || am.pd_lock_until) await admin.auth.admin.updateUserById(u.id, { app_metadata: { pd_fails: 0, pd_lock_until: null } });
          return reply({ ok: true, username: am.pd_username, session: s });
        }
        const fails = (am.pd_fails | 0) + 1;
        const lock = fails >= MAX_FAILS ? new Date(Date.now() + LOCK_MS).toISOString() : null;
        await admin.auth.admin.updateUserById(u.id, { app_metadata: { pd_fails: lock ? 0 : fails, pd_lock_until: lock } });
        return reply(lock ? { error: "locked", until: lock } : { error: "bad_login" }, lock ? 423 : 401);
      }
      case "reset": {
        // unknown accounts get the same answer as a sent email; only a full project email quota is reported, to everyone
        if (quotaUntil > Date.now()) return reply({ ok: true, sent: false, retry_at: new Date(quotaUntil).toISOString() });
        const u = await findUser(String(b.login ?? ""));
        if (!u?.email) return reply({ ok: true, sent: true });
        const { error: re } = await anon().auth.resetPasswordForEmail(u.email, { redirectTo: SITE });
        if (re) {
          const m = String(re.message || ""), code = String((re as any).code || "");
          if (/after \d+ seconds?/i.test(m)) return reply({ ok: true, sent: true }); // per-user cooldown: an email was just sent
          if (code === "over_email_send_rate_limit" || /rate limit/i.test(m)) {
            quotaUntil = Date.now() + 60 * 60e3;
            return reply({ ok: true, sent: false, retry_at: new Date(quotaUntil).toISOString() });
          }
          return reply({ error: "server" }, 500);
        }
        return reply({ ok: true, sent: true });
      }
      case "set_pin": {
        const token = String(b.access_token ?? ""), pin = String(b.pin ?? "");
        if (!PIN_RE.test(pin)) return reply({ error: "bad_pin" }, 400);
        if (weakPin(pin)) return reply({ error: "weak_pin" }, 400);
        const { data: who, error } = await admin.auth.getUser(token);
        if (error || !who.user) return reply({ error: "expired" }, 401);
        const u = who.user;
        let username = u.app_metadata?.pd_username as string | undefined;
        if (!username) {
          username = cleanUser(b.username);
          if (!USER_RE.test(username)) return reply({ error: "bad_username" }, 400);
          const users = await allUsers();
          if (users.some(x => x.id !== u.id && x.app_metadata?.pd_username === username)) return reply({ error: "username_taken" }, 409);
        }
        const pw = await derive(u.id, pin);
        const { error: e2 } = await admin.auth.admin.updateUserById(u.id, {
          password: pw, app_metadata: { pd_username: username, pd_kdf: 2, pd_fails: 0, pd_lock_until: null },
        });
        if (e2) return reply({ error: "update_failed" }, 400);
        // a new PIN ends every other signed-in device (they must sign in again with the new PIN)
        try { await admin.auth.admin.signOut(token, "others"); } catch (_) { /* best effort */ }
        return reply({ ok: true, username, session: await session(u.email!, pw) });
      }
      case "whoami": {
        const { data: who, error } = await admin.auth.getUser(String(b.access_token ?? ""));
        if (error || !who.user) return reply({ error: "expired" }, 401);
        return reply({ ok: true, username: who.user.app_metadata?.pd_username || null, email: maskEmail(who.user.email || "") });
      }
    }
    return reply({ error: "unknown_action" }, 400);
  } catch (e) {
    console.error(e);
    return reply({ error: "server" }, 500);
  }
});
