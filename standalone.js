/* Standalone adapter: gives the page its db interface,
   backed by Supabase (table public.run_docs, one row per document, private per account).
   Sign-in: username + 6-digit PIN through the pacedee-auth Edge Function (it counts wrong
   tries and turns the PIN into the real account password on the server). Sign-up asks only
   what the coach needs. Forgot PIN → a reset link by email. After a sign-in, the same PIN
   also unlocks the app on this device without the network (PBKDF2 hash in localStorage). */
(function(){
  const URL_ = "https://mrxgbibjqqmwgdtxxzid.supabase.co";
  const KEY = "sb_publishable_ucSljL5-7ZiOajqDVCMZBQ_rLoewfcx";
  const FN = URL_ + '/functions/v1/pacedee-auth';
  /* a reset link lands here as #access_token=…&type=recovery: take it before the app's router sees the hash */
  const hp = new URLSearchParams(location.hash.slice(1));
  const recovery = hp.get('type') === 'recovery' && hp.get('access_token') ? {access_token: hp.get('access_token'), refresh_token: hp.get('refresh_token') || ''} : null;
  const linkError = hp.get('error_code') || hp.get('error') ? (hp.get('error_code') || hp.get('error')) : '';
  if(recovery || linkError) history.replaceState(null, '', location.pathname + location.search);
  const sb = window.supabase.createClient(URL_, KEY, {auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
  window.__waitLogin = true;
  const $ = id => document.getElementById(id);
  const PIN_KEY = 'rc-pin', LOCK_AFTER = 5 * 60 * 1000, MAX_FAILS = 5;

  /* ---------- db adapter ---------- */
  const listeners = {};
  let channel = null;
  function snapOf(rows){
    return {docs: rows.map(r => {const id = r.path.split('/').slice(1).join('/'); const d = r.data || {}; return {id, exists:true, data:()=>d};})};
  }
  async function fetchCol(col){
    if(col === 'feed'){   // shared daily news/tips table, written by the scheduled assistant
      const {data, error} = await sb.from('run_feed').select('date,data').order('date', {ascending:false}).limit(14);
      if(error) throw error;
      return (data || []).map(r => ({path: 'feed/' + r.date, data: r.data}));
    }
    const {data, error} = await sb.from('run_docs').select('path,data').eq('collection', col);
    if(error) throw error;
    return data || [];
  }
  async function refresh(col){
    const ls = listeners[col]; if(!ls || !ls.size) return;
    try{ const s = snapOf(await fetchCol(col)); ls.forEach(l => {try{l.cb(s)}catch(e){console.error(e)}}); }
    catch(e){ ls.forEach(l => l.err && l.err(e)); }
  }
  function ensureChannel(){
    if(channel) return;
    channel = sb.channel('run_docs_changes')
      .on('postgres_changes', {event:'*', schema:'public', table:'run_docs'}, p => {
        const path = (p.new && p.new.path) || (p.old && p.old.path) || '';
        const col = path.split('/')[0];
        if(col) refresh(col); else Object.keys(listeners).forEach(refresh);
      }).subscribe();
  }
  const colOf = path => String(path).split('/')[0];
  const db = {
    collection(col){
      return {
        onSnapshot(cb, err){
          (listeners[col] ??= new Set()).add({cb, err});
          ensureChannel(); refresh(col);
          return () => { for(const l of listeners[col]) if(l.cb === cb) listeners[col].delete(l); };
        },
        async get(){ return snapOf(await fetchCol(col)); }
      };
    },
    doc(path){
      return {
        async get(){
          const {data, error} = await sb.from('run_docs').select('data').eq('path', path).maybeSingle();
          if(error) throw error;
          return {exists: !!data, id: path.split('/').slice(1).join('/'), data: () => data ? data.data : undefined};
        },
        async set(obj){
          const {error} = await sb.from('run_docs').upsert({path, data: obj}, {onConflict:'owner,path'});
          if(error) throw error; refresh(colOf(path));
        },
        async update(partial){
          const {data, error} = await sb.from('run_docs').select('data').eq('path', path).maybeSingle();
          if(error) throw error;
          if(!data) throw new Error('ไม่พบข้อมูล ' + path);
          const {error: e2} = await sb.from('run_docs').update({data: {...data.data, ...partial}}).eq('path', path);
          if(e2) throw e2; refresh(colOf(path));
        },
        async delete(){
          const {error} = await sb.from('run_docs').delete().eq('path', path);
          if(error) throw error; refresh(colOf(path));
        }
      };
    }
  };
  /* Apple Watch sync: personal key for the run_ingest endpoint (see the #log card) */
  window.RC_WATCH = {
    endpoint: URL_ + '/rest/v1/rpc/run_ingest',
    apikey: KEY,
    async status(){ const {data, error} = await sb.rpc('run_ingest_status'); if(error) throw error; return data || {connected:false}; },
    async newKey(){ const {data, error} = await sb.rpc('run_new_ingest_key'); if(error) throw error; return data; }
  };
  let resolveDb, dbGiven = false; const dbReady = new Promise(r => resolveDb = r);
  window.claude = { use: async name => name === 'db' ? dbReady : null };

  /* ---------- PIN storage (device only, for quick/offline unlock) ---------- */
  const LS = {get(){try{return JSON.parse(localStorage.getItem(PIN_KEY)||'null')}catch(e){return null}}, set(v){try{v?localStorage.setItem(PIN_KEY,JSON.stringify(v)):localStorage.removeItem(PIN_KEY)}catch(e){}}};
  const LAST = 'rc-user';
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2,'0')).join('');
  async function pinHash(pin, saltHex){
    const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h,16)));
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
    return hex(await crypto.subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', salt, iterations:210000}, key, 256));
  }
  async function remember(uid, pin, username){
    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    LS.set({uid, salt, hash: await pinHash(pin, salt), fails: 0, username});
    try{ localStorage.setItem(LAST, username || ''); }catch(e){}
  }
  async function api(body){
    let r;
    try{ r = await fetch(FN, {method:'POST', headers:{'content-type':'application/json', apikey: KEY}, body: JSON.stringify(body)}); }
    catch(e){ return {error:'offline'}; }
    let j = {}; try{ j = await r.json(); }catch(e){}
    if(!r.ok && !j.error) j.error = 'server';
    return j;
  }
  const ERR = {
    bad_login: 'ชื่อผู้ใช้หรือ PIN ไม่ถูกต้อง', locked: 'ใส่ PIN ผิดหลายครั้ง บัญชีถูกพักไว้ 15 นาที หรือกด "ลืม PIN"',
    bad_email: 'อีเมลไม่ถูกต้อง', bad_username: 'ชื่อผู้ใช้ใช้ a–z 0–9 . _ ยาว 3–20 ตัว ขึ้นต้นด้วยตัวอักษรหรือตัวเลข',
    bad_pin: 'PIN ต้องเป็นตัวเลข 6 หลัก', weak_pin: 'PIN เดาง่ายเกินไป เลือกเลขอื่น',
    email_exists: 'อีเมลนี้มีบัญชีแล้ว กด "ลืม PIN" เพื่อรับลิงก์ตั้ง PIN ทางอีเมล', username_taken: 'ชื่อผู้ใช้นี้มีคนใช้แล้ว',
    closed: 'ยังเปิดรับสมัครไม่ได้ชั่วคราว ถ้ามีบัญชีอยู่แล้วกด "ลืม PIN"', busy: 'มีการสมัครมากเกินไปวันนี้ ลองใหม่พรุ่งนี้',
    expired: 'ลิงก์หมดอายุหรือใช้ไปแล้ว ขอลิงก์ใหม่ได้ที่ "ลืม PIN"', offline: 'ต่ออินเทอร์เน็ตไม่ได้ ลองใหม่อีกครั้ง',
    create_failed: 'สมัครไม่สำเร็จ ลองใหม่อีกครั้ง', update_failed: 'บันทึก PIN ไม่สำเร็จ ลองใหม่อีกครั้ง', server: 'ระบบขัดข้อง ลองใหม่อีกครั้ง'
  };
  const errText = j => (ERR[j.error] || ERR.server);

  /* ---------- screens ---------- */
  const ov = $('auth');
  const screens = ['auth-login','auth-signup','auth-forgot','auth-claim','auth-pin'];
  let pinMode = 'unlock', pinFirst = '', entry = '', session = null, hiddenAt = 0, busy = false;
  let pending = null;            // what the PIN pad is for: {kind:'login'|'register'|'set', ...}
  let newProfile = null;         // sign-up answers, written to meta/profile once the db is ready
  function show(id, title, sub){
    if(!document.documentElement.classList.contains('locked')) savedY = scrollY; // collapsing the app while locked resets scroll; put it back on unlock
    ov.hidden = false; document.documentElement.classList.add('locked'); document.documentElement.style.overscrollBehavior = 'none'; setInert(true);
    screens.forEach(s => $(s).hidden = s !== id);
    ov.classList.toggle('pinmode', id === 'auth-pin'); ov.classList.remove('leaving');
    $('auth-title').textContent = title; $('auth-sub').textContent = sub || '';
    msg('');
    const f = $(id).querySelector('input,select');
    if(f) setTimeout(() => f.focus(), 60);
    ov.querySelector('.box').scrollTop = 0;
  }
  function msg(t, ok){ const m = $('auth-msg'); m.textContent = t; m.classList.toggle('ok', !!ok); }
  let savedY = 0;
  function unlockView(){ if(!document.documentElement.classList.contains('locked')) return; document.documentElement.classList.remove('locked'); if(savedY > 0) scrollTo({top: savedY, behavior: 'instant'}); savedY = 0; }
  const frames = n => new Promise(r => { const f = () => (--n <= 0 ? r() : requestAnimationFrame(f)); requestAnimationFrame(f); });
  function hide(){ ov.hidden = true; ov.classList.remove('pinmode', 'leaving'); unlockView(); document.documentElement.style.overscrollBehavior = ''; setInert(false); }
  function setInert(on){ for(const el of document.body.children){ if(el.id !== 'auth' && el.tagName !== 'SCRIPT') el.inert = on; } }
  const cleanUser = v => String(v).trim().toLowerCase().replace(/@pacedee$/, '');
  const acct = u => u ? 'บัญชี ' + u : '';
  const domEm = () => { const i = $('auth-user'); i.parentElement.classList.toggle('em', i.value.includes('@')); };
  $('auth-user').addEventListener('input', domEm);
  const USER_RE = /^[a-z0-9][a-z0-9._]{2,19}$/;
  const weak = p => /^(\d)\1{5}$/.test(p) || '0123456789'.includes(p) || '9876543210'.includes(p);
  function loginScreen(note){
    let last = ''; try{ last = localStorage.getItem(LAST) || ''; }catch(e){}
    if(last && !$('auth-user').value) $('auth-user').value = last;
    domEm();
    show('auth-login', 'เข้าสู่ระบบ', 'ชื่อผู้ใช้ + PIN 6 หลัก');
    if(note) msg(note);
  }
  document.querySelectorAll('[data-go]').forEach(b => b.addEventListener('click', () => {
    const g = b.dataset.go;
    if(g === 'login') loginScreen();
    if(g === 'signup') show('auth-signup', 'สมัครใช้งาน', 'กรอกแค่ที่จำเป็นต่อการวิเคราะห์ ใช้เวลาไม่ถึงนาที');
    if(g === 'forgot'){ $('auth-flogin').value = $('auth-user').value; show('auth-forgot', 'ลืม PIN', 'ส่งลิงก์ตั้ง PIN ใหม่ไปที่อีเมลของบัญชี'); }
  }));

  /* sign in: username → PIN pad */
  $('auth-login').addEventListener('submit', e => {
    e.preventDefault();
    const v = $('auth-user').value.trim();
    if(!v){ msg('ใส่ชื่อผู้ใช้หรืออีเมล'); return; }
    pending = {kind:'login', login: v.includes('@') && !/@pacedee$/i.test(v) ? v.toLowerCase() : cleanUser(v)};
    startPin('login', 'ใส่ PIN', v.includes('@') && !/@pacedee$/i.test(v) ? v : acct(cleanUser(v)));
  });

  /* sign up: the few answers the coach uses, then PIN ×2 */
  const yearSel = $('su-year'); const thisYear = new Date().getFullYear();
  for(let y = thisYear - 12; y >= thisYear - 85; y--) yearSel.add(new Option(String(y) + ' (อายุ ' + (thisYear - y) + ')', String(y)));
  function parseTime(t){
    const p = String(t).trim().split(':').map(Number);
    if(!t || p.some(n => !Number.isFinite(n) || n < 0)) return null;
    const s = p.length === 3 ? p[0]*3600 + p[1]*60 + p[2] : p.length === 2 ? p[0]*60 + p[1] : NaN;
    return Number.isFinite(s) && s > 600 && s < 8*3600 ? s : null;
  }
  $('auth-signup').addEventListener('submit', e => {
    e.preventDefault();
    const email = $('su-email').value.trim().toLowerCase(), username = cleanUser($('su-user').value);
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return msg(ERR.bad_email);
    if(!USER_RE.test(username)) return msg(ERR.bad_username);
    const year = +yearSel.value; if(!year) return msg('เลือกปีเกิด (ใช้คำนวณโซนหัวใจ)');
    const sex = $('su-sex').value;
    const hr = $('su-hr').value ? +$('su-hr').value : null;
    if(hr != null && !(hr >= 140 && hr <= 230)) return msg('HR สูงสุดควรอยู่ระหว่าง 140–230');
    const km = +$('su-km').value || null, tStr = $('su-time').value.trim();
    const secs = km ? parseTime(tStr) : null;
    if(km && !secs) return msg('ใส่เวลาเป็น ชม:นาที:วินาที เช่น 1:57:42');
    const age = thisYear - year, hrMax = hr || Math.round(208 - 0.7 * age);
    newProfile = {username, birthYear: year, sex: sex || null, hrMax, hrMaxSource: hr ? 'วัดจริง' : 'ประมาณจากอายุ (208 − 0.7×อายุ)',
      zones: zonesFor(hrMax), recent: km ? {km, time: tStr, seconds: secs} : null, created: new Date().toISOString()};
    pending = {kind:'register', email, username};
    startPin('setup', 'ตั้ง PIN 6 หลัก', acct(username) + ' ใช้ PIN นี้เข้าสู่ระบบทุกครั้ง');
  });
  function zonesFor(m){
    const z = f => Math.round(m * f);
    return 'Z1 <' + z(.75) + ', Z2 ' + (z(.75)+1) + '–' + z(.81) + ', Z3 ' + (z(.81)+1) + '–' + z(.88) + ', Z4 ' + (z(.88)+1) + '–' + z(.94) + ', Z5 ' + (z(.94)+1) + '+ (max ' + m + ')';
  }

  /* forgot PIN: always the same answer, whether or not the account exists */
  $('auth-forgot').addEventListener('submit', async e => {
    e.preventDefault(); if(busy) return;
    const v = $('auth-flogin').value.trim(); if(!v) return msg('ใส่ชื่อผู้ใช้หรืออีเมล');
    const hhmm = t => new Date(t).toTimeString().slice(0,5) + ' น.';
    const key = v.toLowerCase(); let sentAt = {};
    try{ sentAt = JSON.parse(localStorage.getItem('rc-reset-at') || '{}') || {}; }catch(_){ sentAt = {}; }
    if(typeof sentAt !== 'object') sentAt = {};
    const last = +sentAt[key] || 0;
    if(last && Date.now() - last < 2*60e3) return msg('เพิ่งส่งลิงก์ไปเมื่อ ' + hhmm(last) + ' รออีเมลสักครู่ (ดูในกล่องจดหมายขยะด้วย)');
    busy = true; msg('กำลังส่ง…');
    const j = await api({action:'reset', login: v});
    busy = false;
    if(j.error) return msg(errText(j));
    if(j.sent === false) return msg('ระบบอีเมลส่งได้จำกัดต่อชั่วโมง ยังส่งลิงก์ใหม่ไม่ได้ ลองอีกครั้งหลัง ' + (j.retry_at ? hhmm(j.retry_at) : '1 ชั่วโมง') + ' ถ้ามีอีเมลฉบับก่อนหน้าที่ยังไม่ได้เปิด ใช้ฉบับนั้นได้');
    try{ for(const k in sentAt) if(Date.now() - sentAt[k] > 60*60e3) delete sentAt[k]; sentAt[key] = Date.now(); localStorage.setItem('rc-reset-at', JSON.stringify(sentAt)); }catch(_){}
    msg('ถ้ามีบัญชีนี้ ลิงก์ตั้ง PIN ถูกส่งไปที่อีเมลแล้ว (ดูในกล่องจดหมายขยะด้วย) ใช้อีเมลฉบับล่าสุด เปิดลิงก์ครั้งเดียว แล้วทำต่อให้จบ', true);
  });

  /* reset link opened: (first time only) choose a username, then PIN ×2 */
  $('auth-claim-cancel') && $('auth-claim-cancel').addEventListener('click', () => resetAll());
  $('auth-claim').addEventListener('submit', e => {
    e.preventDefault();
    const u = cleanUser($('cl-user').value); if(!USER_RE.test(u)) return msg(ERR.bad_username);
    pending.username = u;
    startPin('setup', 'ขั้นที่ 2/2 ตั้ง PIN 6 หลัก', acct(u));
  });

  /* PIN keypad */
  const dotsEl = $('auth-dots'), padEl = $('auth-pad'), delKey = padEl.querySelector('[data-k="del"]');
  const RM = matchMedia('(prefers-reduced-motion: reduce)');
  const haptic = p => { if(/Android/i.test(navigator.userAgent)) try{ navigator.vibrate(p); }catch(_){} };   // iPhone: visuals only
  let shown = 0, failing = false, okGoing = false, failTok = 0;
  function dots(n = entry.length){
    dotsEl.querySelectorAll('i').forEach((d,i) => { d.classList.toggle('on', i < n); d.classList.toggle('pop', n > shown && i === n - 1); });
    shown = n;
    delKey.setAttribute('aria-disabled', n ? 'false' : 'true');
    $('auth-count').textContent = n ? 'ใส่แล้ว ' + n + ' จาก 6 หลัก' : '';
  }
  function fail(){
    failing = true; dotsEl.classList.remove('err', 'wait'); void dotsEl.offsetWidth; dotsEl.classList.add('err'); haptic([12,40,12]);
    const tok = ++failTok; setTimeout(() => { if(tok !== failTok || !failing) return; failing = false; dotsEl.classList.remove('err'); entry = ''; dots(0); }, RM.matches ? 600 : 420);
  }
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const appReady = () => window.__pdReady ? Promise.resolve() : new Promise(r => addEventListener('pacedee:ready', r, {once:true}));
  /* correct PIN: mint dots, wait (max 1.2 s) until the app has painted real content, then fade out */
  async function okAnim(){
    if(ov.hidden || $('auth-pin').hidden) return;
    okGoing = true; dots(6); dotsEl.classList.remove('wait'); dotsEl.classList.add('ok'); haptic(18);
    let ready = !!window.__pdReady;
    const t = setTimeout(() => { if(!ready) dotsEl.classList.add('wait'); }, 360);
    await Promise.all([sleep(360), Promise.race([appReady().then(() => { ready = true; }), sleep(1200)])]);
    clearTimeout(t); dotsEl.classList.remove('wait');
    unlockView(); await frames(2); // let the app lay out before the fade starts, so the fade itself never hitches
    if(!RM.matches){ ov.classList.add('leaving'); await sleep(240); }
    okGoing = false; dotsEl.classList.remove('ok'); entry = ''; dots(0);
  }
  if(localStorage.getItem('rc-debug')) window.__pinOk = () => { entry = '123456'; dots(); dotsEl.classList.add('ok'); };
  /* press feel: keycap goes down on pointerdown (one rect read), the digit is committed on click */
  /* each finger commits its own digit when it lifts (overlapping touches work); click only for keyboard / screen readers */
  const downs = new Map(), skip = new Map();
  const release = d => setTimeout(() => { d.k.classList.remove('is-down'); d.k.style.willChange = ''; }, Math.max(0, 90 - (performance.now() - d.t0)));
  padEl.addEventListener('pointerdown', e => {
    if(e.button > 0 || padEl.classList.contains('off')) return;
    const k = e.target.closest('.key'); if(!k) return;
    const r = k.getBoundingClientRect();
    k.style.setProperty('--x', (e.clientX - r.left) + 'px'); k.style.setProperty('--y', (e.clientY - r.top) + 'px');
    k.style.willChange = 'transform'; k.classList.add('is-down'); downs.set(e.pointerId, {k, t0: performance.now(), cancel: false}); haptic(8);
  });
  padEl.addEventListener('pointerup', e => {
    const d = downs.get(e.pointerId); if(!d) return; downs.delete(e.pointerId); release(d);
    const hit = document.elementFromPoint(e.clientX, e.clientY);
    if(d.cancel || !hit || hit.closest('.key') !== d.k) return;
    skip.set(d.k, (skip.get(d.k) || 0) + 1); setTimeout(() => skip.set(d.k, Math.max(0, (skip.get(d.k) || 0) - 1)), 800);
    press(d.k.dataset.k);
  });
  padEl.addEventListener('pointercancel', e => { const d = downs.get(e.pointerId); if(d){ downs.delete(e.pointerId); release(d); } });
  padEl.addEventListener('pointerleave', e => { const d = downs.get(e.pointerId); if(d && e.target === d.k && !d.cancel){ d.cancel = true; release(d); } }, true);
  function startPin(mode, title, sub){
    pinMode = mode; entry = ''; pinFirst = ''; failing = false; dotsEl.classList.remove('err', 'wait', 'ok'); padEl.classList.remove('off'); dots(0);
    show('auth-pin', title, sub);
    $('auth-pin-forgot').hidden = !(mode === 'login' || mode === 'unlock');
    $('auth-pin-back').hidden = mode === 'unlock';
    $('auth-pin-back').textContent = pending && pending.kind === 'set' && !pending.change ? 'ยกเลิก' : 'ย้อนกลับ';
    $('auth-pin-out').hidden = mode !== 'unlock';
  }
  async function pinDone(){
    const pin = entry;
    if(pinMode === 'verify'){
      const st = LS.get();
      if(st && (await pinHash(pin, st.salt)) === st.hash){ st.fails = 0; LS.set(st); pinMode = 'setup'; $('auth-title').textContent = 'ตั้ง PIN ใหม่ 6 หลัก'; $('auth-sub').textContent = acct(pending.username || ''); msg(''); return; }
      if(st){ st.fails = (st.fails|0) + 1; LS.set(st); }
      fail();
      if(!st || st.fails >= MAX_FAILS){ await resetAll('ใส่ PIN ผิด ' + MAX_FAILS + ' ครั้ง เข้าสู่ระบบใหม่อีกครั้ง'); return; }
      msg('PIN ไม่ถูกต้อง เหลืออีก ' + (MAX_FAILS - st.fails) + ' ครั้ง'); return;
    }
    if(pinMode === 'setup'){
      if(weak(pin)){ msg(ERR.weak_pin); fail(); return; }
      pinFirst = pin; pinMode = 'confirm'; $('auth-title').textContent = 'ใส่ PIN อีกครั้ง'; msg(''); return;
    }
    if(pinMode === 'confirm'){
      if(pin !== pinFirst){ pinMode = 'setup'; pinFirst = ''; $('auth-title').textContent = pending && pending.change ? 'ตั้ง PIN ใหม่ 6 หลัก' : 'ตั้ง PIN 6 หลัก'; msg('PIN ไม่ตรงกัน ตั้งใหม่อีกครั้ง'); fail(); return; }
      msg('กำลังบันทึก…');
      const j = pending.kind === 'register'
        ? await api({action:'register', email: pending.email, username: pending.username, pin})
        : await api({action:'set_pin', access_token: await freshToken(), username: pending.username, pin});
      if(j.error){
        const back = pending.kind === 'register' ? 'auth-signup' : (j.error === 'bad_username' || j.error === 'username_taken') ? 'auth-claim' : null;
        if(back) show(back, back === 'auth-signup' ? 'สมัครใช้งาน' : 'ตั้งชื่อผู้ใช้', '');
        else if(j.error === 'expired') loginScreen();
        else{ pinMode = 'setup'; pinFirst = ''; $('auth-title').textContent = 'ตั้ง PIN 6 หลัก'; fail(); }
        msg(errText(j)); return;
      }
      return signedIn(j, pin);
    }
    if(pinMode === 'login'){
      msg('กำลังตรวจสอบ…');
      const j = await api({action:'login', login: pending.login, pin});
      if(j.error){ if(j.error === 'locked') padEl.classList.add('off'); fail(); msg(errText(j)); return; }
      return signedIn(j, pin);
    }
    /* unlock on this device */
    const st = LS.get();
    if(!st){ await resetAll(); return; }
    msg('กำลังตรวจสอบ…');
    if((await pinHash(pin, st.salt)) === st.hash){ st.fails = 0; LS.set(st); startData(); await okAnim(); unlock(); return; }
    st.fails = (st.fails|0) + 1; LS.set(st); fail();
    if(st.fails >= MAX_FAILS){ await resetAll('ใส่ PIN ผิด ' + MAX_FAILS + ' ครั้ง เข้าสู่ระบบใหม่อีกครั้ง'); return; }
    msg('PIN ไม่ถูกต้อง เหลืออีก ' + (MAX_FAILS - st.fails) + ' ครั้ง');
  }
  async function signedIn(j, pin){
    if(!j.session){ loginScreen('สำเร็จแล้ว เข้าสู่ระบบด้วยชื่อผู้ใช้และ PIN'); return; }
    const {data, error} = await sb.auth.setSession(j.session);
    if(error || !data.session){ loginScreen(ERR.server); return; }
    session = data.session;
    await remember(session.user.id, pin, j.username);
    startData();
    recSet(null); pending = null; await okAnim(); unlock();
  }
  function press(k){
    if(busy || padEl.classList.contains('off')) return;
    if(failing){ failing = false; dotsEl.classList.remove('err'); entry = ''; dots(0); }   // typing again right after an error starts a fresh PIN
    if(k === 'del'){ entry = entry.slice(0,-1); dots(); return; }
    if(!/^\d$/.test(k) || entry.length >= 6) return;
    entry += k; dots();
    if(entry.length === 6){ busy = true; dotsEl.classList.add('wait'); ov.classList.add('busy');
      pinDone().finally(() => { busy = false; dotsEl.classList.remove('wait'); ov.classList.remove('busy'); if(!failing && !okGoing && entry.length === 6){ entry = ''; dots(0); } }); }
  }
  $('auth-pad').addEventListener('click', e => { const b = e.target.closest('[data-k]'); if(!b) return; const n = skip.get(b) || 0; if(n > 0 && e.detail > 0){ skip.set(b, n - 1); return; } press(b.dataset.k); }); // keyboard clicks (detail 0) are never swallowed
  document.addEventListener('keydown', e => {
    if(ov.hidden || $('auth-pin').hidden) return;
    const k = /^\d$/.test(e.key) ? e.key : e.key === 'Backspace' ? 'del' : null; if(!k) return;
    e.preventDefault(); if(e.repeat) return;
    press(k);
    const b = padEl.querySelector('[data-k="' + k + '"]'); b.style.removeProperty('--x'); b.style.removeProperty('--y');
    b.classList.add('is-down'); setTimeout(() => b.classList.remove('is-down'), 110);
  });
  $('auth-pin-forgot').addEventListener('click', () => { padEl.classList.remove('off'); $('auth-flogin').value = (LS.get() || {}).username || (pending && pending.login) || ''; show('auth-forgot', 'ลืม PIN', 'ส่งลิงก์ตั้ง PIN ใหม่ไปที่อีเมลของบัญชี'); });
  $('auth-pin-back').addEventListener('click', () => {
    padEl.classList.remove('off');
    if(pending && pending.change){ pending = null; hide(); setTimeout(() => $('acct-pin') && $('acct-pin').focus(), 50); return; }
    if(pending && pending.kind === 'set'){ resetAll(); return; }   // recovery: cancel signs out and forgets the link
    pending && pending.kind === 'register' ? show('auth-signup', 'สมัครใช้งาน', '') : loginScreen();
  });
  $('auth-pin-out').addEventListener('click', () => resetAll());

  const RK = 'rc-recover';
  const recGet = () => { try{ const v = JSON.parse(localStorage.getItem(RK) || 'null'); if(v && v.exp > Date.now()) return v; if(v) localStorage.removeItem(RK); }catch(_){} return null; };
  const recSet = v => { try{ v ? localStorage.setItem(RK, JSON.stringify(v)) : localStorage.removeItem(RK); }catch(_){} };
  async function freshToken(){
    try{ const {data} = await sb.auth.getSession(); if(data.session) return data.session.access_token; }catch(_){}
    return pending && pending.token || '';
  }
  async function startRecovery(token, email){
    const j = await api({action:'whoami', access_token: token});
    if(j.error){ recSet(null); if(j.error === 'expired') try{ await sb.auth.signOut(); }catch(_){} loginScreen(errText(j)); return; }
    LS.set(null);   // only now: the link really belongs to a signed-in account
    pending = {kind:'set', token, username: j.username || ''};
    const who = j.email ? 'บัญชี ' + j.email + ' ถ้าไม่ใช่อีเมลของคุณ กด "ยกเลิก"' : '';
    if(j.username){ startPin('setup', 'ตั้ง PIN ใหม่ 6 หลัก', acct(j.username) + (who ? ' (' + who + ')' : '')); return; }
    const guess = String(email || '').split('@')[0].toLowerCase().replace(/[^a-z0-9._]/g, '').slice(0, 20);
    if(!$('cl-user').value && /^[a-z0-9][a-z0-9._]{2,19}$/.test(guess)) $('cl-user').value = guess;
    show('auth-claim', 'ขั้นที่ 1/2 ตั้งชื่อผู้ใช้', 'ยืนยันอีเมลแล้ว ข้อมูลเดิมของคุณยังอยู่ครบ เลือกชื่อสำหรับเข้าสู่ระบบ แล้วตั้ง PIN ในขั้นที่ 2' + (who ? ' ' + who : ''));
  }
  async function resetAll(note){
    recSet(null);
    LS.set(null); try{ await sb.auth.signOut(); }catch(e){}
    session = null;
    if(dbGiven){ location.reload(); return; }
    loginScreen(note);
  }
  async function saveProfile(){
    if(!newProfile) return;
    const p = newProfile; newProfile = null;
    try{
      const cur = await db.doc('meta/profile').get();
      await db.doc('meta/profile').set({...(cur.exists ? cur.data() : {}), ...p});
    }catch(e){ console.error('profile', e); }
  }
  async function checkServer(){
    if(!navigator.onLine) return;
    try{ const {error} = await sb.auth.getUser(); if(error && error.status && error.status < 500) resetAll('บัญชีนี้ออกจากระบบแล้ว (อาจเปลี่ยน PIN จากเครื่องอื่น) เข้าสู่ระบบใหม่อีกครั้ง'); }catch(e){}
  }
  sb.auth.onAuthStateChange(ev => { if(ev === 'SIGNED_OUT' && dbGiven) location.reload(); });
  /* hand the db to the app (once): the owner's first sign-in takes the prepared training data (sign-ups stay closed
     until then, so the only account that can reach this is the owner's); afterwards it does nothing */
  let seedP = null;
  function startData(){
    if(!seedP){ dbGiven = true; seedP = sb.rpc('run_claim_seed').then(() => {}, () => {}).finally(() => { window.__waitLogin = false; resolveDb(db); }); }
    return seedP;
  }
  function unlock(){
    if(!ov.hidden) hide(); hiddenAt = 0; checkServer();
    startData().then(saveProfile);
  }
  $('logout').addEventListener('click', () => resetAll());
  /* account actions for the profile page */
  window.RC_AUTH = {
    get username(){ return (LS.get() || {}).username || ''; },
    get email(){ return session && session.user ? session.user.email : ''; },
    logout(){ resetAll(); },
    async changePin(){
      const {data} = await sb.auth.getSession();
      if(!data.session){ resetAll('เข้าสู่ระบบอีกครั้ง'); return; }
      session = data.session;
      pending = {kind:'set', change:true, token: session.access_token, username: (LS.get() || {}).username || ''};
      startPin('verify', 'ใส่ PIN ปัจจุบัน', 'ยืนยันก่อนตั้ง PIN ใหม่');
      $('auth-pin-back').hidden = false; $('auth-pin-forgot').hidden = true;
      $('auth-pin-back').textContent = 'ยกเลิก';
    }
  };
  if('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});

  /* lock again after 5 minutes in the background */
  document.addEventListener('visibilitychange', () => {
    if(document.visibilityState === 'hidden'){ if(ov.hidden) hiddenAt = Date.now(); }
    else if(hiddenAt && Date.now() - hiddenAt > LOCK_AFTER && LS.get()){ hiddenAt = 0; startPin('unlock', 'ใส่ PIN', acct((LS.get() || {}).username || '')); }
  });

  (async () => {
    if(recovery){
      let email = '', ok = false;
      for(let i = 0; i < 2 && !ok; i++){
        try{ const {data} = await sb.auth.setSession(recovery); if(data && data.session){ ok = true; email = data.session.user.email; recSet({exp: Date.now() + 55*60e3}); } }catch(_){}
        if(!ok && i === 0) await new Promise(r => setTimeout(r, 500));
      }
      await startRecovery(recovery.access_token, email);
      if(!ok && !$('auth-claim').hidden) msg('อย่าปิดหน้านี้จนกว่าจะตั้ง PIN เสร็จ');
      return;
    }
    if(recGet()){
      const {data} = await sb.auth.getSession();
      if(data.session){ session = data.session; await startRecovery(data.session.access_token, data.session.user.email); return; }
      recSet(null);
    }
    if(linkError){ loginScreen('ลิงก์นี้ถูกใช้ไปแล้วหรือหมดอายุ ถ้าเมื่อกี้ตั้งชื่อผู้ใช้หรือ PIN ไม่เสร็จ กด "ลืม PIN" ขอลิงก์ใหม่ แล้วเปิดในเบราว์เซอร์เดิม ใช้ได้เฉพาะลิงก์ในอีเมลฉบับล่าสุด'); return; }
    const {data} = await sb.auth.getSession();
    session = data.session;
    const st = LS.get();
    if(session && st && st.uid === session.user.id) startPin('unlock', 'ใส่ PIN', acct(st.username || ''));
    else{ if(session) try{ await sb.auth.signOut(); }catch(e){} LS.set(null); loginScreen(); }
  })();
})();
