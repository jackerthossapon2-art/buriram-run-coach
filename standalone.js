/* Standalone adapter: gives the page the same db interface it uses inside Claude,
   backed by Supabase (table public.run_docs, one row per document, private per account).
   Sign-in: email + 6-digit email OTP (Supabase email auth). On each device a 6-digit PIN
   then unlocks the app; the PIN never leaves the device (PBKDF2 hash in localStorage). */
(function(){
  const URL_ = "https://mrxgbibjqqmwgdtxxzid.supabase.co";
  const KEY = "sb_publishable_ucSljL5-7ZiOajqDVCMZBQ_rLoewfcx";
  const sb = window.supabase.createClient(URL_, KEY, {auth:{persistSession:true,autoRefreshToken:true}});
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

  /* ---------- PIN storage (device only) ---------- */
  const LS = {get(){try{return JSON.parse(localStorage.getItem(PIN_KEY)||'null')}catch(e){return null}}, set(v){try{v?localStorage.setItem(PIN_KEY,JSON.stringify(v)):localStorage.removeItem(PIN_KEY)}catch(e){}}};
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2,'0')).join('');
  async function pinHash(pin, saltHex){
    const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h,16)));
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
    return hex(await crypto.subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', salt, iterations:210000}, key, 256));
  }

  /* ---------- screens ---------- */
  const ov = $('auth');
  const screens = ['auth-phone','auth-otp','auth-pin'];
  let pinMode = 'unlock', pinFirst = '', entry = '', phoneE164 = '', session = null, hiddenAt = 0, busy = false, justVerified = false;
  function show(id, title, sub){
    ov.hidden = false; document.documentElement.classList.add('locked'); setInert(true);
    screens.forEach(s => $(s).hidden = s !== id);
    $('auth-title').textContent = title; $('auth-sub').textContent = sub || '';
    msg('');
    const f = id === 'auth-phone' ? $('auth-tel') : id === 'auth-otp' ? $('auth-code') : null;
    if(f) setTimeout(() => f.focus(), 60);
  }
  function msg(t, ok){ const m = $('auth-msg'); m.textContent = t; m.classList.toggle('ok', !!ok); }
  function hide(){ ov.hidden = true; document.documentElement.classList.remove('locked'); setInert(false); }
  function setInert(on){ for(const el of document.body.children){ if(el.id !== 'auth' && el.tagName !== 'SCRIPT') el.inert = on; } }
  function cleanEmail(v){ const e = String(v).trim().toLowerCase(); return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) ? e : ''; }
  function maskEmail(e){ if(!e) return ''; const [u,d] = e.split('@'); return (u.length <= 2 ? u[0] + '•' : u.slice(0,2) + '•••') + '@' + d; }
  function errText(e){
    const m = String(e && e.message || e);
    if(/signups? not allowed|user not found|otp.*not allowed/i.test(m)) return 'อีเมลนี้ยังไม่มีบัญชีในแอป ใช้อีเมลที่ลงทะเบียนไว้';
    if(/not.?authori[sz]ed|email_address_not_authorized/i.test(m)) return 'ระบบส่งอีเมลยังส่งถึงอีเมลนี้ไม่ได้ (ต้องตั้งค่า SMTP ใน Supabase)';
    if(/email.*(disabled|not enabled)/i.test(m)) return 'ระบบยังไม่เปิดให้เข้าสู่ระบบด้วยอีเมล';
    if(/rate limit|too many|security purposes/i.test(m)) return 'ขอรหัสถี่เกินไป รอสักครู่แล้วลองใหม่';
    if(/expired|invalid.*(otp|token)|token.*(invalid|expired)/i.test(m)) return 'รหัส OTP ไม่ถูกต้องหรือหมดอายุ';
    return 'ไม่สำเร็จ: ' + m;
  }

  /* email → OTP */
  $('auth-phone').addEventListener('submit', async e => {
    e.preventDefault(); if(busy) return;
    const p = cleanEmail($('auth-tel').value);
    if(!p){ msg('ใส่อีเมลให้ถูกต้อง'); return; }
    busy = true; msg('กำลังส่งรหัสไปที่อีเมล…');
    try{
      const {error} = await sb.auth.signInWithOtp({email: p, options:{shouldCreateUser:false, emailRedirectTo: location.origin + location.pathname}});
      if(error) throw error;
      phoneE164 = p; $('auth-code').value = '';
      show('auth-otp', 'ใส่รหัส OTP', 'ส่งรหัส 6 หลักไปที่ ' + maskEmail(p) + ' แล้ว (ดูในกล่องจดหมายขยะด้วย)');
      startResend();
    }catch(err){ msg(errText(err)); }
    finally{ busy = false; }
  });
  let resendT = null;
  function startResend(){
    let s = 60; const b = $('auth-resend'); b.disabled = true; b.textContent = 'ส่งรหัสใหม่ได้ใน ' + s + ' วิ';
    clearInterval(resendT);
    resendT = setInterval(() => { s--; if(s <= 0){ clearInterval(resendT); b.disabled = false; b.textContent = 'ส่งรหัสใหม่'; } else b.textContent = 'ส่งรหัสใหม่ได้ใน ' + s + ' วิ'; }, 1000);
  }
  $('auth-resend').addEventListener('click', async () => {
    if(!phoneE164 || busy) return; busy = true; msg('กำลังส่งรหัสใหม่…');
    try{ const {error} = await sb.auth.signInWithOtp({email: phoneE164, options:{shouldCreateUser:false, emailRedirectTo: location.origin + location.pathname}}); if(error) throw error; msg('ส่งรหัสใหม่แล้ว', true); startResend(); }
    catch(err){ msg(errText(err)); } finally{ busy = false; }
  });
  $('auth-back').addEventListener('click', () => show('auth-phone', 'เข้าสู่ระบบ', 'ยืนยันตัวตนด้วยอีเมล'));
  $('auth-code').addEventListener('input', e => { e.target.value = e.target.value.replace(/\D/g,'').slice(0,6); if(e.target.value.length === 6) $('auth-otp').requestSubmit(); });
  $('auth-otp').addEventListener('submit', async e => {
    e.preventDefault(); if(busy) return;
    const token = $('auth-code').value.replace(/\D/g,'');
    if(token.length !== 6){ msg('ใส่รหัส 6 หลัก'); return; }
    busy = true; msg('กำลังตรวจสอบ…');
    try{
      const {data, error} = await sb.auth.verifyOtp({email: phoneE164, token, type:'email'});
      if(error) throw error;
      session = data.session; LS.set(null); justVerified = true;
      startPin('setup');
    }catch(err){ msg(errText(err)); $('auth-code').select(); }
    finally{ busy = false; }
  });

  /* PIN keypad */
  function dots(){ document.querySelectorAll('#auth-dots i').forEach((d,i) => d.classList.toggle('on', i < entry.length)); }
  function startPin(mode){
    pinMode = mode; entry = ''; pinFirst = ''; dots();
    if(mode === 'setup') show('auth-pin', 'ตั้ง PIN 6 หลัก', 'ใช้ปลดล็อกแอปบนเครื่องนี้ ไม่ต้องรอรหัสทางอีเมลทุกครั้ง');
    else show('auth-pin', 'ใส่ PIN', maskEmail(session && session.user && session.user.email || ''));
    $('auth-forgot').hidden = mode !== 'unlock';
  }
  async function pinDone(){
    const pin = entry; entry = ''; dots();
    if(pinMode === 'setup'){ pinFirst = pin; pinMode = 'confirm'; $('auth-title').textContent = 'ใส่ PIN อีกครั้ง'; msg(''); return; }
    if(pinMode === 'confirm' && !justVerified){ await resetAll('ยืนยันตัวตนด้วยอีเมลก่อนตั้ง PIN'); return; }
    if(pinMode === 'confirm'){
      if(pin !== pinFirst){ pinMode = 'setup'; pinFirst = ''; $('auth-title').textContent = 'ตั้ง PIN 6 หลัก'; msg('PIN ไม่ตรงกัน ตั้งใหม่อีกครั้ง'); shake(); return; }
      if(/^(\d)\1{5}$/.test(pin) || '0123456789'.includes(pin) || '9876543210'.includes(pin)){ pinMode = 'setup'; pinFirst = ''; $('auth-title').textContent = 'ตั้ง PIN 6 หลัก'; msg('PIN เดาง่ายเกินไป เลือกเลขอื่น'); shake(); return; }
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      LS.set({uid: session.user.id, salt, hash: await pinHash(pin, salt), fails: 0});
      justVerified = false; unlock(); return;
    }
    const st = LS.get();
    if(!st){ await resetAll('ยืนยันตัวตนด้วยอีเมลอีกครั้ง'); return; }
    msg('กำลังตรวจสอบ…');
    const ok = (await pinHash(pin, st.salt)) === st.hash;
    if(ok){ st.fails = 0; LS.set(st); unlock(); return; }
    st.fails = (st.fails|0) + 1; LS.set(st); shake();
    if(st.fails >= MAX_FAILS){ await resetAll('ใส่ PIN ผิด ' + MAX_FAILS + ' ครั้ง ต้องยืนยันด้วย OTP ใหม่'); return; }
    msg('PIN ไม่ถูกต้อง เหลืออีก ' + (MAX_FAILS - st.fails) + ' ครั้ง');
  }
  function shake(){ const d = $('auth-dots'); d.classList.remove('shake'); void d.offsetWidth; d.classList.add('shake'); }
  function press(k){
    if(busy) return;
    if(k === 'del'){ entry = entry.slice(0,-1); dots(); return; }
    if(!/^\d$/.test(k) || entry.length >= 6) return;
    entry += k; dots();
    if(entry.length === 6){ busy = true; pinDone().finally(() => busy = false); }
  }
  $('auth-pad').addEventListener('click', e => { const b = e.target.closest('[data-k]'); if(b) press(b.dataset.k); });
  document.addEventListener('keydown', e => { if(ov.hidden || $('auth-pin').hidden) return; if(/^\d$/.test(e.key)) press(e.key); else if(e.key === 'Backspace') press('del'); });
  $('auth-forgot').addEventListener('click', () => resetAll('ยืนยันตัวตนด้วยอีเมลเพื่อตั้ง PIN ใหม่'));

  async function resetAll(note){
    LS.set(null); try{ await sb.auth.signOut(); }catch(e){}
    session = null;
    if(dbGiven){ location.reload(); return; }
    show('auth-phone', 'เข้าสู่ระบบ', 'ยืนยันตัวตนด้วยอีเมล'); if(note) msg(note);
  }
  function unlock(){
    hide(); hiddenAt = 0;
    $('logout').hidden = false;
    if(!dbGiven){
      dbGiven = true;
      sb.rpc('run_claim_seed').then(() => {}, () => {}).finally(() => { window.__waitLogin = false; resolveDb(db); });
    }
  }
  $('logout').addEventListener('click', () => resetAll());

  /* lock again after 5 minutes in the background */
  document.addEventListener('visibilitychange', () => {
    if(document.visibilityState === 'hidden'){ if(ov.hidden) hiddenAt = Date.now(); }
    else if(hiddenAt && Date.now() - hiddenAt > LOCK_AFTER && LS.get()){ hiddenAt = 0; startPin('unlock'); }
  });

  sb.auth.getSession().then(({data}) => {
    session = data.session;
    const st = LS.get();
    if(session && st && st.uid === session.user.id) startPin('unlock');
    else if(session) resetAll('ยืนยันตัวตนด้วยอีเมลเพื่อตั้ง PIN บนเครื่องนี้');
    else show('auth-phone', 'เข้าสู่ระบบ', 'ยืนยันตัวตนด้วยอีเมล');
  });
})();
