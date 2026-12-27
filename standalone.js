/* Standalone adapter: gives the page the same db interface it uses inside Claude,
   backed by Supabase (table public.run_docs, one row per document, private per account). */
(function(){
  const URL_ = "https://mrxgbibjqqmwgdtxxzid.supabase.co";
  const KEY = "sb_publishable_ucSljL5-7ZiOajqDVCMZBQ_rLoewfcx";
  const sb = window.supabase.createClient(URL_, KEY, {auth:{persistSession:true,autoRefreshToken:true}});
  window.__waitLogin = true;
  const $ = id => document.getElementById(id);
  const listeners = {};           // collection -> Set of {cb, err}
  let channel = null;

  function snapOf(rows){
    return {docs: rows.map(r => {const id = r.path.split('/').slice(1).join('/'); const d = r.data || {}; return {id, exists:true, data:()=>d};})};
  }
  async function fetchCol(col){
    const {data, error} = await sb.from('run_docs').select('path,data').eq('collection', col);
    if(error) throw error;
    return data || [];
  }
  async function refresh(col){
    const ls = listeners[col]; if(!ls || !ls.size) return;
    try{ const rows = await fetchCol(col); const s = snapOf(rows); ls.forEach(l => {try{l.cb(s)}catch(e){console.error(e)}}); }
    catch(e){ ls.forEach(l => l.err && l.err(e)); }
  }
  function ensureChannel(){
    if(channel) return;
    channel = sb.channel('run_docs_changes')
      .on('postgres_changes', {event:'*', schema:'public', table:'run_docs'}, p => {
        const path = (p.new && p.new.path) || (p.old && p.old.path) || '';
        const col = path.split('/')[0];
        if(col) refresh(col); else Object.keys(listeners).forEach(refresh);
      })
      .subscribe();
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

  let resolveDb; const dbReady = new Promise(r => resolveDb = r);
  window.claude = { use: async name => name === 'db' ? dbReady : null };

  /* ---------- login ---------- */
  const ov = $('auth');
  let mode = 'in';
  function setMode(m){
    mode = m;
    $('auth-title').textContent = m === 'in' ? 'เข้าสู่ระบบ' : 'สร้างบัญชี';
    $('auth-go').textContent = m === 'in' ? 'เข้าสู่ระบบ' : 'สร้างบัญชี';
    $('auth-switch').textContent = m === 'in' ? 'ยังไม่มีบัญชี? สร้างบัญชี' : 'มีบัญชีแล้ว? เข้าสู่ระบบ';
    $('auth-msg').textContent = '';
  }
  async function enter(session){
    ov.hidden = true;
    $('logout').hidden = false;
    try{ await sb.rpc('run_claim_seed'); }catch(e){}
    window.__waitLogin = false;
    resolveDb(db);
  }
  $('auth-switch').addEventListener('click', () => setMode(mode === 'in' ? 'up' : 'in'));
  $('auth-form').addEventListener('submit', async e => {
    e.preventDefault();
    const email = $('auth-email').value.trim(), password = $('auth-pass').value;
    const msg = $('auth-msg'), go = $('auth-go');
    if(!email || password.length < 8){ msg.textContent = 'ใส่อีเมล และรหัสผ่านอย่างน้อย 8 ตัว'; return; }
    go.disabled = true; msg.textContent = 'กำลังดำเนินการ…';
    try{
      if(mode === 'in'){
        const {data, error} = await sb.auth.signInWithPassword({email, password});
        if(error) throw error;
        await enter(data.session);
      }else{
        const {data, error} = await sb.auth.signUp({email, password, options:{emailRedirectTo: location.origin + location.pathname}});
        if(error) throw error;
        if(data.session) await enter(data.session);
        else { msg.textContent = 'สร้างบัญชีแล้ว เปิดอีเมลเพื่อยืนยัน แล้วกลับมาเข้าสู่ระบบ'; setTimeout(()=>setMode('in'), 50); msg.textContent = 'สร้างบัญชีแล้ว เปิดอีเมลเพื่อยืนยัน แล้วกลับมาเข้าสู่ระบบ'; }
      }
    }catch(err){
      const m = String(err && err.message || err);
      msg.textContent = /Invalid login/i.test(m) ? 'อีเมลหรือรหัสผ่านไม่ถูกต้อง' : /not confirmed/i.test(m) ? 'ยังไม่ได้ยืนยันอีเมล เปิดลิงก์ในอีเมลก่อน' : 'ไม่สำเร็จ: ' + m;
    }finally{ go.disabled = false; }
  });
  $('logout').addEventListener('click', async () => { await sb.auth.signOut(); location.reload(); });

  sb.auth.getSession().then(({data}) => {
    if(data.session) enter(data.session);
    else { ov.hidden = false; setMode('in'); setTimeout(() => $('auth-email').focus(), 50); }
  });
})();
