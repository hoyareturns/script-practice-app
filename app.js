'use strict';
/* 대본 연습 앱
 * - 대본 묶음(pack.json + 대사별 mp3)은 암호화되어 앱과 같은 주소의 data/ 에 있다.
 *   암호를 한 번 넣으면 받아서 풀고 폰 안(Cache Storage)에 저장한다.
 * - 대사를 누르면 미리 만들어 둔 영어 음성을 바로 재생한다. 인터넷이 없어도 된다.
 * - 컴퓨터에서 시험할 때(localhost)는 저장소의 ../packs/ 에서 바로 읽는다.
 */

const $ = (s, el = document) => el.querySelector(s);
const esc = (t) => String(t ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const CACHE = 'packs-v1';
const KEY = (id, f) => `https://pack.local/${encodeURIComponent(id)}/${f}`;
const isLocal = ['localhost', '127.0.0.1'].includes(location.hostname);

// ------------------------------------------------------------ 저장해 두는 값

const store = {
  get(k, d) { try { const v = localStorage.getItem('sp.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { localStorage.setItem('sp.' + k, JSON.stringify(v)); },
};
const settings = Object.assign({ password: '', source: isLocal ? 'local' : 'web' }, store.get('settings', {}));
if (settings.source === 'github') settings.source = 'web'; // 예전 방식(GitHub 키) 설정에서 넘어온 경우
let installed = store.get('installed', {}); // id → {title, subtitle, version, files}
const opts = Object.assign(
  { mode: 'ko', actLang: 'ko', showAct: true, cont: true, repeat: 1, speed: 1, myTurn: 'wait', gap: 0.4 },
  store.get('opts', {}),
);
const saveOpts = () => store.set('opts', opts);
// 지문·장면 이름 언어: 기본은 한글 (영어 보기에서도). 설정에서 '영어'를 고르면 대사처럼 영어로
const actKo = () => opts.mode !== 'en' || opts.actLang === 'ko';
// 보기 잠금: 앱을 열면 항상 영어 보기. 한글·한+영은 암호를 넣어야 열리고, 앱을 닫으면(세션이 끝나면) 다시 잠긴다
const isUnlocked = () => sessionStorage.getItem('sp.unlocked') === '1';
if (!isUnlocked()) opts.mode = 'en';

// ------------------------------------------------------------ 작은 도구

function toast(msg, ms = 2600) {
  const t = $('#toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), ms);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const mb = (n) => (n / 1e6).toFixed(1) + ' MB';
function splitRoles(role) {
  return String(role).replace(/\((TOGETHER|VARIOUS)\)/g, '').split(/\/| & | AND /).map((x) => x.trim()).filter(Boolean);
}
function fmtLine(text) { // (괄호 연기 지시) 를 작게
  return esc(text).replace(/\(([^)]*)\)/g, '<span class="paren">($1)</span>');
}
function setBar(title, { back = false, actions = '' } = {}) {
  $('#title').textContent = title;
  $('#back').hidden = !back;
  $('#actions').innerHTML = actions;
}

// ------------------------------------------------------------ 받아 오기 (GitHub 또는 컴퓨터)

/* 암호 풀기: PBKDF2-SHA256(암호, salt) → AES-256-GCM. 파일 = 12바이트 nonce + 암호문 (tools/publish_packs.py 와 짝) */
let keyState = null; // { pw, key, salt }
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function unseal(key, buf) {
  const u = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12));
}
async function getKey(pw = settings.password) {
  if (keyState && keyState.pw === pw) return keyState;
  if (!window.crypto?.subtle) throw new Error('이 브라우저에서는 암호를 풀 수 없습니다 (크롬으로 열어 주세요).');
  const res = await fetch('data/keyinfo.json', { cache: 'no-store' });
  if (!res.ok) throw new Error(`대본 정보를 받지 못했습니다 (${res.status}). 인터넷 연결을 확인해 주세요.`);
  const info = await res.json();
  const salt = b64(info.salt);
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: info.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  try { await unseal(key, b64(info.check)); } catch { throw new Error('암호가 맞지 않습니다.'); }
  keyState = { pw, key, salt };
  return keyState;
}
async function dirName(salt, id) {
  const idb = new TextEncoder().encode(id);
  const buf = new Uint8Array(salt.length + idb.length); buf.set(salt); buf.set(idb, salt.length);
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  return [...h].map((x) => x.toString(16).padStart(2, '0')).join('').slice(0, 12);
}
async function remote(path, as = 'json') {
  if (settings.source === 'local') { // 컴퓨터에서 시험: 저장소의 packs/ 를 그대로 읽는다
    const res = await fetch(`../packs/${path}`, { cache: 'no-store' });
    if (!res.ok) throw new Error(`받기 실패 (${res.status}, ${path})`);
    return as === 'json' ? res.json() : res.blob();
  }
  if (!settings.password) throw new Error('⚙ 설정에서 암호를 먼저 넣어 주세요.');
  const { key, salt } = await getKey();
  let file;
  if (path === 'index.json') file = 'index.bin';
  else {
    const m = path.match(/^([^/]+)\/(pack\.json|audio\/(.+)\.mp3)$/);
    if (!m) throw new Error('알 수 없는 파일: ' + path);
    const d = await dirName(salt, m[1]);
    file = m[2] === 'pack.json' ? `${d}/pack.bin` : `${d}/a/${m[3]}.bin`;
  }
  const res = await fetch(`data/${file}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`받기 실패 (${res.status}, ${path})`);
  const plain = await unseal(key, await res.arrayBuffer());
  return as === 'json' ? JSON.parse(new TextDecoder().decode(plain)) : new Blob([plain], { type: 'audio/mpeg' });
}
async function retry(fn, n = 4) {
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (e) { if (i >= n - 1) throw e; await sleep(800 * (i + 1)); }
  }
}

// ------------------------------------------------------------ 폰 안 저장소

async function loadPack(id) {
  const c = await caches.open(CACHE);
  const r = await c.match(KEY(id, 'pack.json'));
  return r ? r.json() : null;
}
async function audioURL(id, file) {
  const c = await caches.open(CACHE);
  const r = await c.match(KEY(id, 'audio/' + file));
  return r ? URL.createObjectURL(await r.blob()) : null;
}
async function downloadPack(id, onProgress) {
  const pack = await retry(() => remote(`${id}/pack.json`));
  const files = new Set();
  pack.scenes.forEach((sc) => sc.items.forEach((it) => it.audio && files.add(it.audio)));
  const c = await caches.open(CACHE);
  const need = [];
  for (const f of files) if (!(await c.match(KEY(id, 'audio/' + f)))) need.push(f);
  let done = 0, next = 0;
  onProgress(0, need.length);
  async function worker() {
    while (next < need.length) {
      const f = need[next++];
      const blob = await retry(() => remote(`${id}/audio/${f}`, 'blob'));
      await c.put(KEY(id, 'audio/' + f), new Response(blob, { headers: { 'Content-Type': 'audio/mpeg' } }));
      onProgress(++done, need.length);
    }
  }
  await Promise.all(Array.from({ length: 6 }, worker));
  const pre = KEY(id, 'audio/');
  for (const req of await c.keys()) {
    if (req.url.startsWith(pre) && !files.has(decodeURIComponent(req.url.slice(pre.length)))) await c.delete(req);
  }
  await c.put(KEY(id, 'pack.json'), new Response(JSON.stringify(pack), { headers: { 'Content-Type': 'application/json' } }));
  installed[id] = { title: pack.title, subtitle: pack.subtitle, version: pack.version, files: files.size };
  store.set('installed', installed);
  if (navigator.storage?.persist) navigator.storage.persist().catch(() => {});
  return pack;
}
async function removePack(id) {
  const c = await caches.open(CACHE);
  const pre = KEY(id, '');
  for (const req of await c.keys()) if (req.url.startsWith(pre)) await c.delete(req);
  delete installed[id];
  store.set('installed', installed);
}

// ------------------------------------------------------------ 화면: 내 대본

let remoteIndex = null; // 최근에 받은 대본 목록 (업데이트 표시용)

async function viewHome() {
  stopPlayer();
  setBar('대본 연습', { actions: `<button class="pill" data-go="#/library">대본 받기</button><button class="icon" data-go="#/settings" aria-label="설정">⚙</button>` });
  const ids = Object.keys(installed);
  if (!ids.length) {
    $('#view').innerHTML = `<div class="wrap"><div class="empty">아직 받은 대본이 없습니다.<br>위의 <b>대본 받기</b>를 눌러 주세요.<br><br>
      ${settings.source === 'web' && !settings.password ? '처음이라면 먼저 오른쪽 위 ⚙ 설정에서 <b>암호</b>를 넣어 주세요.' : ''}</div></div>`;
    return;
  }
  $('#view').innerHTML = `<div class="wrap">${ids.map((id) => {
    const p = installed[id];
    const pos = store.get('pos.' + id, null);
    const newer = remoteIndex?.packs?.find((x) => x.id === id && x.version > p.version);
    return `<div class="card"><h2>${esc(p.title)}${newer ? '<span class="badge">새 버전</span>' : ''}</h2>
      <div class="meta">${esc(p.subtitle || '')} · 음성 ${p.files - 1}개${pos ? ` · 마지막 위치 ${pos}번 대사` : ''}</div>
      <div class="btns"><button class="btn" data-go="#/play/${encodeURIComponent(id)}">${pos ? '이어서 연습' : '연습 시작'}</button></div></div>`;
  }).join('')}</div>`;
  if (!remoteIndex && (settings.source === 'local' || settings.password)) {
    remote('index.json').then((ix) => { remoteIndex = ix; if (location.hash === '' || location.hash === '#/') viewHome(); }).catch(() => {});
  }
}

// ------------------------------------------------------------ 화면: 대본 받기

async function viewLibrary() {
  stopPlayer();
  setBar('대본 받기', { back: true });
  $('#view').innerHTML = `<div class="wrap"><div class="empty">목록을 불러오는 중…</div></div>`;
  try {
    remoteIndex = await remote('index.json');
  } catch (e) {
    $('#view').innerHTML = `<div class="wrap"><div class="empty">${esc(e.message)}<br><br><button class="btn light" data-go="#/settings">설정 열기</button></div></div>`;
    return;
  }
  const packs = remoteIndex.packs || [];
  $('#view').innerHTML = `<div class="wrap">${packs.map((p) => {
    const have = installed[p.id];
    const state = !have ? '받기' : (p.version > have.version ? '업데이트' : '다시 받기');
    return `<div class="card" data-id="${esc(p.id)}"><h2>${esc(p.title)}${have ? (p.version > have.version ? '<span class="badge">새 버전</span>' : '<span class="badge" style="background:#dcfce7;color:#166534">받음</span>') : ''}</h2>
      <div class="meta">${esc(p.subtitle || '')}<br>대사 ${p.lines}줄 · 약 ${mb(p.size)} · 버전 ${esc(p.version)}</div>
      <div class="progress" hidden><div></div></div>
      <div class="btns"><button class="btn" data-act="get">${state}</button>${have ? `<button class="btn danger" data-act="del">지우기</button>` : ''}</div></div>`;
  }).join('') || '<div class="empty">저장소에 대본이 없습니다.</div>'}</div>`;
}

async function onLibraryAction(btn) {
  const card = btn.closest('.card'); const id = card.dataset.id; const act = btn.dataset.act;
  if (act === 'del') {
    if (!confirm('이 대본과 음성을 폰에서 지울까요? (다시 받을 수 있습니다)')) return;
    await removePack(id); toast('지웠습니다'); return viewLibrary();
  }
  card.querySelectorAll('button').forEach((b) => (b.disabled = true));
  const bar = card.querySelector('.progress'); bar.hidden = false;
  try {
    await downloadPack(id, (d, n) => {
      bar.firstElementChild.style.width = (n ? (100 * d) / n : 100) + '%';
      btn.textContent = n ? `받는 중 ${d}/${n}` : '정리 중…';
    });
    toast('다 받았습니다. 인터넷 없이도 연습할 수 있어요.');
    location.hash = `#/play/${encodeURIComponent(id)}`;
  } catch (e) {
    toast(e.message, 5000);
    viewLibrary();
  }
}

// ------------------------------------------------------------ 화면: 설정

function viewSettings() {
  stopPlayer();
  setBar('설정', { back: true });
  $('#view').innerHTML = `<div class="wrap"><div class="card">
    <label class="field">대본을 받을 곳</label>
    <select id="sSource"><option value="web">인터넷 (암호로 받기)</option><option value="local">이 컴퓨터 (시험용)</option></select>
    <label class="field">암호</label>
    <input id="sPw" type="password" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false" placeholder="${settings.password ? '저장되어 있음 (바꿀 때만 입력)' : '암호 8자리'}">
    <div class="help">대본은 암호화되어 있어서 이 암호가 있어야 받을 수 있습니다. 한 번 넣으면 이 폰에 기억됩니다.</div>
    <div class="btns"><button class="btn" id="sSave">저장하고 확인</button></div>
  </div>
  <div class="card"><div class="meta">폰에 저장된 대본: ${Object.keys(installed).length}개<span id="sUsage"></span></div></div>
  <div class="card" style="text-align:center"><h2>다른 폰에 설치하기</h2>
    <img src="qr.png" alt="앱 주소 QR 코드" style="width:220px;max-width:70%;margin:8px auto;display:block">
    <div class="meta">다른 폰 카메라로 이 QR 을 찍으면 앱이 열립니다</div></div></div>`;
  $('#sSource').value = settings.source;
  navigator.storage?.estimate?.().then((e) => { $('#sUsage') && ($('#sUsage').textContent = ` · 사용 중 ${mb(e.usage || 0)}`); });
  $('#sSave').onclick = async () => {
    const old = { ...settings };
    settings.source = $('#sSource').value;
    settings.password = $('#sPw').value.trim().toLowerCase() || old.password;
    const btn = $('#sSave'); btn.disabled = true; btn.textContent = '확인 중…';
    try {
      const ix = await remote('index.json');
      store.set('settings', settings); // 맞는 암호일 때만 저장
      remoteIndex = ix;
      toast(`확인 완료 · 받을 수 있는 대본 ${ix.packs.length}개`);
      location.hash = '#/library';
    } catch (e) { Object.assign(settings, old); toast(e.message, 5000); btn.disabled = false; btn.textContent = '저장하고 확인'; }
  };
}

// ------------------------------------------------------------ 화면: 재생

const P = {
  id: null, pack: null, lines: [], cur: -1, playing: false, mine: new Set(),
  audio: new Audio(), url: null, plays: 0, token: 0, wakeLock: null,
};

async function viewPlay(id) {
  stopPlayer();
  const pack = await loadPack(id);
  if (!pack) { toast('폰에 없는 대본입니다. 먼저 받아 주세요.'); location.hash = '#/library'; return; }
  P.id = id; P.pack = pack; P.lines = []; P.cur = -1;
  P.mine = new Set(store.get('mine.' + id, []));
  setBar(pack.title, { back: true, actions: `<button class="pill" id="bMode">${modeLabel()}</button>` });
  document.body.classList.add('playing-view');
  $('#pbar').hidden = false;

  const html = [`<div id="scenebar"><select id="sceneSel">${pack.scenes.map((sc) =>
    `<option value="${sc.no}">S${sc.no} · ${esc(actKo() ? sc.ko || sc.en : sc.en)}</option>`).join('')}</select></div><div id="script" class="${opts.showAct ? '' : 'hide-act'}">`];
  for (const sc of pack.scenes) {
    html.push(!actKo()
      ? `<div class="scene-h" id="sc${sc.no}">S${sc.no} · ${esc(sc.en)}</div>`
      : `<div class="scene-h" id="sc${sc.no}">S${sc.no} · ${esc(sc.ko || sc.en)}${sc.ko ? `<small>${esc(sc.en)}</small>` : ''}</div>`);
    for (const it of sc.items) {
      if (it.t === 'act') html.push(`<div class="act">${!actKo() || !it.ko ? `<span class="en">${esc(it.en)}</span>` : esc(it.ko)}</div>`);
      else if (it.t === 'song') html.push(`<div class="song">♪ 노래: <b>${esc(it.en)}</b> — 영화로 감상</div>`);
      else {
        const k = P.lines.length;
        P.lines.push({ ...it, scene: sc.no });
        html.push(lineHTML(it, k));
      }
    }
  }
  html.push('</div>');
  $('#view').innerHTML = html.join('');
  markMine();

  const pos = store.get('pos.' + id, null);
  const k = pos ? P.lines.findIndex((l) => l.n === pos) : -1;
  if (k >= 0) { select(k, { scroll: 'center' }); setStatus(`마지막 위치: ${pos}번 대사 — ▶ 를 누르면 여기서부터`); }
  else setStatus('대사를 누르면 영어로 읽어 줍니다');
}

function modeLabel() { return { ko: '한글', en: '영어', both: '한+영' }[opts.mode] + (isUnlocked() ? '' : ' 🔒'); }
function setMode(m) {
  if (m !== 'en' && !isUnlocked()) return askUnlock(m);
  $('#sheet').hidden = true;
  if (opts.mode === m) return;
  opts.mode = m; saveOpts(); rerenderLines();
}
function askUnlock(m) {
  $('#sheet .sheet-body').innerHTML = `<h3>한글 보기 열기</h3>
    <div class="help">한글·한+영 보기는 암호를 넣어야 바뀝니다. 앱을 닫으면 다시 영어 보기로 돌아갑니다.</div>
    <input id="ulPw" type="password" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false" placeholder="암호" style="width:100%;margin-top:10px">
    <div class="btns"><button class="btn" id="ulOk" data-mode="${m}">열기</button><button class="btn light" id="sheetClose">취소</button></div>`;
  $('#sheet').hidden = false;
  setTimeout(() => $('#ulPw')?.focus(), 50);
}
async function tryUnlock(m) {
  const pw = $('#ulPw').value.trim().toLowerCase();
  if (!pw) return;
  let ok = false;
  if (settings.password) ok = pw === settings.password; // 대본을 받을 때 이미 확인된 암호
  else { try { await getKey(pw); ok = true; } catch { /* 틀림 */ } }
  if (!ok) { toast('암호가 맞지 않습니다.'); $('#ulPw').value = ''; $('#ulPw').focus(); return; }
  sessionStorage.setItem('sp.unlocked', '1');
  toast('한글 보기가 열렸습니다 · 앱을 닫으면 다시 잠깁니다', 3500);
  $('#sheet').hidden = true;
  opts.mode = m; saveOpts(); rerenderLines();
}
function lineHTML(it, k) {
  const role = P.pack.roles[splitRoles(it.role)[0]] || {};
  const ko = it.ko || it.en;
  let main, sub = '';
  if (opts.mode === 'en') main = fmtLine(it.en);
  else { main = fmtLine(ko); if (opts.mode === 'both') sub = `<div class="en2">${fmtLine(it.en)}</div>`; }
  const peek = opts.mode === 'ko' ? `<button class="peek" data-peek="${k}">EN</button>` : '';
  return `<div class="ln${it.audio ? '' : ' noaudio'}" id="ln${k}" data-k="${k}">
    <div class="who" style="color:${role.color || '#334155'}"><span class="no">${it.n}</span>${esc(it.role)}${role.ko ? ` · ${esc(role.ko)}` : ''}</div>
    <div class="tx">${main}</div>${sub}${peek}</div>`;
}
function rerenderLines() { if (P.id) { const k = P.cur; viewPlay(P.id).then(() => k >= 0 && select(k, { scroll: 'center' })); } }
function isMine(k) { return splitRoles(P.lines[k].role).some((r) => P.mine.has(r)); }
function markMine() { P.lines.forEach((_, k) => $('#ln' + k)?.classList.toggle('mine', isMine(k))); }

function setStatus(t, cls = '') { const s = $('#pstatus'); s.textContent = t; s.className = cls; }
function select(k, { scroll = 'nearest' } = {}) {
  if (P.cur >= 0) $('#ln' + P.cur)?.classList.remove('cur');
  P.cur = k;
  const el = $('#ln' + k);
  if (!el) return;
  el.classList.add('cur');
  if (scroll) el.scrollIntoView({ block: scroll, behavior: scroll === 'center' ? 'auto' : 'smooth' });
  const ln = P.lines[k];
  store.set('pos.' + P.id, ln.n);
  const sel = $('#sceneSel'); if (sel && sel.value != ln.scene) sel.value = ln.scene;
}
function setPlayBtn() { $('#bPlay').textContent = P.playing ? '⏸' : '▶'; }

async function playAudio(file, token) {
  if (P.url) URL.revokeObjectURL(P.url);
  P.url = await audioURL(P.id, file);
  if (token !== P.token) return false;
  if (!P.url) { toast('음성 파일이 없습니다. 대본을 다시 받아 주세요.'); return false; }
  P.audio.src = P.url;
  P.audio.playbackRate = opts.speed;
  await P.audio.play();
  return true;
}
function audioDuration(file) {
  return audioURL(P.id, file).then((u) => new Promise((res) => {
    if (!u) return res(2);
    const a = new Audio(); a.preload = 'metadata'; a.src = u;
    a.onloadedmetadata = () => { res(isFinite(a.duration) ? a.duration : 2); URL.revokeObjectURL(u); };
    a.onerror = () => res(2);
  }));
}

/* k 번째 대사를 처리한다. single=true 면 그 대사만 (눌러서 듣기) */
async function run(k, { single = false } = {}) {
  const token = ++P.token;
  P.audio.pause();
  if (k < 0 || k >= P.lines.length) { P.playing = false; setPlayBtn(); setStatus('끝'); return; }
  select(k);
  const ln = P.lines[k];
  const who = `${ln.n}번 · ${ln.role}`;

  if (!single && P.playing && isMine(k) && opts.myTurn !== 'play') {
    if (opts.myTurn === 'stop') {
      P.playing = false; setPlayBtn();
      setStatus(`내 차례 (${who}) — 말한 뒤 ▶`, 'myturn');
      return;
    }
    const sec = ln.audio ? (await audioDuration(ln.audio)) / opts.speed * 1.3 + 1 : 3;
    if (token !== P.token) return;
    for (let left = Math.ceil(sec); left > 0; left--) {
      setStatus(`내 차례 (${who}) — ${left}초`, 'myturn');
      await sleep(1000); if (token !== P.token) return;
    }
    return advance(k, token);
  }

  if (!ln.audio) { setStatus(`${who} (읽을 영어 없음)`); if (!single && P.playing) { await sleep(600); if (token === P.token) advance(k, token); } return; }
  setStatus(`${who} 재생 중`);
  P.plays = 0;
  P.onEnd = async () => {
    if (token !== P.token) return;
    P.plays++;
    if (P.plays < opts.repeat) { await sleep(500); if (token === P.token) P.audio.play(); return; }
    setStatus(`${who}`);
    if (single && !P.playing) return;
    if (P.playing && opts.cont) { await sleep(opts.gap * 1000); if (token === P.token) advance(k, token); }
    else { P.playing = false; setPlayBtn(); }
  };
  try { await playAudio(ln.audio, token); } catch (e) { P.playing = false; setPlayBtn(); setStatus('재생 실패: ' + e.message); }
}
function advance(k, token) { if (token === P.token && P.playing) run(k + 1); }
P.audio.addEventListener('ended', () => P.onEnd && P.onEnd());

function startPlaying(k) {
  P.playing = true; setPlayBtn(); wake(true);
  run(k);
}
function pause() { P.playing = false; P.token++; P.audio.pause(); setPlayBtn(); setStatus('멈춤'); wake(false); }
function stopPlayer() {
  P.playing = false; P.token++; P.audio.pause(); P.id = null; wake(false);
  document.body.classList.remove('playing-view');
  $('#pbar').hidden = true;
}
async function wake(on) {
  try {
    if (on && !P.wakeLock && navigator.wakeLock) P.wakeLock = await navigator.wakeLock.request('screen');
    if (!on && P.wakeLock) { await P.wakeLock.release(); P.wakeLock = null; }
  } catch { /* 화면 켜 두기를 못 해도 재생은 된다 */ }
}

function openOptions() {
  const roles = Object.entries(P.pack.roles).sort((a, b) => b[1].lines - a[1].lines);
  const seg = (name, list) => `<div class="seg">${list.map(([v, t]) =>
    `<button class="pill${String(opts[name]) === String(v) ? ' on' : ''}" data-opt="${name}" data-v="${v}">${t}</button>`).join('')}</div>`;
  $('#sheet .sheet-body').innerHTML = `<h3>재생 설정</h3>
    <div class="opt"><div>보기</div>${seg('mode', [['ko', '한글'], ['en', '영어'], ['both', '한글+영어']])}</div>
    <div class="opt"><div>연속 재생</div>${seg('cont', [[true, '다음 대사로 이어서'], [false, '한 줄씩']])}</div>
    <div class="opt"><div>한 대사 반복</div>${seg('repeat', [[1, '1번'], [2, '2번'], [3, '3번']])}</div>
    <div class="opt"><div>빠르기</div>${seg('speed', [[0.75, '0.75'], [0.9, '0.9'], [1, '1.0'], [1.15, '1.15']])}</div>
    <div class="opt"><div>대사 사이 쉬는 시간</div>${seg('gap', [[0.2, '짧게'], [0.4, '보통'], [1.2, '길게']])}</div>
    <div class="opt"><div>지문</div>${seg('showAct', [[true, '보이기'], [false, '숨기기']])}</div>
    <div class="opt"><div>영어 보기일 때 지문·장면 이름</div>${seg('actLang', [['ko', '한글'], ['en', '영어']])}</div>
    <div class="opt"><div>내 배역 (노란 칸) — 여러 개 고를 수 있어요</div>
      <div class="roles">${roles.map(([r, v]) => `<button class="pill${P.mine.has(r) ? ' on' : ''}" data-role="${esc(r)}">${esc(r)}${v.ko ? ' ' + esc(v.ko) : ''} <small>${v.lines}</small></button>`).join('')}</div></div>
    <div class="opt"><div>내 차례가 오면</div>${seg('myTurn', [['wait', '말할 시간만큼 기다림'], ['stop', '멈춤'], ['play', '그대로 읽어 줌']])}</div>
    <div class="opt"><div>인쇄·PDF 저장 — 지금 보기 설정 그대로</div>
      <div class="seg"><button class="pill" data-print="scene">지금 장면</button><button class="pill" data-print="all">대본 전체</button></div></div>
    <div class="btns"><button class="btn" id="sheetClose" style="width:100%">닫기</button></div>`;
  $('#sheet').hidden = false;
}

/* 인쇄·PDF 저장: 지금 화면의 보기 설정(대사 언어, 지문 언어·보이기, 내 배역)을 그대로 종이 모양으로 만들어
 * 브라우저 인쇄 창을 연다. 안드로이드 크롬에서는 프린터 대신 'PDF로 저장' 을 고르면 파일이 된다. */
function printScript(range) {
  const pack = P.pack; if (!pack) return;
  const sceneNo = +($('#sceneSel')?.value || 1);
  const scenes = range === 'scene' ? pack.scenes.filter((sc) => sc.no === sceneNo) : pack.scenes;
  const modeTxt = { en: '영어 대사', ko: '한글 대사', both: '한글+영어 대사' }[opts.mode];
  const actTxt = !opts.showAct ? '지문 숨김' : actKo() ? '한글 지문' : '영어 지문';
  const mine = [...P.mine];
  const h = [`<div class="pr-title"><b>${esc(pack.title)}</b> ${range === 'scene' ? `· S${sceneNo}` : '· 전체 대본'}
    <div class="pr-meta">${modeTxt} · ${actTxt}${mine.length ? ` · 내 배역: ${mine.map(esc).join(', ')}` : ''}</div></div>`];
  for (const sc of scenes) {
    h.push(`<div class="pr-sc">S${sc.no} · ${esc(actKo() ? sc.ko || sc.en : sc.en)}${actKo() && sc.ko ? ` <small>${esc(sc.en)}</small>` : ''}</div>`);
    for (const it of sc.items) {
      if (it.t === 'act') { if (opts.showAct) h.push(`<div class="pr-act">${esc(actKo() && it.ko ? it.ko : it.en)}</div>`); continue; }
      if (it.t === 'song') { h.push(`<div class="pr-song">♪ 노래: ${esc(it.en)}</div>`); continue; }
      const role = pack.roles[splitRoles(it.role)[0]] || {};
      const isM = splitRoles(it.role).some((r) => P.mine.has(r));
      const ko = it.ko || it.en;
      const main = opts.mode === 'en' ? fmtLine(it.en) : fmtLine(ko);
      const sub = opts.mode === 'both' ? `<div class="pr-sub">${fmtLine(it.en)}</div>` : '';
      h.push(`<div class="pr-ln${isM ? ' mine' : ''}"><div class="pr-who"><span>${it.n}</span> ${esc(it.role)}${role.ko ? `<small>${esc(role.ko)}</small>` : ''}</div>
        <div class="pr-tx">${main}${sub}</div></div>`);
    }
  }
  let box = $('#print');
  if (!box) { box = document.createElement('div'); box.id = 'print'; document.body.appendChild(box); }
  box.innerHTML = h.join('');
  // 'PDF로 저장' 할 때 파일 이름: <제목>_연습대본_<범위>
  const oldTitle = document.title;
  document.title = `${pack.title.replace(/\s+/g, '_')}_연습대본_${range === 'scene' ? 'S' + sceneNo : '전체'}`;
  $('#sheet').hidden = true;
  const done = () => { document.title = oldTitle; box.innerHTML = ''; window.removeEventListener('afterprint', done); };
  window.addEventListener('afterprint', done);
  setTimeout(() => window.print(), 100);
}

// ------------------------------------------------------------ 이벤트

document.addEventListener('click', async (ev) => {
  const t = ev.target.closest('button, .ln, [data-go]');
  if (!t) return;
  if (t.dataset.go) { location.hash = t.dataset.go; return; }
  if (t.id === 'back') { history.length > 1 ? history.back() : (location.hash = '#/'); return; }
  if (t.dataset.act) return onLibraryAction(t);
  if (t.dataset.peek) { // 한글 보기에서 영어 살짝 보기
    const ln = P.lines[+t.dataset.peek]; const box = t.closest('.ln');
    const ex = box.querySelector('.en2');
    if (ex) ex.remove(); else box.querySelector('.tx').insertAdjacentHTML('afterend', `<div class="en2">${fmtLine(ln.en)}</div>`);
    return;
  }
  if (t.classList.contains('ln')) { // 대사를 누르면 그 대사부터 읽기
    const k = +t.dataset.k;
    if (opts.cont) { P.playing = true; setPlayBtn(); wake(true); run(k, { single: true }); }
    else { P.playing = false; setPlayBtn(); run(k, { single: true }); }
    return;
  }
  switch (t.id) {
    case 'bPlay': return P.playing ? pause() : startPlaying(P.cur >= 0 ? P.cur : 0);
    case 'bPrev': { const k = Math.max(0, P.cur - 1); return P.playing ? run(k) : (select(k), run(k, { single: true })); }
    case 'bNext': { const k = Math.min(P.lines.length - 1, P.cur + 1); return P.playing ? run(k) : (select(k), run(k, { single: true })); }
    case 'bOpts': return openOptions();
    case 'bMode': return setMode({ en: 'ko', ko: 'both', both: 'en' }[opts.mode]);
    case 'ulOk': return tryUnlock(t.dataset.mode);
    case 'sheetClose': $('#sheet').hidden = true; return;
  }
  if (t.dataset.print) return printScript(t.dataset.print);
  if (t.dataset.opt) {
    const name = t.dataset.opt; let v = t.dataset.v;
    v = v === 'true' ? true : v === 'false' ? false : isNaN(+v) ? v : +v;
    if (name === 'mode') return setMode(v);
    opts[name] = v; saveOpts();
    if (name === 'speed') P.audio.playbackRate = v;
    if (name === 'showAct') $('#script')?.classList.toggle('hide-act', !v);
    if (name === 'actLang') { $('#sheet').hidden = true; return rerenderLines(); }
    openOptions();
    return;
  }
  if (t.dataset.role) {
    const r = t.dataset.role;
    P.mine.has(r) ? P.mine.delete(r) : P.mine.add(r);
    store.set('mine.' + P.id, [...P.mine]);
    markMine(); openOptions();
  }
});
$('#sheet').addEventListener('click', (e) => { if (e.target.id === 'sheet') $('#sheet').hidden = true; });
document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && e.target.id === 'ulPw') tryUnlock($('#ulOk').dataset.mode);
});
document.addEventListener('change', (e) => {
  if (e.target.id === 'sceneSel') {
    const no = +e.target.value;
    $('#sc' + no)?.scrollIntoView({ block: 'start' });
    const k = P.lines.findIndex((l) => l.scene >= no);
    if (k >= 0) { const playing = P.playing; if (playing) run(k); else select(k, { scroll: false }); }
  }
});

// ------------------------------------------------------------ 길 찾기

async function route() {
  $('#sheet').hidden = true;
  const h = location.hash || '#/';
  try {
    if (h.startsWith('#/play/')) return await viewPlay(decodeURIComponent(h.slice(7)));
    if (h === '#/library') return await viewLibrary();
    if (h === '#/settings') return viewSettings();
    return await viewHome();
  } catch (e) { toast(e.message, 5000); }
}
window.addEventListener('hashchange', route);
route();

if ('serviceWorker' in navigator && !isLocal) navigator.serviceWorker.register('sw.js').catch(() => {});
