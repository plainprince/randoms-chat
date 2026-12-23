'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const te = new TextEncoder();
  const td = new TextDecoder();
  const POLL_MS = 4000;
  const GLOBAL_POLL_MS = 4000;
  const MAX_PRIVATE = 160; // bytes of UTF-8 text before encryption
  const MAX_GLOBAL = 256;  // bytes of UTF-8 text
  const MAX_NAME = 24;     // bytes of UTF-8 name
  const NAME_KEY = 'rc-name';
  // 1:1 plaintext is JSON {"u":name,"t":text}. AES-GCM adds a 12-byte nonce and a 16-byte tag.
  // The server accepts at most 240 decoded bytes.
  const MAX_PLAIN = 240 - 12 - 16;

  const ui = {
    tabChat: $('tab-chat'), tabGlobal: $('tab-global'),
    panelChat: $('panel-chat'), panelGlobal: $('panel-global'),
    name: $('username'),
    status: $('status'), messages: $('messages'),
    sendForm: $('send-form'), sendInput: $('send-input'),
    findBtn: $('find-btn'), nextBtn: $('next-btn'),
    globalMessages: $('global-messages'), globalForm: $('global-form'), globalInput: $('global-input'),
  };

  const st = {
    mode: 'idle',          // idle | waiting | chat
    r: null, s: null,      // hex strings
    priv: null, pubHex: null,
    peerS: null, key: null,
    recvCtl: null, recvGen: 0,
    waitTimer: 0, waitGen: 0,
    tab: 'chat',
    name: 'Anon',          // display name sent with messages
    gSince: null, gLast: 0, gTimer: 0, gGen: 0,
  };

  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const unhex = (h) => {
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return out;
  };
  const b64 = (b) => {
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  };
  const unb64 = (s) => {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const clip = (text, max) => {
    let b = te.encode(text);
    if (b.length <= max) return text;
    while (te.encode(text).length > max) text = text.slice(0, -1);
    return text;
  };
  const jitter = (ms) => Math.floor(Math.random() * ms);
  const retryMs = (res, fallback) => {
    const h = res.headers.get('retry-after');
    const n = h ? parseInt(h, 10) : NaN;
    return (Number.isFinite(n) && n > 0 ? n * 1000 : fallback) + jitter(1000);
  };

  // ---- Display name ----
  function cleanName(raw) {
    const s = String(raw || '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
    return clip(s, MAX_NAME);
  }
  function savedName() {
    try { return cleanName(localStorage.getItem(NAME_KEY) || ''); } catch (_) { return ''; }
  }
  function saveName(n) {
    try { localStorage.setItem(NAME_KEY, n); } catch (_) {}
  }
  function defaultName() {
    return 'User-' + Math.floor(1000 + Math.random() * 9000);
  }
  // Name to send. If the field is empty, the last good name is used.
  function currentName() {
    const n = cleanName(ui.name.value);
    if (n) {
      st.name = n;
      saveName(n);
      return n;
    }
    ui.name.value = st.name;
    return st.name;
  }

  function addMsg(box, text, cls, who) {
    const el = document.createElement('div');
    el.className = 'msg ' + cls;
    if (who) {
      const w = document.createElement('div');
      w.className = 'who';
      w.textContent = who;
      el.appendChild(w);
    }
    const t = document.createElement('div');
    t.className = 'text';
    t.textContent = text;
    el.appendChild(t);
    box.appendChild(el);
    box.scrollTop = box.scrollHeight;
  }
  const setStatus = (t) => { ui.status.textContent = t; };
  const show = (el, on) => { el.hidden = !on; };

  function post(path, obj) {
    return fetch(path, {
      method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(obj),
    });
  }

  function stopChatTraffic() {
    st.recvGen++;
    if (st.recvCtl) { try { st.recvCtl.abort(); } catch (_) {} st.recvCtl = null; }
    st.waitGen++;
    clearTimeout(st.waitTimer);
    st.waitTimer = 0;
  }

  async function newIdentity() {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
    // Only the public key is exported. The private key never leaves the browser.
    st.priv = pair.privateKey;
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    st.pubHex = hex(pub);
    st.r = hex(rand(16));
    st.s = hex(rand(16));
  }

  async function leave() {
    const r = st.r;
    stopChatTraffic();
    if (r) {
      try { await fetch('/leave', { method: 'POST', cache: 'no-store', keepalive: true,
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ r }) }); } catch (_) {}
    }
  }

  async function startFind() {
    st.mode = 'waiting';
    await leave();
    st.mode = 'waiting';
    st.peerS = null; st.key = null;
    ui.messages.replaceChildren();
    show(ui.sendForm, false);
    show(ui.nextBtn, true);
    setStatus('Waiting for a partner…');
    const gen = ++st.waitGen;
    try { await newIdentity(); } catch (_) { setStatus('Encryption is not available.'); st.mode = 'idle'; return; }
    if (gen !== st.waitGen) return;
    waitPoll(gen);
  }

  async function waitPoll(gen) {
    if (gen !== st.waitGen || st.mode !== 'waiting') return;
    let res;
    try {
      res = await post('/wait', { r: st.r, s: st.s, k: st.pubHex });
    } catch (_) {
      if (gen === st.waitGen) st.waitTimer = setTimeout(() => waitPoll(gen), 2000);
      return;
    }
    if (gen !== st.waitGen) return;
    if (res.status === 200) {
      let body;
      try { body = await res.json(); } catch (_) { st.waitTimer = setTimeout(() => waitPoll(gen), 2000); return; }
      if (gen !== st.waitGen) return;
      enterChat(body).catch(() => { setStatus('Could not start the chat. Press Next.'); });
      return;
    }
    let delay = POLL_MS + jitter(500);
    if (res.status === 503 || res.status === 429) delay = retryMs(res, 5000);
    else if (res.status === 410 || res.status === 400) {
      try { await newIdentity(); } catch (_) {}
      delay = jitter(500);
    }
    if (gen === st.waitGen) st.waitTimer = setTimeout(() => waitPoll(gen), delay);
  }

  async function enterChat(peer) {
    if (!peer || typeof peer.s !== 'string' || typeof peer.k !== 'string') throw new Error('bad peer');
    const peerPub = await crypto.subtle.importKey('raw', unhex(peer.k), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const key = await crypto.subtle.deriveKey({ name: 'ECDH', public: peerPub }, st.priv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    st.peerS = peer.s;
    st.key = key;
    st.mode = 'chat';
    show(ui.sendForm, true);
    show(ui.findBtn, false);
    show(ui.nextBtn, true);
    setStatus('Connected. Messages are end-to-end encrypted.');
    ui.sendInput.focus();
    const gen = ++st.recvGen;
    recvLoop(gen);
  }

  function backToIdle(text) {
    stopChatTraffic();
    st.mode = 'idle';
    st.peerS = null; st.key = null;
    show(ui.sendForm, false);
    show(ui.findBtn, true);
    show(ui.nextBtn, false);
    setStatus(text);
  }

  async function recvLoop(gen) {
    while (gen === st.recvGen && st.mode === 'chat') {
      const ctl = new AbortController();
      st.recvCtl = ctl;
      let res;
      try {
        res = await fetch('/recv', { method: 'POST', cache: 'no-store', signal: ctl.signal,
          headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ r: st.r }) });
      } catch (_) {
        if (gen !== st.recvGen) return;
        await sleep(1500 + jitter(1000));
        continue;
      }
      if (gen !== st.recvGen) return;
      if (res.status === 200) {
        let body;
        try { body = await res.json(); } catch (_) { continue; }
        if (body.left) { backToIdle('Partner left. Press Find partner.'); return; }
        for (const m of body.m || []) await handleIncoming(m, gen);
        continue;
      }
      if (res.status === 204) continue;
      if (res.status === 410) { backToIdle('Partner left. Press Find partner.'); return; }
      if (res.status === 503 || res.status === 429) { await sleep(retryMs(res, 4000)); continue; }
      if (res.status === 400) { backToIdle('The server refused the request. Press Find partner.'); return; }
      await sleep(1000);
    }
  }

  async function handleIncoming(m, gen) {
    if (typeof m !== 'string') return;
    try {
      const raw = unb64(m);
      if (raw.length <= 12 + 16) return;
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, st.key, raw.slice(12));
      if (gen !== st.recvGen) return;
      const decoded = td.decode(pt);
      let who = '';
      let text = decoded;
      try {
        const o = JSON.parse(decoded);
        if (o && typeof o.t === 'string') { who = cleanName(o.u); text = o.t; }
      } catch (_) {}
      addMsg(ui.messages, text, 'them', who);
    } catch (_) {
      addMsg(ui.messages, '[Could not decrypt a message]', 'sys', '');
    }
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function sendChat(ev) {
    ev.preventDefault();
    if (st.mode !== 'chat') return;
    const text = clip(ui.sendInput.value.trim(), MAX_PRIVATE);
    if (!text) return;
    ui.sendInput.value = '';
    const name = currentName();
    try {
      // Envelope: {"u":name,"t":text}. Shorten the text so the JSON fits the server cap.
      let t = text;
      let plain;
      for (;;) {
        plain = te.encode(JSON.stringify({ u: name, t }));
        if (plain.length <= MAX_PLAIN || t.length === 0) break;
        t = t.slice(0, -1);
      }
      const nonce = rand(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, st.key, plain));
      const payload = new Uint8Array(nonce.length + ct.length);
      payload.set(nonce, 0); payload.set(ct, nonce.length);
      const res = await post('/send', { to: st.peerS, m: b64(payload) });
      // The server does not echo a message to its sender, so show it here once.
      if (res.status === 204) { addMsg(ui.messages, t, 'me', name); return; }
      if (res.status === 410) { backToIdle('Partner left. Press Find partner.'); return; }
      addMsg(ui.messages, '[Message not sent]', 'sys', '');
    } catch (_) {
      addMsg(ui.messages, '[Message not sent]', 'sys', '');
    }
  }

  // ---- Global chat: stateless polling with a client-side cursor ----
  function stopGlobal() {
    st.gGen++;
    clearTimeout(st.gTimer);
    st.gTimer = 0;
  }

  function startGlobal() {
    stopGlobal();
    if (st.tab !== 'global' || document.hidden) return;
    globalPoll(st.gGen);
  }

  async function globalPoll(gen) {
    if (gen !== st.gGen || st.tab !== 'global' || document.hidden) return;
    let delay = GLOBAL_POLL_MS + jitter(500);
    try {
      const url = st.gSince === null ? '/global' : '/global?since=' + encodeURIComponent(st.gSince);
      const res = await fetch(url, { cache: 'no-store' });
      if (gen !== st.gGen) return;
      if (res.status === 200) {
        const body = await res.json();
        if (gen !== st.gGen) return;
        const msgs = Array.isArray(body.m) ? body.m : [];
        for (const it of msgs) {
          if (!Array.isArray(it) || typeof it[0] !== 'number') continue;
          const seq = it[0];
          if (seq <= st.gLast) continue; // never show a message twice
          st.gLast = seq;
          const who = typeof it[1] === 'string' ? it[1] : '';
          const text = typeof it[2] === 'string' ? it[2] : '';
          if (!text) continue;
          addMsg(ui.globalMessages, text, who && who === st.name ? 'me' : 'them', who);
        }
        if (typeof body.h === 'number') {
          const lastSeq = msgs.length > 0 && Array.isArray(msgs[msgs.length - 1]) ? msgs[msgs.length - 1][0] : null;
          if (typeof lastSeq === 'number' && lastSeq < body.h) {
            // More messages than one response could carry: fetch the rest right away.
            st.gSince = lastSeq;
            delay = 50;
          } else {
            st.gSince = body.h;
          }
        }
      } else if (res.status === 503 || res.status === 429) {
        delay = retryMs(res, 5000);
      } else {
        delay = 3000;
      }
    } catch (_) {
      delay = 3000;
    }
    if (gen === st.gGen) st.gTimer = setTimeout(() => globalPoll(gen), delay);
  }

  async function sendGlobal(ev) {
    ev.preventDefault();
    const text = clip(ui.globalInput.value.trim(), MAX_GLOBAL);
    if (!text) return;
    ui.globalInput.value = '';
    const name = currentName();
    try {
      const res = await post('/global', { u: name, m: text });
      if (res.status === 204) {
        // Our message comes back from the server on the next poll, once.
        if (st.tab === 'global' && !document.hidden) { stopGlobal(); globalPoll(st.gGen); }
      } else if (res.status === 429) {
        addMsg(ui.globalMessages, '[Slow down a little]', 'sys', '');
      }
    } catch (_) {
      addMsg(ui.globalMessages, '[Message not sent]', 'sys', '');
    }
  }

  // ---- Tabs and wiring ----
  function setTab(tab) {
    st.tab = tab;
    ui.tabChat.classList.toggle('active', tab === 'chat');
    ui.tabGlobal.classList.toggle('active', tab === 'global');
    show(ui.panelChat, tab === 'chat');
    show(ui.panelGlobal, tab === 'global');
    if (tab === 'global') startGlobal(); else stopGlobal();
  }

  st.name = savedName() || defaultName();
  ui.name.value = st.name;
  saveName(st.name);
  ui.name.addEventListener('input', () => {
    const n = cleanName(ui.name.value);
    if (n) { st.name = n; saveName(n); }
  });
  ui.tabChat.addEventListener('click', () => setTab('chat'));
  ui.tabGlobal.addEventListener('click', () => setTab('global'));
  ui.findBtn.addEventListener('click', () => { startFind(); });
  ui.nextBtn.addEventListener('click', () => { startFind(); });
  ui.sendForm.addEventListener('submit', sendChat);
  ui.globalForm.addEventListener('submit', sendGlobal);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { stopGlobal(); }
    else if (st.tab === 'global') { startGlobal(); }
  });
  window.addEventListener('pagehide', () => { stopChatTraffic(); stopGlobal(); });

  if (!window.crypto || !crypto.subtle) {
    setStatus('Encryption is not available in this browser context. Use https or localhost.');
    ui.findBtn.disabled = true;
    return;
  }
  setTab('chat');
})();
