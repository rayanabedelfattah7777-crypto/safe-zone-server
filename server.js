const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const OWNER_CODE = process.env.OWNER_CODE || '';
const DATA_DIR = process.env.DATA_DIR || __dirname;
const F = path.join(DATA_DIR, 'data.json');

// إعدادات قاعدة البيانات السحابية الاختيارية (Upstash Redis REST API)
// في حال إضافتها في Render، لن تضيع البيانات أبداً عند إعادة تشغيل السيرفر المجاني
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL || '';
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';

fs.mkdirSync(DATA_DIR, { recursive: true });

const ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
if (process.env.TURN_URL) {
  ICE.push({
    urls: process.env.TURN_URL,
    username: process.env.TURN_USER,
    credential: process.env.TURN_PASS
  });
}

let DB = { users: {}, vault: {}, priv: {}, invites: {}, msgs: [] };

async function loadDB() {
  if (REDIS_URL && REDIS_TOKEN) {
    try {
      const res = await fetch(`${REDIS_URL}/get/safezone_db`, {
        headers: { Authorization: `Bearer ${REDIS_TOKEN}` }
      });
      const data = await res.json();
      if (data && data.result) {
        Object.assign(DB, JSON.parse(data.result));
        console.log('Loaded DB from Upstash Redis');
        return;
      }
    } catch (e) {
      console.error('Redis load fallback to local file:', e.message);
    }
  }
  try {
    Object.assign(DB, JSON.parse(fs.readFileSync(F, 'utf8')));
    console.log('Loaded DB from local data.json');
  } catch (e) {}
}

let st;
const save = () => {
  clearTimeout(st);
  st = setTimeout(async () => {
    const raw = JSON.stringify(DB);
    fs.writeFile(F, raw, () => {});
    if (REDIS_URL && REDIS_TOKEN) {
      try {
        await fetch(`${REDIS_URL}/set/safezone_db`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${REDIS_TOKEN}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(raw)
        });
      } catch (e) {
        console.error('Redis save error:', e.message);
      }
    }
  }, 500);
};

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const rid = n => crypto.randomBytes(n).toString('hex');
const scr = (a, s) => crypto.scryptSync(a, s, 32).toString('hex');
const eq = (a, b) => {
  a = Buffer.from(String(a));
  b = Buffer.from(String(b));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const byU = u => Object.keys(DB.users).find(k => DB.users[k].u === u);
const pubI = k => {
  const x = DB.users[k];
  return x && { uid: k, u: x.u, n: x.n, pk: x.pk, pv: x.pv };
};

const conns = new Map();
const rooms = {};
const loginLimits = new Map();

const push = (uid, o) => (conns.get(uid) || []).forEach(w => w.send(JSON.stringify(o)));
const isJ = (x, n) => x && typeof x === 'object' && JSON.stringify(x).length < n;

const addPhoto = (k, p) => {
  if (typeof p !== 'string' || !p.startsWith('data:image/jpeg;base64,') || p.length > 50000 || !DB.priv[k]) return;
  const sec = DB.priv[k].sec;
  sec['p' + Date.now()] = p;
  Object.keys(sec).filter(x => x[0] === 'p').sort().slice(0, -20).forEach(x => delete sec[x]);
  save();
};

const H = {
  salt: (c, d) => {
    const k = byU(String(d.u));
    return {
      salt: k
        ? DB.users[k].salt
        : Buffer.from(sha(String(d.u) + OWNER_CODE + 'x').slice(0, 32), 'hex').toString('base64')
    };
  },

  reg: (c, d) => {
    const u = String(d.u || '').toLowerCase();
    const n = String(d.n || '').trim().slice(0, 40);
    if (!/^[a-z0-9_.+-]{3,24}$/.test(u) || !n) throw 'ID أو الاسم غير صالح';
    if (byU(u)) throw 'الـ ID ده محجوز';
    if (!/^[0-9a-f]{64}$/.test(d.auth) || typeof d.salt !== 'string' || d.salt.length > 40 || !isJ(d.pk, 800) || !isJ(d.pv, 800) || !isJ(d.vault, 6000)) {
      throw 'بيانات ناقصة';
    }

    const noOwner = !Object.values(DB.users).some(x => x.owner);
    let owner = false;
    let approved = false;

    if (noOwner) {
      if (!OWNER_CODE || !eq(String(d.code || '').trim(), OWNER_CODE)) throw 'كود المالك غلط';
      owner = true;
      approved = true;
    } else {
      const rawCode = String(d.code || '').trim().toUpperCase();
      if (rawCode) {
        const h = sha(rawCode);
        if (!DB.invites[h]) throw 'كود الدعوة غلط أو اتستخدم قبل كده';
        delete DB.invites[h];
        approved = true;
      } else {
        // تسجيل طلب جديد ينتظر موافقة المالك
        approved = false;
      }
    }

    const k = rid(8);
    const as = rid(8);
    DB.users[k] = {
      u,
      n,
      pk: d.pk,
      pv: d.pv,
      salt: d.salt,
      as,
      ah: scr(d.auth, as),
      owner,
      approved,
      createdAt: Date.now()
    };
    DB.vault[k] = d.vault;
    DB.priv[k] = { ct: {}, ops: {}, sec: { bad: 0 } };
    save();

    if (!approved) {
      // إشعار المالك فوراً لو متصل
      const ownerId = Object.keys(DB.users).find(id => DB.users[id].owner);
      if (ownerId) push(ownerId, { push: 'pending_user', uid: k, u, n });
      return { ok: 1, pending: 1, msg: 'تم إنشاء الحساب وهو الآن في انتظار موافقة المالك' };
    }
    return { ok: 1 };
  },

  login: (c, d) => {
    const uname = String(d.u || '').toLowerCase();
    const k = byU(uname);
    const x = DB.users[k];
    const ip = String(c.ip || 'unknown');
    const key = ip + '|' + uname;
    const now = Date.now();
    const lim = loginLimits.get(key) || { count: 0, until: 0 };

    if (lim.until > now) throw 'محاولات دخول كثيرة. استنى دقيقة وجرب تاني';
    if (!x || !eq(scr(String(d.auth), x.as), x.ah)) {
      lim.count++;
      if (lim.count >= 6) {
        lim.until = now + 60000;
        lim.count = 0;
      }
      loginLimits.set(key, lim);
      if (k) {
        c.lastBad = k;
        c.lastBadAt = now;
        DB.priv[k].sec.bad = (DB.priv[k].sec.bad || 0) + 1;
        save();
      }
      throw 'bad';
    }

    if (!x.owner && x.approved === false) {
      throw 'حسابك ما زال في انتظار موافقة المالك';
    }

    loginLimits.delete(key);
    c.lastBad = null;
    c.lastBadAt = 0;
    c.uid = k;
    c.fails = 0;
    if (!conns.has(k)) conns.set(k, new Set());
    conns.get(k).add(c.ws);

    return {
      uid: k,
      me: pubI(k),
      owner: !!x.owner,
      vault: DB.vault[k],
      priv: DB.priv[k],
      ice: ICE
    };
  },

  // أوامر إدارة الحسابات للمالك فقط
  users_list: c => {
    if (!DB.users[c.uid].owner) throw 'للمالك فقط';
    return Object.entries(DB.users).map(([uid, x]) => ({
      uid,
      u: x.u,
      n: x.n,
      owner: !!x.owner,
      approved: x.approved !== false,
      createdAt: x.createdAt || 0
    }));
  },

  approve_user: (c, d) => {
    if (!DB.users[c.uid].owner) throw 'للمالك فقط';
    const target = DB.users[String(d.uid)];
    if (!target) throw 'المستخدم غير موجود';
    target.approved = !!d.approved;
    if (!target.approved && conns.has(String(d.uid))) {
      conns.get(String(d.uid)).forEach(w => w.close());
      conns.delete(String(d.uid));
    }
    save();
    return { ok: 1 };
  },

  bad: (c, d) => {
    const s = DB.priv[c.uid].sec;
    s.bad = (s.bad || 0) + 1;
    if (d.photo) addPhoto(c.uid, d.photo);
    save();
    return { ok: 1 };
  },

  badphoto: (c, d) => {
    const k = c.lastBad;
    const valid = !!k && Date.now() - (c.lastBadAt || 0) < 30000;
    c.lastBad = null;
    c.lastBadAt = 0;
    if (valid && d.photo) addPhoto(k, d.photo);
    return { ok: 1 };
  },

  priv: (c, d) => {
    if (!['ct', 'ops'].includes(d.k) || !isJ(d.v, 100000)) throw 'bad';
    DB.priv[c.uid][d.k] = d.v;
    save();
    return { ok: 1 };
  },

  find: (c, d) => {
    const k = byU(String(d.u).toLowerCase());
    if (!k || DB.users[k].approved === false) throw 'مفيش حساب بالـ ID ده';
    return pubI(k);
  },

  acc: (c, d) => {
    const i = pubI(String(d.uid));
    if (!i) throw 'not found';
    return i;
  },

  hist: (c, d) => {
    const s = String(d.c);
    if (!s.split('_').includes(c.uid)) throw 'no';
    return DB.msgs.filter(m => m.c === s).slice(-300);
  },

  send: (c, d) => {
    const m = d.m || {};
    const s = String(m.c);
    const ps = s.split('_');
    if (ps.length !== 2 || !ps.includes(c.uid) || !DB.users[ps[0]] || !DB.users[ps[1]]) throw 'no';
    if (!['t', 'a'].includes(m.k) || typeof m.r !== 'string' || typeof m.s !== 'string' || m.r.length + m.s.length > 600000) {
      throw 'bad';
    }
    const o = { id: rid(8), c: s, f: c.uid, ts: Date.now(), k: m.k, l: m.l ? 1 : 0, r: m.r, s: m.s };
    if (m.mt) o.mt = String(m.mt).slice(0, 60);
    DB.msgs.push(o);
    save();
    ps.forEach(p => push(p, { push: 'msg', m: o }));
    return { ok: 1 };
  },

  invite: c => {
    if (!DB.users[c.uid].owner) throw 'للمالك فقط';
    const code = [...crypto.randomBytes(8)].map(x => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[x % 32]).join('');
    DB.invites[sha(code)] = Date.now();
    save();
    return { code };
  },

  ring: (c, d) => {
    push(String(d.to), { push: 'ring', from: c.uid, n: DB.users[c.uid].n, rn: String(d.rn), v: !!d.v });
    return { ok: 1 };
  },

  join: (c, d) => {
    const rn = String(d.rn);
    if (!/^[a-z0-9][a-z0-9_.-]{0,47}$/.test(rn)) throw 'bad';
    (rooms[rn] = rooms[rn] || new Set()).add(c.ws);
    c.rooms.add(rn);
    return { ok: 1 };
  },

  leave: (c, d) => {
    const rn = String(d.rn);
    rooms[rn] && rooms[rn].delete(c.ws);
    c.rooms.delete(rn);
    return { ok: 1 };
  },

  sig: (c, d) => {
    const rn = String(d.rn);
    if (!c.rooms.has(rn) || !isJ(d.d, 60000)) throw 'bad';
    rooms[rn].forEach(w => w !== c.ws && w.send(JSON.stringify({ push: 'sig', rn, by: c.uid, d: d.d })));
    return { ok: 1 };
  }
};

const FREE = new Set(['salt', 'reg', 'login', 'badphoto']);
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.svg': 'image/svg+xml'
};

const srv = http.createServer((q, r) => {
  if (q.url === '/health') {
    r.writeHead(200, { 'content-type': 'text/plain' });
    return r.end('ok');
  }
  const pathname = decodeURIComponent((q.url || '/').split('?')[0]);
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const root = path.resolve(__dirname, 'public');
  const file = path.resolve(root, rel);

  if (!file.startsWith(root + path.sep)) {
    r.writeHead(403);
    return r.end('Forbidden');
  }

  fs.readFile(file, (e, b) => {
    const ok = !e;
    r.writeHead(ok ? 200 : (e.code === 'ENOENT' ? 404 : 500), {
      'content-type': MIME[path.extname(file)] || 'application/octet-stream',
      'cache-control': rel === 'index.html' ? 'no-store' : 'public, max-age=3600',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(self), microphone=(self)'
    });
    r.end(ok ? b : 'Not found');
  });
});

const wss = new WebSocketServer({ server: srv, maxPayload: 2 << 20 });

wss.on('connection', (ws, req) => {
  const c = {
    ws,
    rooms: new Set(),
    fails: 0,
    ip: (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim()
  };
  ws.alive = true;
  ws.on('pong', () => (ws.alive = true));

  ws.on('message', async raw => {
    let m;
    try {
      m = JSON.parse(raw);
    } catch (e) {
      return;
    }
    const f = H[m.op];
    const rep = o => ws.readyState === 1 && ws.send(JSON.stringify({ id: m.id, ...o }));
    if (!f) return rep({ err: 'unknown' });
    if (!FREE.has(m.op) && !c.uid) return rep({ err: 'login' });
    try {
      rep({ data: await f(c, m) });
    } catch (e) {
      rep({ err: String((e && e.message) || e) });
    }
  });

  ws.on('close', () => {
    if (c.uid && conns.get(c.uid)) conns.get(c.uid).delete(ws);
    c.rooms.forEach(rn => rooms[rn] && rooms[rn].delete(ws));
  });
});

setInterval(() => {
  wss.clients.forEach(w => {
    if (!w.alive) return w.terminate();
    w.alive = false;
    w.ping();
  });
}, 30000);

loadDB().then(() => {
  srv.listen(PORT, () => console.log('SAFE ZONE running on port ' + PORT));
});