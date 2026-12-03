const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const webpush = require('web-push');

const PORT = process.env.PORT || 3000;
const OWNER_CODE = process.env.OWNER_CODE || '';
const DATA_DIR = process.env.DATA_DIR || __dirname;
const F = path.join(DATA_DIR, 'data.json');

const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL || '';
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';

const MAIL_WEBHOOK_URL = process.env.MAIL_WEBHOOK_URL || '';
const MAIL_FROM = process.env.MAIL_FROM || 'no-reply@safezone.local';

const VAPID_PUBLIC = process.env.VAPID_PUBLIC_KEY || '';
const VAPID_PRIVATE = process.env.VAPID_PRIVATE_KEY || '';
const VAPID_SUBJECT = process.env.VAPID_SUBJECT || 'mailto:admin@safezone.local';

const pushReady = !!(VAPID_PUBLIC && VAPID_PRIVATE);
if (pushReady) {
  webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC, VAPID_PRIVATE);
}

fs.mkdirSync(DATA_DIR, { recursive: true });

const ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
if (process.env.TURN_URL) {
  ICE.push({
    urls: process.env.TURN_URL,
    username: process.env.TURN_USER,
    credential: process.env.TURN_PASS
  });
}

let DB = {
  users: {},
  vault: {},
  priv: {},
  invites: {},
  groups: {},
  msgs: [],
  complaints: [],
  otps: {},
  sessions: {},
  pushSubs: {},
  livePatches: {
    global: [],
    ownerTest: [],
    drafts: []
  }
};

async function loadDB() {
  if (REDIS_URL && REDIS_TOKEN) {
    try {
      const res = await fetch(`${REDIS_URL}/get/safezone_db`, {
        headers: { Authorization: `Bearer ${REDIS_TOKEN}` }
      });
      const data = await res.json();
      if (data && data.result) {
        const parsed = typeof data.result === 'string' ? JSON.parse(data.result) : data.result;
        Object.assign(DB, parsed);
        DB.otps = DB.otps || {};
        DB.sessions = DB.sessions || {};
        DB.pushSubs = DB.pushSubs || {};
        DB.groups = DB.groups || {};
        DB.msgs = Array.isArray(DB.msgs) ? DB.msgs : [];
        DB.complaints = Array.isArray(DB.complaints) ? DB.complaints : [];
        DB.livePatches = DB.livePatches || { global: [], ownerTest: [], drafts: [] };
        console.log('Loaded DB from Upstash Redis');
        return;
      }
    } catch (e) {
      console.error('Redis load fallback to local file:', e.message);
    }
  }
  try {
    Object.assign(DB, JSON.parse(fs.readFileSync(F, 'utf8')));
    DB.otps = DB.otps || {};
    DB.sessions = DB.sessions || {};
    DB.pushSubs = DB.pushSubs || {};
    DB.groups = DB.groups || {};
    DB.msgs = Array.isArray(DB.msgs) ? DB.msgs : [];
    DB.complaints = Array.isArray(DB.complaints) ? DB.complaints : [];
    DB.livePatches = DB.livePatches || { global: [], ownerTest: [], drafts: [] };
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
  }, 400);
};

const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const rid = n => crypto.randomBytes(n).toString('hex');
const scr = (a, s) => crypto.scryptSync(String(a), String(s), 32).toString('hex');
const eq = (a, b) => {
  a = Buffer.from(String(a));
  b = Buffer.from(String(b));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const byU = u => Object.keys(DB.users).find(k => DB.users[k].u === u);
const byEmail = em => Object.keys(DB.users).find(k => (DB.users[k].email || '').toLowerCase() === String(em).toLowerCase());
const byPhone = ph => Object.keys(DB.users).find(k => (DB.users[k].phone || '') === String(ph));

const isOnline = uid => {
  const set = conns.get(uid);
  if (!set || !set.size) return false;
  for (const w of set) {
    if (w && w.readyState === 1) return true;
  }
  return false;
};

const pubI = k => {
  const x = DB.users[k];
  if (!x) return null;
  const isPlatinumHidden = !!(x.owner && x.platinumMode && x.hideName);
  return {
    uid: k,
    u: x.u,
    n: isPlatinumHidden ? '' : x.n,
    hiddenName: isPlatinumHidden,
    platinum: !!(x.owner && x.platinumMode),
    online: isOnline(k),
    pk: x.pk,
    pv: x.pv
  };
};

const conns = new Map();
const rooms = {};
const loginLimits = new Map();

const push = (uid, o) => {
  const set = conns.get(uid);
  if (!set) return;
  const payload = JSON.stringify(o);
  set.forEach(w => {
    if (w.readyState === 1) w.send(payload);
  });
};

const broadcastAll = o => {
  const payload = JSON.stringify(o);
  conns.forEach(set => {
    set.forEach(w => {
      if (w.readyState === 1) w.send(payload);
    });
  });
};

function notifyPresence(targetUid, online) {
  broadcastAll({ push: 'presence', uid: targetUid, online: !!online });
}

function notifyConvParticipants(convId, payloadObj, excludeUid = null) {
  if (String(convId).startsWith('g_')) {
    const grp = DB.groups[convId];
    if (grp && Array.isArray(grp.members)) {
      grp.members.forEach(mUid => {
        if (mUid !== excludeUid) push(mUid, payloadObj);
      });
    }
    return;
  }
  const ps = String(convId).split('_');
  ps.forEach(p => {
    if (p !== excludeUid) push(p, payloadObj);
  });
}

async function sendWebPush(uid, title, body) {
  if (!pushReady) return;
  const subs = DB.pushSubs[uid] || [];
  if (!subs.length) return;
  const payload = JSON.stringify({ title, body });
  const keep = [];
  for (const sub of subs) {
    try {
      await webpush.sendNotification(sub, payload);
      keep.push(sub);
    } catch (e) {
      if (e.statusCode !== 404 && e.statusCode !== 410) keep.push(sub);
    }
  }
  DB.pushSubs[uid] = keep.slice(-8);
  save();
}

function alertOwnersIntrusion(targetUid, reasonText, photo = '') {
  const targetUser = DB.users[targetUid];
  const targetLabel = targetUser ? `${targetUser.n} (@${targetUser.u})` : targetUid;
  Object.entries(DB.users).forEach(([ownerId, uObj]) => {
    if (!uObj || !uObj.owner) return;
    push(ownerId, {
      push: 'security_alert',
      targetUid,
      targetLabel,
      reason: reasonText,
      photo: photo || '',
      ts: Date.now()
    });
    sendWebPush(ownerId, '🚨 تنبيه أمني — محاولة دخول خاطئة', `${reasonText} على ${targetLabel}`).catch(() => {});
  });
}

const isJ = (x, n) => x && typeof x === 'object' && JSON.stringify(x).length < n;

const addPhoto = (k, p) => {
  if (typeof p !== 'string' || !p.startsWith('data:image/jpeg;base64,') || p.length > 80000 || !DB.priv[k]) return false;
  DB.priv[k].sec = DB.priv[k].sec || { bad: 0 };
  const sec = DB.priv[k].sec;
  sec['p' + Date.now()] = p;
  Object.keys(sec).filter(x => x[0] === 'p').sort().slice(0, -25).forEach(x => delete sec[x]);
  save();
  return true;
};

const genOtp = () => String(crypto.randomInt(100000, 999999));

async function sendOtpEmail(email, code, purpose) {
  if (MAIL_WEBHOOK_URL) {
    try {
      const resp = await fetch(MAIL_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          from: MAIL_FROM,
          to: email,
          subject: purpose === 'reset' ? 'SAFE ZONE - رمز استعادة كلمة السر' : 'SAFE ZONE - رمز التحقق من الحساب',
          text: `رمز التحقق الخاص بك في SAFE ZONE هو: ${code} (صالح لمدة 10 دقائق).`
        })
      });
      if (resp.ok) return { sent: true, delivery: 'mail' };
    } catch (e) {
      console.error('Mail webhook error:', e.message);
    }
  }
  console.log(`[SAFE ZONE OTP] email=${email} purpose=${purpose} code=${code}`);
  return { sent: false, delivery: 'console_fallback' };
}

function getPatchesForUser(isOwner) {
  return {
    global: DB.livePatches.global || [],
    ownerTest: isOwner ? (DB.livePatches.ownerTest || []) : [],
    drafts: isOwner ? (DB.livePatches.drafts || []) : []
  };
}

function getUserGroups(uid) {
  return Object.values(DB.groups || {}).filter(g => Array.isArray(g.members) && g.members.includes(uid));
}

function attachSession(c, k, deviceInfo = '') {
  const wasOnline = isOnline(k);
  c.uid = k;
  c.fails = 0;
  if (!conns.has(k)) conns.set(k, new Set());
  conns.get(k).add(c.ws);

  const token = rid(24);
  DB.sessions[token] = {
    uid: k,
    createdAt: Date.now(),
    lastSeen: Date.now(),
    device: String(deviceInfo || c.ua || 'جهاز غير معروف').slice(0, 140),
    ip: String(c.ip || '').slice(0, 64)
  };
  DB.users[k].lastSeen = Date.now();
  DB.users[k].lastDevice = DB.sessions[token].device;
  save();
  if (!wasOnline) notifyPresence(k, true);
  return token;
}

const H = {
  salt: (c, d) => {
    const k = byU(String(d.u || '').toLowerCase());
    return {
      salt: k
        ? DB.users[k].salt
        : Buffer.from(sha(String(d.u || '') + OWNER_CODE + 'x').slice(0, 32), 'hex').toString('base64')
    };
  },

  push_info: () => ({
    enabled: pushReady,
    publicKey: pushReady ? VAPID_PUBLIC : ''
  }),

  push_sub: (c, d) => {
    const sub = d.subscription;
    if (!sub || typeof sub.endpoint !== 'string' || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
      throw 'بيانات اشتراك الإشعارات غير صالحة';
    }
    DB.pushSubs[c.uid] = DB.pushSubs[c.uid] || [];
    const exists = DB.pushSubs[c.uid].some(x => x.endpoint === sub.endpoint);
    if (!exists) {
      DB.pushSubs[c.uid].push(sub);
      DB.pushSubs[c.uid] = DB.pushSubs[c.uid].slice(-8);
      save();
    }
    return { ok: 1 };
  },

  submit_complaint: (c, d) => {
    const message = String(d.message || '').trim().slice(0, 1500);
    const contactHandle = String(d.contact || '').trim().slice(0, 120);
    if (!message || message.length < 4) throw 'اكتب تفاصيل الشكوى أو المشكلة أولاً';

    const sender = DB.users[c.uid] || {};
    const entry = {
      id: 'cmp_' + rid(6),
      fromUid: c.uid,
      fromName: sender.n || 'مستخدم',
      fromUser: sender.u || '',
      contact: contactHandle || sender.email || sender.phone || '',
      message,
      ts: Date.now()
    };
    DB.complaints = DB.complaints || [];
    DB.complaints.push(entry);
    if (DB.complaints.length > 500) DB.complaints = DB.complaints.slice(-500);
    save();

    Object.entries(DB.users).forEach(([ownerId, uObj]) => {
      if (!uObj || !uObj.owner) return;
      push(ownerId, {
        push: 'complaint_received',
        complaint: entry
      });
      sendWebPush(ownerId, '📩 شكوى / بلاغ جديد من مستخدم', `${entry.fromName}: ${message.slice(0, 80)}`).catch(() => {});
    });

    return { ok: 1, id: entry.id };
  },

  get_complaints: c => {
    const me = DB.users[c.uid];
    if (!me || !me.owner) throw 'للمالك فقط';
    return (DB.complaints || []).slice().reverse().slice(0, 100);
  },

  request_otp: async (c, d) => {
    const email = String(d.email || '').trim().toLowerCase();
    const purpose = d.purpose === 'reset' ? 'reset' : 'register';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw 'أدخل بريدًا إلكترونيًا صحيحًا';

    if (purpose === 'reset') {
      const uid = byEmail(email);
      if (!uid) throw 'لا يوجد حساب مسجل بهذا البريد الإلكتروني';
    }

    const code = genOtp();
    const key = `${purpose}:${email}`;
    DB.otps[key] = {
      codeHash: sha(code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      tries: 0
    };
    save();

    const mailRes = await sendOtpEmail(email, code, purpose);
    return {
      ok: 1,
      delivery: mailRes.delivery,
      hint: mailRes.sent
        ? 'تم إرسال رمز التحقق إلى بريدك الإلكتروني'
        : 'تم توليد الرمز (اضبط MAIL_WEBHOOK_URL لإرسال الرسائل تلقائيًا إلى البريد)'
    };
  },

  reg: (c, d) => {
    const u = String(d.u || '').trim().toLowerCase();
    const n = String(d.n || '').trim().slice(0, 40);
    const email = String(d.email || '').trim().toLowerCase();
    const phone = String(d.phone || '').trim().replace(/\s+/g, '');
    const facebook = String(d.facebook || '').trim().slice(0, 140);
    const otp = String(d.otp || '').trim();

    if (!/^[a-z0-9_.+-]{3,24}$/.test(u) || !n) throw 'ID أو الاسم غير صالح';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw 'البريد الإلكتروني مطلوب وغير صالح';
    if (!/^\+?[0-9]{7,16}$/.test(phone)) throw 'رقم الهاتف مطلوب وغير صالح';
    if (!facebook || facebook.length < 3) throw 'ربط حساب فيسبوك مطلوب';
    if (!/^[0-9]{6}$/.test(otp)) throw 'رمز التحقق المكون من 6 أرقام مطلوب';

    if (byU(u)) throw 'الـ ID ده محجوز بالفعل';
    if (byEmail(email)) throw 'البريد الإلكتروني مسجل من قبل';
    if (byPhone(phone)) throw 'رقم الهاتف مسجل من قبل';

    const otpKey = `register:${email}`;
    const recOtp = DB.otps[otpKey];
    if (!recOtp || Date.now() > recOtp.expiresAt) throw 'رمز التحقق منتهي أو غير موجود، اطلب رمزًا جديدًا';
    if (recOtp.tries >= 5) {
      delete DB.otps[otpKey];
      save();
      throw 'تم تجاوز عدد محاولات التحقق';
    }
    if (!eq(sha(otp), recOtp.codeHash)) {
      recOtp.tries++;
      save();
      throw 'رمز التحقق غير صحيح';
    }
    delete DB.otps[otpKey];

    if (!/^[0-9a-f]{64}$/.test(d.auth) || typeof d.salt !== 'string' || d.salt.length > 40 || !isJ(d.pk, 900) || !isJ(d.pv, 900) || !isJ(d.vault, 7000)) {
      throw 'بيانات التشفير غير مكتملة';
    }

    const noOwner = !Object.values(DB.users).some(x => x.owner);
    let owner = false;
    if (noOwner && OWNER_CODE && d.ownerCode && eq(String(d.ownerCode).trim(), OWNER_CODE)) {
      owner = true;
    }

    const k = rid(8);
    const as = rid(8);
    DB.users[k] = {
      u,
      n,
      email,
      phone,
      facebook,
      verified: true,
      banned: false,
      pk: d.pk,
      pv: d.pv,
      salt: d.salt,
      as,
      ah: scr(d.auth, as),
      owner,
      platinumMode: false,
      hideName: false,
      createdAt: Date.now(),
      lastSeen: Date.now(),
      lastDevice: String(d.device || c.ua || '').slice(0, 140)
    };
    DB.vault[k] = d.vault;
    DB.priv[k] = {
      ct: {},
      ops: {},
      sec: { bad: 0 },
      ai: {
        name: 'خديجة',
        gender: 'female',
        customPersonas: [],
        memories: [],
        tasks: [],
        prefs: { warmth: 0, strictness: 0, lang: 'ar' }
      }
    };
    save();

    const sessionToken = attachSession(c, k, d.device);
    return {
      ok: 1,
      sessionToken,
      uid: k,
      me: pubI(k),
      owner: !!owner,
      platinum: false,
      hideName: false,
      vault: DB.vault[k],
      priv: DB.priv[k],
      groups: getUserGroups(k),
      patches: getPatchesForUser(!!owner),
      ice: ICE
    };
  },

  reset_password: (c, d) => {
    const email = String(d.email || '').trim().toLowerCase();
    const otp = String(d.otp || '').trim();
    const uid = byEmail(email);
    if (!uid) throw 'الحساب غير موجود';

    const otpKey = `reset:${email}`;
    const recOtp = DB.otps[otpKey];
    if (!recOtp || Date.now() > recOtp.expiresAt) throw 'رمز الاستعادة منتهي أو غير موجود';
    if (!eq(sha(otp), recOtp.codeHash)) {
      recOtp.tries = (recOtp.tries || 0) + 1;
      save();
      throw 'رمز التحقق غير صحيح';
    }
    delete DB.otps[otpKey];

    if (!/^[0-9a-f]{64}$/.test(d.auth) || typeof d.salt !== 'string' || !isJ(d.vault, 7000)) {
      throw 'بيانات كلمة السر الجديدة غير صالحة';
    }

    const user = DB.users[uid];
    const as = rid(8);
    user.salt = d.salt;
    user.as = as;
    user.ah = scr(d.auth, as);
    DB.vault[uid] = d.vault;
    save();

    return { ok: 1 };
  },

  login: (c, d) => {
    const uname = String(d.u || '').trim().toLowerCase();
    const k = byU(uname) || byEmail(uname) || byPhone(uname);
    const x = DB.users[k];
    const ip = String(c.ip || 'unknown');
    const key = ip + '|' + uname;
    const now = Date.now();
    const lim = loginLimits.get(key) || { count: 0, until: 0 };

    if (lim.until > now) throw 'محاولات دخول كثيرة. انتظر دقيقة ثم حاول مجددًا';

    if (x && x.banned) {
      throw 'هذا الحساب محظور من قِبل الإدارة';
    }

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
        DB.priv[k].sec = DB.priv[k].sec || { bad: 0 };
        DB.priv[k].sec.bad = (DB.priv[k].sec.bad || 0) + 1;
        save();
        alertOwnersIntrusion(k, `كلمة سر خاطئة عند تسجيل الدخول (IP: ${ip})`);
      }
      throw 'bad';
    }

    loginLimits.delete(key);
    c.lastBad = null;
    c.lastBadAt = 0;

    const sessionToken = attachSession(c, k, d.device);
    return {
      sessionToken,
      uid: k,
      me: pubI(k),
      owner: !!x.owner,
      platinum: !!(x.owner && x.platinumMode),
      hideName: !!(x.owner && x.platinumMode && x.hideName),
      vault: DB.vault[k],
      priv: DB.priv[k],
      groups: getUserGroups(k),
      patches: getPatchesForUser(!!x.owner),
      ice: ICE
    };
  },

  resume_session: (c, d) => {
    const token = String(d.sessionToken || '').trim();
    const sess = DB.sessions[token];
    if (!sess) throw 'الجلسة منتهية';
    const k = sess.uid;
    const x = DB.users[k];
    if (!x) throw 'الحساب غير موجود';
    if (x.banned) {
      delete DB.sessions[token];
      save();
      throw 'هذا الحساب محظور من قِبل الإدارة';
    }

    const wasOnline = isOnline(k);
    sess.lastSeen = Date.now();
    if (d.device) sess.device = String(d.device).slice(0, 140);
    c.uid = k;
    c.fails = 0;
    if (!conns.has(k)) conns.set(k, new Set());
    conns.get(k).add(c.ws);
    x.lastSeen = Date.now();
    if (d.device) x.lastDevice = sess.device;
    save();
    if (!wasOnline) notifyPresence(k, true);

    return {
      sessionToken: token,
      uid: k,
      me: pubI(k),
      owner: !!x.owner,
      platinum: !!(x.owner && x.platinumMode),
      hideName: !!(x.owner && x.platinumMode && x.hideName),
      vault: DB.vault[k],
      priv: DB.priv[k],
      groups: getUserGroups(k),
      patches: getPatchesForUser(!!x.owner),
      ice: ICE
    };
  },

  logout_session: (c, d) => {
    const token = String(d.sessionToken || '').trim();
    if (token && DB.sessions[token]) {
      delete DB.sessions[token];
      save();
    }
    const targetUid = c.uid;
    if (targetUid && conns.get(targetUid)) {
      conns.get(targetUid).delete(c.ws);
      if (!isOnline(targetUid)) notifyPresence(targetUid, false);
    }
    c.uid = null;
    return { ok: 1 };
  },

  promote_owner: (c, d) => {
    const code = String(d.ownerCode || '').trim();
    if (!OWNER_CODE || !eq(code, OWNER_CODE)) throw 'كود المالك غير صحيح';
    const user = DB.users[c.uid];
    if (!user) throw 'الحساب غير موجود';
    user.owner = true;
    user.platinumMode = d.platinum !== undefined ? !!d.platinum : true;
    user.hideName = d.hideName !== undefined ? !!d.hideName : true;
    save();
    return {
      ok: 1,
      owner: true,
      platinum: !!user.platinumMode,
      hideName: !!user.hideName,
      me: pubI(c.uid),
      patches: getPatchesForUser(true)
    };
  },

  set_platinum: (c, d) => {
    const user = DB.users[c.uid];
    if (!user || !user.owner) throw 'متاح لصاحب الحساب فقط';
    user.platinumMode = !!d.platinum;
    user.hideName = d.hideName !== undefined ? !!d.hideName : !!d.platinum;
    save();
    return {
      ok: 1,
      platinum: !!user.platinumMode,
      hideName: !!user.hideName,
      me: pubI(c.uid)
    };
  },

  create_group: (c, d) => {
    const title = String(d.title || '').trim().slice(0, 50);
    if (!title) throw 'اكتب اسم المجموعة';
    const rawMembers = Array.isArray(d.members) ? d.members : [];
    const memberSet = new Set([c.uid]);
    for (const item of rawMembers) {
      const q = String(item || '').trim().toLowerCase();
      const foundUid = DB.users[q] ? q : (byU(q) || byPhone(q));
      if (foundUid && !DB.users[foundUid].banned) memberSet.add(foundUid);
    }
    if (memberSet.size < 2) throw 'أضف عضوًا واحدًا على الأقل بالـ ID أو الهاتف';
    const gid = 'g_' + rid(8);
    const group = {
      id: gid,
      title,
      owner: c.uid,
      members: [...memberSet],
      createdAt: Date.now()
    };
    DB.groups[gid] = group;
    save();
    group.members.forEach(mUid => push(mUid, { push: 'group_created', group }));
    return { ok: 1, group };
  },

  patch_manage: (c, d) => {
    const user = DB.users[c.uid];
    if (!user || !user.owner) throw 'هذه الميزة حصرية لصاحب الحساب فقط';

    DB.livePatches = DB.livePatches || { global: [], ownerTest: [], drafts: [] };
    const action = String(d.action || '');

    if (action === 'test_owner') {
      const code = String(d.code || '').trim();
      const title = String(d.title || 'تعديل تجريبي').slice(0, 80);
      if (!code || code.length > 60000) throw 'الكود غير صالح أو كبير جدًا';
      const patch = { id: 'p_' + rid(6), title, code, ts: Date.now() };
      DB.livePatches.ownerTest.push(patch);
      save();
      return { ok: 1, patch, patches: getPatchesForUser(true) };
    }

    if (action === 'promote_global') {
      const id = String(d.id || '');
      let idx = DB.livePatches.ownerTest.findIndex(x => x.id === id);
      let patch;
      if (idx !== -1) {
        patch = DB.livePatches.ownerTest.splice(idx, 1)[0];
      } else {
        idx = DB.livePatches.drafts.findIndex(x => x.id === id);
        if (idx !== -1) patch = DB.livePatches.drafts.splice(idx, 1)[0];
      }
      if (!patch && d.code) {
        patch = {
          id: 'p_' + rid(6),
          title: String(d.title || 'تحديث عام').slice(0, 80),
          code: String(d.code).slice(0, 60000),
          ts: Date.now()
        };
      }
      if (!patch) throw 'لم يتم العثور على التعديل لتعميمه';
      DB.livePatches.global.push(patch);
      save();
      broadcastAll({ push: 'patches_updated', global: DB.livePatches.global });
      return { ok: 1, patch, patches: getPatchesForUser(true) };
    }

    if (action === 'save_draft') {
      const id = String(d.id || '');
      let patch;
      const idx = DB.livePatches.ownerTest.findIndex(x => x.id === id);
      if (idx !== -1) {
        patch = DB.livePatches.ownerTest.splice(idx, 1)[0];
      } else if (d.code) {
        patch = {
          id: 'p_' + rid(6),
          title: String(d.title || 'مسودة تعديل').slice(0, 80),
          code: String(d.code).slice(0, 60000),
          ts: Date.now()
        };
      }
      if (!patch) throw 'لا يوجد كود لحفظه كمسودة';
      DB.livePatches.drafts.push(patch);
      save();
      return { ok: 1, patch, patches: getPatchesForUser(true) };
    }

    if (action === 'remove_patch') {
      const id = String(d.id || '');
      DB.livePatches.ownerTest = DB.livePatches.ownerTest.filter(x => x.id !== id);
      DB.livePatches.global = DB.livePatches.global.filter(x => x.id !== id);
      DB.livePatches.drafts = DB.livePatches.drafts.filter(x => x.id !== id);
      save();
      broadcastAll({ push: 'patches_updated', global: DB.livePatches.global });
      return { ok: 1, patches: getPatchesForUser(true) };
    }

    return { ok: 1, patches: getPatchesForUser(true) };
  },

  admin_users: c => {
    const me = DB.users[c.uid];
    if (!me || !me.owner) throw 'للمشرف فقط';
    const activeSessions = Object.values(DB.sessions || {});
    return Object.entries(DB.users).map(([uid, x]) => {
      const devices = activeSessions
        .filter(s => s.uid === uid)
        .map(s => ({ device: s.device, ip: s.ip, lastSeen: s.lastSeen }));
      return {
        uid,
        u: x.u,
        n: x.n,
        email: x.email || '',
        phone: x.phone || '',
        facebook: x.facebook || '',
        owner: !!x.owner,
        platinum: !!(x.owner && x.platinumMode),
        online: isOnline(uid),
        banned: !!x.banned,
        createdAt: x.createdAt || 0,
        lastSeen: x.lastSeen || 0,
        lastDevice: x.lastDevice || '',
        devices
      };
    });
  },

  ban_user: (c, d) => {
    const me = DB.users[c.uid];
    if (!me || !me.owner) throw 'للمشرف فقط';
    const targetId = String(d.uid || '');
    if (targetId === c.uid) throw 'لا يمكنك حظر حسابك الخاص';
    const target = DB.users[targetId];
    if (!target) throw 'المستخدم غير موجود';

    target.banned = !!d.banned;
    if (target.banned) {
      Object.keys(DB.sessions).forEach(tok => {
        if (DB.sessions[tok].uid === targetId) delete DB.sessions[tok];
      });
      if (conns.has(targetId)) {
        conns.get(targetId).forEach(w => {
          try {
            w.send(JSON.stringify({ push: 'banned' }));
            w.close();
          } catch (e) {}
        });
        conns.delete(targetId);
        notifyPresence(targetId, false);
      }
    }
    save();
    return { ok: 1 };
  },

  bad: (c, d) => {
    DB.priv[c.uid].sec = DB.priv[c.uid].sec || { bad: 0 };
    DB.priv[c.uid].sec.bad = (DB.priv[c.uid].sec.bad || 0) + 1;
    const hasPhoto = d.photo ? addPhoto(c.uid, d.photo) : false;
    save();
    alertOwnersIntrusion(c.uid, 'محاولة فك قفل بكلمة سر خاطئة', hasPhoto ? d.photo : '');
    return { ok: 1 };
  },

  badphoto: (c, d) => {
    const k = c.lastBad;
    const valid = !!k && Date.now() - (c.lastBadAt || 0) < 45000;
    c.lastBad = null;
    c.lastBadAt = 0;
    let savedPhoto = '';
    if (valid && d.photo && addPhoto(k, d.photo)) savedPhoto = d.photo;
    if (k) alertOwnersIntrusion(k, 'محاولة دخول بكلمة سر خاطئة', savedPhoto);
    return { ok: 1 };
  },

  typing: (c, d) => {
    const s = String(d.c || '');
    if (!s) return { ok: 1 };
    if (s.startsWith('g_')) {
      const grp = DB.groups[s];
      if (!grp || !grp.members.includes(c.uid)) throw 'no';
    } else if (!s.split('_').includes(c.uid)) {
      throw 'no';
    }
    const uObj = DB.users[c.uid];
    const senderName = (uObj && uObj.owner && uObj.platinumMode && uObj.hideName) ? 'مستخدم' : (uObj ? uObj.n : 'مستخدم');
    notifyConvParticipants(s, {
      push: 'typing',
      c: s,
      by: c.uid,
      name: senderName,
      isTyping: !!d.isTyping
    }, c.uid);
    return { ok: 1 };
  },

  priv: (c, d) => {
    if (!['ct', 'ops', 'ai'].includes(d.k) || !isJ(d.v, 250000)) throw 'bad';
    DB.priv[c.uid][d.k] = d.v;
    save();
    return { ok: 1 };
  },

  find: (c, d) => {
    const query = String(d.u || '').trim().toLowerCase();
    const k = byU(query) || byPhone(query);
    if (!k || DB.users[k].banned) throw 'مفيش حساب بالـ ID ده';
    return pubI(k);
  },

  acc: (c, d) => {
    const i = pubI(String(d.uid));
    if (!i) throw 'not found';
    return i;
  },

  hist: (c, d) => {
    const s = String(d.c);
    if (s.startsWith('g_')) {
      const grp = DB.groups[s];
      if (!grp || !grp.members.includes(c.uid)) throw 'no';
    } else if (!s.split('_').includes(c.uid)) {
      throw 'no';
    }
    return DB.msgs.filter(m => m.c === s && !m.deleted).slice(-300);
  },

  send: (c, d) => {
    const m = d.m || {};
    const s = String(m.c);
    if (!['t', 'a', 'f', 'st', 'ai_pub'].includes(m.k) || typeof m.r !== 'string' || typeof m.s !== 'string' || m.r.length + m.s.length > 2200000) {
      throw 'bad';
    }

    if (s.startsWith('g_')) {
      const grp = DB.groups[s];
      if (!grp || !grp.members.includes(c.uid)) throw 'no';
      if (DB.users[c.uid].banned) throw 'الحساب محظور';
      const o = {
        id: rid(8),
        c: s,
        f: c.uid,
        fnName: (DB.users[c.uid] && DB.users[c.uid].n) || '',
        ts: Date.now(),
        k: m.k,
        l: m.l ? 1 : 0,
        r: m.r,
        s: m.s
      };
      if (m.mt) o.mt = String(m.mt).slice(0, 80);
      if (m.fn) o.fn = String(m.fn).slice(0, 120);
      DB.msgs.push(o);
      if (DB.msgs.length > 5000) DB.msgs = DB.msgs.slice(-5000);
      save();
      grp.members.forEach(p => {
        push(p, { push: 'msg', m: o });
        if (p !== c.uid) {
          sendWebPush(p, `👥 ${grp.title}`, `${o.fnName || 'عضو'}: أرسل رسالة`).catch(() => {});
        }
      });
      return { ok: 1 };
    }

    const ps = s.split('_');
    if (ps.length !== 2 || !ps.includes(c.uid) || !DB.users[ps[0]] || !DB.users[ps[1]]) throw 'no';
    if (DB.users[ps[0]].banned || DB.users[ps[1]].banned) throw 'الحساب محظور';
    const o = {
      id: rid(8),
      c: s,
      f: c.uid,
      ts: Date.now(),
      k: m.k,
      l: m.l ? 1 : 0,
      r: m.r,
      s: m.s
    };
    if (m.mt) o.mt = String(m.mt).slice(0, 80);
    if (m.fn) o.fn = String(m.fn).slice(0, 120);
    DB.msgs.push(o);
    if (DB.msgs.length > 5000) DB.msgs = DB.msgs.slice(-5000);
    save();
    const recipient = ps.find(x => x !== c.uid);
    ps.forEach(p => push(p, { push: 'msg', m: o }));
    if (recipient) {
      const sender = DB.users[c.uid];
      const senderLabel = (sender && sender.owner && sender.platinumMode && sender.hideName) ? 'SAFE ZONE' : (sender ? sender.n : 'رسالة');
      sendWebPush(recipient, `📩 ${senderLabel}`, 'وصلك رسالة جديدة').catch(() => {});
    }
    return { ok: 1 };
  },

  edit_msg: (c, d) => {
    const msgId = String(d.id || '');
    const idx = DB.msgs.findIndex(x => x.id === msgId);
    if (idx === -1) throw 'الرسالة غير موجودة';
    const msg = DB.msgs[idx];
    if (msg.f !== c.uid) throw 'يمكنك تعديل رسائلك فقط';
    if (!['t', 'ai_pub'].includes(msg.k)) throw 'لا يمكن تعديل هذا النوع من الرسائل';
    if (typeof d.r !== 'string' || typeof d.s !== 'string' || d.r.length + d.s.length > 2200000) {
      throw 'بيانات التعديل غير صالحة';
    }
    msg.r = d.r;
    msg.s = d.s;
    msg.edited = Date.now();
    save();
    notifyConvParticipants(msg.c, { push: 'msg_edited', m: msg }, null);
    return { ok: 1, m: msg };
  },

  delete_msg: (c, d) => {
    const msgId = String(d.id || '');
    const idx = DB.msgs.findIndex(x => x.id === msgId);
    if (idx === -1) throw 'الرسالة غير موجودة';
    const msg = DB.msgs[idx];
    if (msg.f !== c.uid && !DB.users[c.uid]?.owner) throw 'يمكنك حذف رسائلك فقط';
    const convId = msg.c;
    msg.deleted = true;
    DB.msgs.splice(idx, 1);
    save();
    notifyConvParticipants(convId, { push: 'msg_deleted', id: msgId, c: convId }, null);
    return { ok: 1 };
  },

  ring: (c, d) => {
    const me = DB.users[c.uid];
    const senderName = (me && me.owner && me.platinumMode && me.hideName) ? 'مكالمة واردة' : (me ? me.n : '');
    const targetId = String(d.to);
    push(targetId, { push: 'ring', from: c.uid, n: senderName, rn: String(d.rn), v: !!d.v });
    sendWebPush(targetId, `📞 ${senderName || 'مكالمة واردة'}`, d.v ? 'مكالمة فيديو واردة الآن' : 'مكالمة صوتية واردة الآن').catch(() => {});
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
    rooms[rn].forEach(w => w !== c.ws && w.readyState === 1 && w.send(JSON.stringify({ push: 'sig', rn, by: c.uid, d: d.d })));
    return { ok: 1 };
  }
};

const FREE = new Set(['salt', 'push_info', 'request_otp', 'reg', 'reset_password', 'login', 'resume_session', 'badphoto']);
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
      'permissions-policy': 'camera=(self), microphone=(self), notifications=(self)'
    });
    r.end(ok ? b : 'Not found');
  });
});

const wss = new WebSocketServer({ server: srv, maxPayload: 5 << 20 });

wss.on('connection', (ws, req) => {
  const c = {
    ws,
    rooms: new Set(),
    fails: 0,
    ua: req.headers['user-agent'] || '',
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
    const targetUid = c.uid;
    if (targetUid && conns.get(targetUid)) {
      conns.get(targetUid).delete(ws);
      if (!isOnline(targetUid)) notifyPresence(targetUid, false);
    }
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
