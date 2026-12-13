const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const admin = require('firebase-admin');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
app.set('trust proxy', 1);

const ADMIN_6DIGIT_CODE = process.env.ADMIN_6DIGIT_CODE || '482916';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@myincome.com').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Admin@1234';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const MIN_DEPOSIT = 1000;
const MAX_DEPOSIT = 10000;
const MIN_WITHDRAW = 300;
const MAX_WITHDRAW = 50000;
const DAILY_PERCENT = 0.05;
const TASK_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const WITHDRAW_COOLDOWN_MS = 6 * 24 * 60 * 60 * 1000;
const RESET_CODE_TTL_MS = 15 * 60 * 1000;
const DAYS_OF_WEEK = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const SANDBOX_NOTICE = 'SANDBOX ONLY — VIRTUAL USDT — NO REAL MONEY OR CRYPTO TRANSACTIONS';

function loadServiceAccount() {
  const candidates = ['/etc/secrets/firebase.json', path.join(__dirname, 'firebase.json')];
  for (const filePath of candidates) {
    if (fs.existsSync(filePath)) return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  }
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) return JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  throw new Error('Firebase service account not found.');
}

admin.initializeApp({ credential: admin.credential.cert(loadServiceAccount()) });
const db = admin.firestore();

class FirestoreStore extends session.Store {
  get(sid, cb) {
    db.collection('sessions').doc(sid).get()
      .then((snap) => {
        if (!snap.exists) return cb(null, null);
        const doc = snap.data();
        if (doc.expiresAt && doc.expiresAt < Date.now()) {
          db.collection('sessions').doc(sid).delete().catch(() => {});
          return cb(null, null);
        }
        cb(null, JSON.parse(doc.data));
      })
      .catch((err) => cb(err));
  }
  set(sid, sess, cb) {
    const ttl = sess?.cookie?.maxAge || 1000 * 60 * 60 * 12;
    db.collection('sessions').doc(sid).set({ data: JSON.stringify(sess), expiresAt: Date.now() + ttl })
      .then(() => cb && cb(null)).catch((err) => cb && cb(err));
  }
  destroy(sid, cb) {
    db.collection('sessions').doc(sid).delete().then(() => cb && cb(null)).catch((err) => cb && cb(err));
  }
}

const bdDate = () => new Date(Date.now() + 6 * 60 * 60 * 1000);
const nowIso = () => bdDate().toISOString().replace('T', ' ').slice(0, 19);
const getTodayWeekday = () => DAYS_OF_WEEK[bdDate().getUTCDay()];
const sortByNewest = (arr) => arr.sort((a, b) => (b.created_at_ms || 0) - (a.created_at_ms || 0));
const sha256 = (str) => crypto.createHash('sha256').update(String(str)).digest('hex');

function generateReferralCode() {
  return 'MI' + crypto.randomBytes(3).toString('hex').toUpperCase();
}

function formatBdWhatsapp(raw) {
  let digits = String(raw || '').replace(/\D/g, '');
  if (digits.startsWith('01') && digits.length === 11) digits = '88' + digits;
  return digits;
}

function safeCompare(aVal, bVal) {
  const a = Buffer.from(String(aVal || '')), b = Buffer.from(String(bVal || ''));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function validateVideoUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return { valid: true, url: '' };
  return /^https?:\/\/.+/i.test(s) ? { valid: true, url: s.slice(0, 500) } : { valid: false, url: '' };
}

function isValidTrc20Format(addr) {
  return /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(String(addr || '').trim());
}

function resolveUserBalances(userData, approvedBdtTotal) {
  const sbxUsdt = Number(userData.sandbox_usdt_balance ?? userData.demo_usdt_balance ?? 0);
  if (userData.deposit_balance !== undefined && userData.earning_balance !== undefined) {
    const depBal = Number(userData.deposit_balance || 0), earnBal = Number(userData.earning_balance || 0);
    return { deposit_balance: depBal, earning_balance: earnBal, total_balance: Number((depBal + earnBal).toFixed(2)), sandbox_usdt_balance: sbxUsdt };
  }
  const depBal = Number(approvedBdtTotal || 0);
  const earnBal = Math.max(0, Number((Number(userData.balance || 0) - depBal).toFixed(2)));
  return { deposit_balance: depBal, earning_balance: earnBal, total_balance: Number((depBal + earnBal).toFixed(2)), sandbox_usdt_balance: sbxUsdt };
}

function getSandboxUsdtConfig(s) {
  return {
    sandbox_usdt_address: s?.sandbox_usdt_address || 'TSandboxVirtualWallet1111111111111',
    sandbox_usdt_fee: Number(s?.sandbox_usdt_fee ?? 1),
    sandbox_usdt_min_dep: Number(s?.sandbox_usdt_min_dep ?? 10),
    sandbox_usdt_max_dep: Number(s?.sandbox_usdt_max_dep ?? 10000),
    sandbox_usdt_min_wd: Number(s?.sandbox_usdt_min_wd ?? 10),
    sandbox_usdt_max_wd: Number(s?.sandbox_usdt_max_wd ?? 10000)
  };
}

function checkWorkClosed(s) {
  const offDay = s?.weekly_off_day !== undefined ? s.weekly_off_day : 'Friday';
  const closedNow = Boolean(s?.work_closed_now);
  const today = getTodayWeekday();
  return { isClosed: closedNow || (offDay && offDay !== 'None' && today === offDay), offDay, closedNow, today };
}

async function seedDatabase() {
  try {
    const adminQuery = await db.collection('users').where('is_admin', '==', true).limit(1).get();
    if (adminQuery.empty) {
      const hash = bcrypt.hashSync(ADMIN_PASSWORD, 10);
      const userRef = db.collection('users').doc();
      await db.runTransaction(async (tx) => {
        const lockRef = db.collection('email_locks').doc(ADMIN_EMAIL);
        if (!(await tx.get(lockRef)).exists) {
          tx.set(lockRef, { uid: userRef.id });
          tx.set(userRef, {
            id: userRef.id, name: 'System Admin', phone: '01700000000', email: ADMIN_EMAIL,
            password_hash: hash, balance: 0, deposit_balance: 0, earning_balance: 0, sandbox_usdt_balance: 0,
            referral_code: 'MIADMIN1', referred_by: null, is_admin: true, created_at: nowIso(), created_at_ms: Date.now()
          });
        }
      });
    }

    const setRef = db.collection('settings').doc('main');
    const setSnap = await setRef.get();
    if (!setSnap.exists) {
      await setRef.set({
        admin_whatsapp: '01700000000', bkash_number: '01700-000000', nagad_number: '01800-000000',
        sandbox_usdt_address: 'TSandboxVirtualWallet1111111111111', sandbox_usdt_fee: 1,
        sandbox_usdt_min_dep: 10, sandbox_usdt_max_dep: 10000, sandbox_usdt_min_wd: 10, sandbox_usdt_max_wd: 10000,
        notice_enabled: false, notice_title: 'Notice & Rules', notice_body: '',
        weekly_off_day: 'Friday', work_closed_now: false, tasks_v3_video_seeded: false
      });
    } else if (!setSnap.data().sandbox_usdt_address) {
      await setRef.set({
        sandbox_usdt_address: 'TSandboxVirtualWallet1111111111111', sandbox_usdt_fee: 1,
        sandbox_usdt_min_dep: 10, sandbox_usdt_max_dep: 10000, sandbox_usdt_min_wd: 10, sandbox_usdt_max_wd: 10000
      }, { merge: true });
    }

    const refreshed = await setRef.get();
    if (!refreshed.data()?.tasks_v3_video_seeded) {
      const oldTasks = await db.collection('tasks').get();
      const batch = db.batch();
      oldTasks.forEach((doc) => { if (!doc.data().video_url) batch.delete(doc.ref); });
      for (let i = 1; i <= 5; i++) {
        const ref = db.collection('tasks').doc(`video_task_${i}`);
        batch.set(ref, { id: ref.id, order: i, title: `Watch Video #${i}`, description: 'Watch this video for 15 seconds.', video_url: '', active: false, created_at_ms: Date.now() + i });
      }
      batch.set(setRef, { tasks_v3_video_seeded: true }, { merge: true });
      await batch.commit();
    }
  } catch (err) {
    console.error('Seed error:', err.message);
  }
}
seedDatabase();

app.use(express.json());
app.use(session({ store: new FirestoreStore(), secret: SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', maxAge: 43200000 } }));
app.use(express.static(path.join(__dirname, 'public')));

async function requireUser(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Please log in first.' });
  const snap = await db.collection('users').doc(String(req.session.userId)).get();
  if (!snap.exists) return res.status(401).json({ error: 'Session expired.' });
  const u = snap.data();
  req.userRaw = u;
  req.user = { id: snap.id, name: u.name, phone: u.phone, email: u.email, referral_code: u.referral_code, is_admin: Boolean(u.is_admin), created_at: u.created_at };
  next();
}

async function requireAdmin(req, res, next) {
  if (!req.session.adminCandidateId || req.session.adminVerified !== true) return res.status(403).json({ error: 'Admin authentication required.' });
  const snap = await db.collection('users').doc(String(req.session.adminCandidateId)).get();
  if (!snap.exists || !snap.data().is_admin) return res.status(403).json({ error: 'Unauthorized.' });
  req.admin = { id: snap.id, name: snap.data().name, email: snap.data().email };
  next();
}

// ==================== AUTH ====================

app.post('/api/auth/register', async (req, res) => {
  const { name, phone, email, password, referralCode } = req.body;
  if (!name || !phone || !email || !password) return res.status(400).json({ error: 'All fields are required.' });
  if (String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });

  const normalizedEmail = String(email).trim().toLowerCase(), cleanPhone = String(phone).trim(), cleanName = String(name).trim();
  try {
    let referrerId = null;
    if (referralCode && String(referralCode).trim()) {
      const refQ = await db.collection('users').where('referral_code', '==', String(referralCode).trim().toUpperCase()).limit(1).get();
      if (refQ.empty) return res.status(400).json({ error: 'Invalid referral code.' });
      referrerId = refQ.docs[0].id;
    }

    const userRef = db.collection('users').doc(), emailLockRef = db.collection('email_locks').doc(normalizedEmail);
    const passwordHash = bcrypt.hashSync(password, 10), newRefCode = generateReferralCode(), ms = Date.now(), iso = nowIso();

    await db.runTransaction(async (tx) => {
      if ((await tx.get(emailLockRef)).exists) throw new Error('EMAIL_EXISTS');
      const refDocSnap = referrerId ? await tx.get(db.collection('users').doc(referrerId)) : null;

      tx.set(emailLockRef, { uid: userRef.id });
      tx.set(userRef, {
        id: userRef.id, name: cleanName, phone: cleanPhone, email: normalizedEmail, password_hash: passwordHash,
        balance: 0, deposit_balance: 0, earning_balance: 0, sandbox_usdt_balance: 0,
        referral_code: newRefCode, referred_by: referrerId, is_admin: false, created_at: iso, created_at_ms: ms
      });

      if (refDocSnap && refDocSnap.exists) {
        const bonus = 50, rd = refDocSnap.data(), depBal = Number(rd.deposit_balance ?? 0) + bonus, earnBal = Number(rd.earning_balance ?? rd.balance ?? 0);
        tx.update(refDocSnap.ref, { deposit_balance: depBal, earning_balance: earnBal, balance: depBal + earnBal });
        const txRef = db.collection('transactions').doc();
        tx.set(txRef, { id: txRef.id, user_id: referrerId, type: 'REFERRAL_BONUS', currency: 'BDT', amount: bonus, status: 'COMPLETED', description: `Referral bonus for inviting ${cleanName}`, created_at: iso, created_at_ms: ms });
      }
    });

    req.session.userId = userRef.id;
    res.status(201).json({ message: 'Registration successful!' });
  } catch (err) {
    if (err.message === 'EMAIL_EXISTS') return res.status(409).json({ error: 'Email already exists.' });
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const q = await db.collection('users').where('email', '==', String(email || '').trim().toLowerCase()).limit(1).get();
  if (q.empty || !bcrypt.compareSync(String(password || ''), q.docs[0].data().password_hash)) return res.status(401).json({ error: 'Invalid email or password.' });
  req.session.userId = q.docs[0].id;
  res.json({ message: 'Logged in successfully.' });
});

app.post('/api/auth/logout', (req, res) => { req.session.userId = null; res.json({ message: 'Logged out.' }); });

app.post('/api/auth/forgot-password', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), phone = String(req.body.phone || '').trim();
  if (!email || !phone) return res.status(400).json({ error: 'Email and mobile number are required.' });
  const setSnap = await db.collection('settings').doc('main').get();
  const waDigits = formatBdWhatsapp(setSnap.data()?.admin_whatsapp || '');
  const whatsappUrl = `https://wa.me/${waDigits}?text=${encodeURIComponent(`Assalamu Alaikum Admin,\nForgot My Income password.\nEmail: ${email}\nMobile: ${phone}`)}`;
  const q = await db.collection('users').where('email', '==', email).limit(1).get();
  if (!q.empty && !q.docs[0].data().is_admin && String(q.docs[0].data().phone || '').trim() === phone) {
    const ref = db.collection('password_resets').doc();
    await ref.set({ id: ref.id, user_id: q.docs[0].id, user_name: q.docs[0].data().name, email, phone, status: 'PENDING', code_hash: null, attempts: 0, expires_at_ms: 0, created_at: nowIso(), created_at_ms: Date.now() });
  }
  res.json({ whatsappUrl, message: 'If email and mobile match, reset request sent. Contact Admin on WhatsApp.' });
});

app.post('/api/auth/reset-password', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), code = String(req.body.code || '').trim(), newPassword = String(req.body.newPassword || '');
  if (!email || !/^\d{6}$/.test(code)) return res.status(400).json({ error: 'Enter valid email and 6-digit code.' });
  if (newPassword.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  try {
    await db.runTransaction(async (tx) => {
      const q = await tx.get(db.collection('password_resets').where('email', '==', email));
      const active = sortByNewest(q.docs.map((d) => ({ ref: d.ref, ...d.data() }))).find((d) => d.status === 'CODE_SENT');
      if (!active) throw new Error('NO_ACTIVE_CODE');
      if (Date.now() > Number(active.expires_at_ms || 0)) { tx.update(active.ref, { status: 'EXPIRED' }); throw new Error('EXPIRED'); }
      if (Number(active.attempts || 0) >= 5) { tx.update(active.ref, { status: 'LOCKED' }); throw new Error('LOCKED'); }
      if (!safeCompare(sha256(code), active.code_hash)) {
        const next = Number(active.attempts || 0) + 1;
        tx.update(active.ref, { attempts: next, status: next >= 5 ? 'LOCKED' : 'CODE_SENT' });
        throw new Error('WRONG_CODE');
      }
      tx.update(db.collection('users').doc(active.user_id), { password_hash: bcrypt.hashSync(newPassword, 10) });
      tx.update(active.ref, { status: 'USED', used_at: nowIso() });
    });
    res.json({ message: 'Password updated! You can now sign in.' });
  } catch (err) {
    res.status(400).json({ error: err.message === 'WRONG_CODE' ? 'Incorrect 6-digit code.' : 'Invalid or expired reset code.' });
  }
});

// ==================== USER ROUTES ====================

app.get('/api/me', requireUser, async (req, res) => {
  const [txSnap, depSnap, setSnap] = await Promise.all([
    db.collection('transactions').where('user_id', '==', req.user.id).get(),
    db.collection('deposits').where('user_id', '==', req.user.id).get(),
    db.collection('settings').doc('main').get()
  ]);
  let total_deposited = 0, total_tasks = 0, total_referrals = 0, total_withdrawn = 0, pending_deposits = 0;
  txSnap.forEach((d) => {
    const t = d.data();
    if ((t.currency || 'BDT') !== 'BDT') return;
    if (t.type === 'DEPOSIT' && t.status === 'APPROVED') total_deposited += Number(t.amount || 0);
    if (t.type === 'TASK_REWARD' && t.status === 'COMPLETED') total_tasks += Number(t.amount || 0);
    if (t.type === 'REFERRAL_BONUS' && t.status === 'COMPLETED') total_referrals += Number(t.amount || 0);
    if (t.type === 'WITHDRAW' && t.status === 'APPROVED') total_withdrawn += Number(t.amount || 0);
  });
  let approvedBdtDocs = 0;
  depSnap.forEach((d) => {
    const dep = d.data();
    if (dep.method === 'USDT_SANDBOX') return;
    if (dep.status === 'APPROVED') approvedBdtDocs += Number(dep.amount || 0);
    if (['WAITING_NUMBER', 'NUMBER_SENT', 'PENDING'].includes(dep.status)) pending_deposits += Number(dep.amount || 0);
  });
  const balances = resolveUserBalances(req.userRaw, approvedBdtDocs), s = setSnap.data() || {};
  res.json({
    sandboxNotice: SANDBOX_NOTICE,
    user: { ...req.user, balance: balances.total_balance, deposit_balance: balances.deposit_balance, earning_balance: balances.earning_balance, sandbox_usdt_balance: balances.sandbox_usdt_balance },
    stats: { total_deposited, total_tasks, total_referrals, total_withdrawn, pending_deposits },
    sandboxUsdtSettings: getSandboxUsdtConfig(s),
    notice: { enabled: Boolean(s.notice_enabled), title: s.notice_title || 'Notice', body: s.notice_body || '' },
    workStatus: checkWorkClosed(s)
  });
});

app.post('/api/deposits/request', requireUser, async (req, res) => {
  const { method, amount } = req.body, numAmount = Number(amount);
  if (!['bKash', 'Nagad'].includes(method)) return res.status(400).json({ error: 'Select bKash or Nagad.' });
  if (!Number.isFinite(numAmount) || numAmount < MIN_DEPOSIT || numAmount > MAX_DEPOSIT || numAmount % 1000 !== 0) {
    return res.status(400).json({ error: 'Deposit must be 1,000 to 10,000 BDT (1000, 2000...).' });
  }
  const depRef = db.collection('deposits').doc(), shortCode = 'D' + Date.now().toString().slice(-6);
  await depRef.set({
    id: depRef.id, short_id: shortCode, user_id: req.user.id, user_name: req.user.name, user_email: req.user.email,
    user_phone: req.user.phone, method, currency: 'BDT', assigned_number: null, sender_number: null, trx_id: null,
    amount: numAmount, status: 'WAITING_NUMBER', created_at: nowIso(), created_at_ms: Date.now()
  });
  const setSnap = await db.collection('settings').doc('main').get();
  const waDigits = formatBdWhatsapp(setSnap.data()?.admin_whatsapp || '');
  const msg = `Assalamu Alaikum Admin,\nDeposit Request ID: #${shortCode}\nName: ${req.user.name}\nPhone: ${req.user.phone}\nMethod: ${method}\nAmount: ${numAmount} BDT\nPlease send ${method} number.`;
  res.status(201).json({ depositId: depRef.id, shortId: shortCode, whatsappUrl: `https://wa.me/${waDigits}?text=${encodeURIComponent(msg)}`, message: 'Request created! Message Admin on WhatsApp.' });
});

app.post('/api/deposits/:id/submit-trx', requireUser, async (req, res) => {
  const depositId = String(req.params.id), { sender_number, trx_id } = req.body;
  if (!sender_number || String(sender_number).trim().length < 8) return res.status(400).json({ error: 'Enter valid sender number.' });
  if (!trx_id || String(trx_id).trim().length < 4) return res.status(400).json({ error: 'Enter valid Transaction ID.' });
  const cleanTrxId = String(trx_id).trim().toUpperCase().replace(/\//g, '_'), cleanSender = String(sender_number).trim();
  try {
    await db.runTransaction(async (tx) => {
      const depRef = db.collection('deposits').doc(depositId), lockRef = db.collection('trx_locks').doc(cleanTrxId);
      const [depSnap, lockSnap] = await Promise.all([tx.get(depRef), tx.get(lockRef)]);
      if (!depSnap.exists) throw new Error('NOT_ELIGIBLE');
      const dep = depSnap.data();
      if (dep.user_id !== req.user.id || !['WAITING_NUMBER', 'NUMBER_SENT'].includes(dep.status)) throw new Error('NOT_ELIGIBLE');
      if (lockSnap.exists) throw new Error('DUPLICATE_TRX');
      tx.set(lockRef, { depositId, userId: req.user.id });
      tx.update(depRef, { sender_number: cleanSender, trx_id: cleanTrxId, status: 'PENDING' });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: req.user.id, type: 'DEPOSIT', currency: 'BDT', amount: dep.amount, status: 'PENDING', description: `${dep.method} deposit #${dep.short_id || depositId} (TrxID: ${cleanTrxId})`, created_at: nowIso(), created_at_ms: Date.now() });
    });
    res.json({ message: 'TrxID submitted! Balance updates after Admin approval.' });
  } catch (err) {
    if (err.message === 'DUPLICATE_TRX') return res.status(409).json({ error: 'Duplicate Transaction ID.' });
    res.status(400).json({ error: 'Could not submit TrxID.' });
  }
});

// Sandbox USDT Deposit
app.post('/api/deposits/sandbox-usdt', requireUser, async (req, res) => {
  const numAmount = Number(req.body.amount), rawTxid = String(req.body.trx_id || '').trim().toUpperCase().replace(/\//g, '_');
  if (rawTxid.length < 8 || rawTxid.length > 80 || rawTxid.includes(' ')) return res.status(400).json({ error: 'Enter or generate a valid Sandbox TXID (no spaces).' });
  try {
    const setSnap = await db.collection('settings').doc('main').get();
    const cfg = getSandboxUsdtConfig(setSnap.data() || {});
    if (!Number.isFinite(numAmount) || numAmount < cfg.sandbox_usdt_min_dep || numAmount > cfg.sandbox_usdt_max_dep) {
      return res.status(400).json({ error: `Sandbox USDT deposit must be ${cfg.sandbox_usdt_min_dep} to ${cfg.sandbox_usdt_max_dep} vUSDT.` });
    }
    const depRef = db.collection('deposits').doc(), shortCode = 'S' + Date.now().toString().slice(-6);
    const lockRef = db.collection('trx_locks').doc(`SANDBOX_USDT_${rawTxid}`), ms = Date.now(), iso = nowIso();
    await db.runTransaction(async (tx) => {
      if ((await tx.get(lockRef)).exists) throw new Error('DUPLICATE_TRX');
      tx.set(lockRef, { depositId: depRef.id, userId: req.user.id, sandbox: true });
      tx.set(depRef, {
        id: depRef.id, short_id: shortCode, user_id: req.user.id, user_name: req.user.name, user_email: req.user.email,
        user_phone: req.user.phone, method: 'USDT_SANDBOX', currency: 'vUSDT', assigned_number: cfg.sandbox_usdt_address,
        sender_number: 'Sandbox TRC20', trx_id: rawTxid, amount: numAmount, status: 'PENDING', is_sandbox: true, created_at: iso, created_at_ms: ms
      });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: req.user.id, type: 'SANDBOX_USDT_DEPOSIT', currency: 'vUSDT', amount: numAmount, status: 'PENDING', description: `Sandbox USDT #${shortCode} (Sim-TXID: ${rawTxid}) - Pending Approval`, created_at: iso, created_at_ms: ms });
    });
    res.status(201).json({ message: 'Sandbox USDT deposit submitted (Pending Admin Approval).' });
  } catch (err) {
    if (err.message === 'DUPLICATE_TRX') return res.status(409).json({ error: 'Duplicate Sandbox TXID. Generate a new one.' });
    res.status(500).json({ error: 'Failed to submit Sandbox USDT deposit.' });
  }
});

app.get('/api/deposits', requireUser, async (req, res) => {
  const [depSnap, setSnap] = await Promise.all([db.collection('deposits').where('user_id', '==', req.user.id).get(), db.collection('settings').doc('main').get()]);
  const s = setSnap.data() || {};
  res.json({ deposits: sortByNewest(depSnap.docs.map((d) => ({ id: d.id, ...d.data() }))), adminWhatsappDigits: formatBdWhatsapp(s.admin_whatsapp || ''), sandboxUsdtSettings: getSandboxUsdtConfig(s) });
});

app.post('/api/withdrawals', requireUser, async (req, res) => {
  const { method, account_number, amount } = req.body, numAmount = Number(amount);
  if (!['bKash', 'Nagad'].includes(method)) return res.status(400).json({ error: 'Select bKash or Nagad.' });
  if (!account_number || String(account_number).trim().length < 8) return res.status(400).json({ error: 'Enter valid account number.' });
  if (!Number.isFinite(numAmount) || numAmount < MIN_WITHDRAW || numAmount > MAX_WITHDRAW) return res.status(400).json({ error: `Withdrawal must be ${MIN_WITHDRAW} to ${MAX_WITHDRAW} BDT.` });

  const cleanAcc = String(account_number).trim();
  try {
    await db.runTransaction(async (tx) => {
      const userRef = db.collection('users').doc(req.user.id);
      const [userSnap, wdSnap, depSnap] = await Promise.all([tx.get(userRef), tx.get(db.collection('withdrawals').where('user_id', '==', req.user.id)), tx.get(db.collection('deposits').where('user_id', '==', req.user.id))]);
      const now = Date.now();
      let latestMs = 0;
      wdSnap.forEach((doc) => { const w = doc.data(); if (w.method !== 'USDT_SANDBOX' && w.status !== 'REJECTED' && Number(w.created_at_ms || 0) > latestMs) latestMs = Number(w.created_at_ms || 0); });
      if (latestMs && now - latestMs < WITHDRAW_COOLDOWN_MS) throw new Error('WITHDRAW_COOLDOWN');
      let approvedDepSum = 0;
      depSnap.forEach((d) => { if (d.data().method !== 'USDT_SANDBOX' && d.data().status === 'APPROVED') approvedDepSum += Number(d.data().amount || 0); });
      const balances = resolveUserBalances(userSnap.data(), approvedDepSum);
      if (balances.earning_balance < numAmount) throw new Error('INSUFFICIENT_EARNING_BALANCE');
      const newEarn = Number((balances.earning_balance - numAmount).toFixed(2));
      tx.update(userRef, { deposit_balance: balances.deposit_balance, earning_balance: newEarn, balance: Number((balances.deposit_balance + newEarn).toFixed(2)) });
      const wdRef = db.collection('withdrawals').doc(), iso = nowIso();
      tx.set(wdRef, { id: wdRef.id, user_id: req.user.id, user_name: req.user.name, user_email: req.user.email, method, currency: 'BDT', account_number: cleanAcc, amount: numAmount, status: 'PENDING', created_at: iso, created_at_ms: now });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: req.user.id, type: 'WITHDRAW', currency: 'BDT', amount: numAmount, status: 'PENDING', description: `${method} withdrawal to ${cleanAcc}`, created_at: iso, created_at_ms: now });
    });
    res.status(201).json({ message: 'Withdrawal submitted! Next withdrawal allowed after 6 days.' });
  } catch (err) {
    if (err.message === 'WITHDRAW_COOLDOWN') return res.status(409).json({ error: 'Only 1 withdrawal allowed every 6 days.' });
    if (err.message === 'INSUFFICIENT_EARNING_BALANCE') return res.status(400).json({ error: 'Insufficient task earnings.' });
    res.status(500).json({ error: 'Withdrawal failed.' });
  }
});

// Sandbox USDT Withdrawal
app.post('/api/withdrawals/sandbox-usdt', requireUser, async (req, res) => {
  const numAmount = Number(req.body.amount), sampleWallet = String(req.body.wallet_address || '').trim();
  if (sampleWallet.includes(' ')) return res.status(400).json({ error: 'Never enter seed phrases or private keys.' });
  if (!isValidTrc20Format(sampleWallet)) return res.status(400).json({ error: 'Invalid sample TRC20 format (34 chars, starts with T).' });
  try {
    const setSnap = await db.collection('settings').doc('main').get();
    const cfg = getSandboxUsdtConfig(setSnap.data() || {});
    if (!Number.isFinite(numAmount) || numAmount < cfg.sandbox_usdt_min_wd || numAmount > cfg.sandbox_usdt_max_wd) return res.status(400).json({ error: `Sandbox withdrawal must be ${cfg.sandbox_usdt_min_wd} to ${cfg.sandbox_usdt_max_wd} vUSDT.` });
    if (numAmount <= cfg.sandbox_usdt_fee) return res.status(400).json({ error: `Amount must exceed simulated fee (${cfg.sandbox_usdt_fee} vUSDT).` });
    const netAmount = Number((numAmount - cfg.sandbox_usdt_fee).toFixed(2)), now = Date.now(), iso = nowIso();
    await db.runTransaction(async (tx) => {
      const userRef = db.collection('users').doc(req.user.id), userSnap = await tx.get(userRef);
      const cur = Number(userSnap.data()?.sandbox_usdt_balance ?? userSnap.data()?.demo_usdt_balance ?? 0);
      if (cur < numAmount) throw new Error('INSUFFICIENT_SANDBOX_USDT');
      tx.update(userRef, { sandbox_usdt_balance: Number((cur - numAmount).toFixed(2)) });
      const wdRef = db.collection('withdrawals').doc();
      tx.set(wdRef, { id: wdRef.id, user_id: req.user.id, user_name: req.user.name, user_email: req.user.email, method: 'USDT_SANDBOX', currency: 'vUSDT', account_number: sampleWallet, amount: numAmount, network_fee: cfg.sandbox_usdt_fee, net_amount: netAmount, status: 'PENDING', is_sandbox: true, created_at: iso, created_at_ms: now });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: req.user.id, type: 'SANDBOX_USDT_WITHDRAW', currency: 'vUSDT', amount: numAmount, status: 'PENDING', description: `Sandbox USDT withdrawal to ${sampleWallet} (Fee: ${cfg.sandbox_usdt_fee} vUSDT)`, created_at: iso, created_at_ms: now });
    });
    res.status(201).json({ message: 'Sandbox USDT withdrawal submitted (Pending Admin Review).' });
  } catch (err) {
    if (err.message === 'INSUFFICIENT_SANDBOX_USDT') return res.status(400).json({ error: 'Insufficient Sandbox USDT balance.' });
    res.status(500).json({ error: 'Sandbox withdrawal failed.' });
  }
});

app.get('/api/withdrawals', requireUser, async (req, res) => {
  const [wdSnap, depSnap, setSnap] = await Promise.all([db.collection('withdrawals').where('user_id', '==', req.user.id).get(), db.collection('deposits').where('user_id', '==', req.user.id).get(), db.collection('settings').doc('main').get()]);
  const withdrawals = sortByNewest(wdSnap.docs.map((d) => ({ id: d.id, ...d.data() })));
  const latestBdt = withdrawals.find((w) => w.method !== 'USDT_SANDBOX' && w.status !== 'REJECTED');
  const now = Date.now(), nextUnlockMs = latestBdt ? Number(latestBdt.created_at_ms || 0) + WITHDRAW_COOLDOWN_MS : 0;
  let approvedDepSum = 0;
  depSnap.forEach((d) => { if (d.data().method !== 'USDT_SANDBOX' && d.data().status === 'APPROVED') approvedDepSum += Number(d.data().amount || 0); });
  const balances = resolveUserBalances(req.userRaw, approvedDepSum);
  res.json({ withdrawals, remainingMs: nextUnlockMs > now ? nextUnlockMs - now : 0, earning_balance: balances.earning_balance, deposit_balance: balances.deposit_balance, sandbox_usdt_balance: balances.sandbox_usdt_balance, sandboxUsdtSettings: getSandboxUsdtConfig(setSnap.data() || {}) });
});

app.get('/api/tasks', requireUser, async (req, res) => {
  const [depSnap, tasksSnap, claimsSnap, setSnap] = await Promise.all([db.collection('deposits').where('user_id', '==', req.user.id).get(), db.collection('tasks').get(), db.collection('task_claims').where('user_id', '==', req.user.id).get(), db.collection('settings').doc('main').get()]);
  const workStatus = checkWorkClosed(setSnap.data() || {});
  if (workStatus.isClosed) return res.json({ closedToday: true, offDay: workStatus.offDay, today: workStatus.today, unlocked: false, tasks: [] });
  let totalDeposited = 0;
  depSnap.forEach((d) => { if (d.data().method !== 'USDT_SANDBOX' && d.data().status === 'APPROVED') totalDeposited += Number(d.data().amount || 0); });
  if (totalDeposited < MIN_DEPOSIT) return res.json({ closedToday: false, offDay: workStatus.offDay, unlocked: false, totalDeposited, minDepositRequired: MIN_DEPOSIT, dailyTotalReward: 0, tasks: [], remainingMs: 0 });
  const activeTasks = tasksSnap.docs.map((d) => ({ id: d.id, ...d.data() })).filter((t) => t.active !== false && Boolean(t.video_url)).sort((a, b) => (a.order || 999) - (b.order || 999) || (a.created_at_ms || 0) - (b.created_at_ms || 0));
  const dailyTotalReward = Number((totalDeposited * DAILY_PERCENT).toFixed(2)), perTaskReward = activeTasks.length ? Number((dailyTotalReward / activeTasks.length).toFixed(2)) : 0;
  const now = Date.now(), claimMap = {};
  claimsSnap.forEach((d) => { claimMap[d.data().task_id] = Number(d.data().last_claimed_ms || 0); });
  const visibleTasks = []; let earliestUnlock = null;
  for (const t of activeTasks) {
    const last = claimMap[t.id] || 0, unlockAt = last + TASK_COOLDOWN_MS;
    if (last && now < unlockAt) { if (!earliestUnlock || unlockAt < earliestUnlock) earliestUnlock = unlockAt; }
    else visibleTasks.push({ id: t.id, title: t.title, description: t.description, video_url: t.video_url, reward: perTaskReward });
  }
  res.json({ closedToday: false, offDay: workStatus.offDay, unlocked: true, totalDeposited, dailyTotalReward, perTaskReward, totalActiveTasks: activeTasks.length, tasks: visibleTasks, remainingMs: earliestUnlock ? Math.max(0, earliestUnlock - now) : 0 });
});

app.post('/api/tasks/:id/claim', requireUser, async (req, res) => {
  const taskId = String(req.params.id), claimId = `${req.user.id}_${taskId}`;
  try {
    let perTaskReward = 0, title = '';
    await db.runTransaction(async (tx) => {
      const [setSnap, taskSnap, claimSnap, userSnap, depSnap, allTasksSnap] = await Promise.all([
        tx.get(db.collection('settings').doc('main')), tx.get(db.collection('tasks').doc(taskId)),
        tx.get(db.collection('task_claims').doc(claimId)), tx.get(db.collection('users').doc(req.user.id)),
        tx.get(db.collection('deposits').where('user_id', '==', req.user.id)), tx.get(db.collection('tasks'))
      ]);
      if (checkWorkClosed(setSnap.data() || {}).isClosed) throw new Error('WORK_CLOSED_TODAY');
      if (!taskSnap.exists || taskSnap.data().active === false || !taskSnap.data().video_url) throw new Error('NOT_FOUND');
      let totalDeposited = 0;
      depSnap.forEach((d) => { if (d.data().method !== 'USDT_SANDBOX' && d.data().status === 'APPROVED') totalDeposited += Number(d.data().amount || 0); });
      if (totalDeposited < MIN_DEPOSIT) throw new Error('DEPOSIT_REQUIRED');
      const activeCount = allTasksSnap.docs.filter((d) => d.data().active !== false && Boolean(d.data().video_url)).length || 1, now = Date.now();
      if (claimSnap.exists && now - Number(claimSnap.data().last_claimed_ms || 0) < TASK_COOLDOWN_MS) throw new Error('COOLDOWN_ACTIVE');
      perTaskReward = Number(((totalDeposited * DAILY_PERCENT) / activeCount).toFixed(2)); title = taskSnap.data().title;
      const balances = resolveUserBalances(userSnap.data(), totalDeposited), newEarn = Number((balances.earning_balance + perTaskReward).toFixed(2)), iso = nowIso();
      tx.set(db.collection('task_claims').doc(claimId), { user_id: req.user.id, task_id: taskId, last_claimed_ms: now, reward: perTaskReward, created_at: iso });
      tx.update(db.collection('users').doc(req.user.id), { deposit_balance: balances.deposit_balance, earning_balance: newEarn, balance: Number((balances.deposit_balance + newEarn).toFixed(2)) });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: req.user.id, type: 'TASK_REWARD', currency: 'BDT', amount: perTaskReward, status: 'COMPLETED', description: `Video task reward: ${title}`, created_at: iso, created_at_ms: now });
    });
    res.json({ message: `+${perTaskReward} BDT added! Hidden for 24h.` });
  } catch (err) {
    res.status(400).json({ error: err.message === 'COOLDOWN_ACTIVE' ? 'Available after 24 hours.' : 'Could not claim task.' });
  }
});

app.get('/api/referrals', requireUser, async (req, res) => {
  const [invSnap, txSnap] = await Promise.all([db.collection('users').where('referred_by', '==', req.user.id).get(), db.collection('transactions').where('user_id', '==', req.user.id).where('type', '==', 'REFERRAL_BONUS').get()]);
  let total_bonus = 0; txSnap.forEach((d) => { total_bonus += Number(d.data().amount || 0); });
  res.json({ referral_code: req.user.referral_code, invited_count: invSnap.size, total_bonus, invited_users: sortByNewest(invSnap.docs.map((d) => ({ name: d.data().name, created_at: d.data().created_at, created_at_ms: d.data().created_at_ms }))) });
});

app.get('/api/transactions', requireUser, async (req, res) => {
  const snap = await db.collection('transactions').where('user_id', '==', req.user.id).get();
  res.json({ transactions: sortByNewest(snap.docs.map((d) => ({ id: d.id, ...d.data() }))).slice(0, 100) });
});

// ==================== ADMIN ROUTES ====================

app.get('/api/admin/status', (req, res) => res.json({ hasCandidate: Boolean(req.session.adminCandidateId), verified: Boolean(req.session.adminVerified) }));

app.post('/api/admin/login', async (req, res) => {
  const q = await db.collection('users').where('email', '==', String(req.body.email || '').trim().toLowerCase()).where('is_admin', '==', true).limit(1).get();
  if (q.empty || !bcrypt.compareSync(String(req.body.password || ''), q.docs[0].data().password_hash)) return res.status(401).json({ error: 'Invalid admin credentials.' });
  req.session.adminCandidateId = q.docs[0].id; req.session.adminVerified = false;
  res.json({ message: 'Enter 6-digit admin verification code.' });
});

app.post('/api/admin/verify-code', (req, res) => {
  if (!req.session.adminCandidateId) return res.status(401).json({ error: 'Complete step 1 first.' });
  const code = String(req.body.code || '').trim();
  if (!/^\d{6}$/.test(code) || !safeCompare(code, ADMIN_6DIGIT_CODE)) return res.status(403).json({ error: 'Incorrect 6-digit code.' });
  req.session.adminVerified = true;
  res.json({ message: 'Admin verified.' });
});

app.post('/api/admin/logout', (req, res) => { req.session.adminCandidateId = null; req.session.adminVerified = false; res.json({ message: 'Admin locked.' }); });

app.get('/api/admin/dashboard', requireAdmin, async (req, res) => {
  const [usersSnap, depSnap, wdSnap, resetSnap, tasksSnap, txSnap, setSnap] = await Promise.all([
    db.collection('users').where('is_admin', '==', false).get(),
    db.collection('deposits').orderBy('created_at_ms', 'desc').limit(100).get(),
    db.collection('withdrawals').orderBy('created_at_ms', 'desc').limit(100).get(),
    db.collection('password_resets').orderBy('created_at_ms', 'desc').limit(50).get(),
    db.collection('tasks').get(),
    db.collection('transactions').orderBy('created_at_ms', 'desc').limit(100).get(),
    db.collection('settings').doc('main').get()
  ]);

  const deposits = depSnap.docs.map((d) => ({ id: d.id, ...d.data() })), approvedByUser = {};
  deposits.forEach((d) => { if (d.method !== 'USDT_SANDBOX' && d.status === 'APPROVED') approvedByUser[d.user_id] = (approvedByUser[d.user_id] || 0) + Number(d.amount || 0); });
  const users = sortByNewest(usersSnap.docs.map((doc) => {
    const u = doc.data(), bal = resolveUserBalances(u, approvedByUser[doc.id] || 0);
    return { id: doc.id, name: u.name, phone: u.phone, email: u.email, balance: bal.total_balance, deposit_balance: bal.deposit_balance, earning_balance: bal.earning_balance, sandbox_usdt_balance: bal.sandbox_usdt_balance, total_deposited: approvedByUser[doc.id] || 0, referral_code: u.referral_code, created_at: u.created_at, created_at_ms: u.created_at_ms || 0 };
  }));
  const withdrawals = wdSnap.docs.map((d) => ({ id: d.id, ...d.data() }));
  const passwordResets = resetSnap.docs.map((d) => ({ id: d.id, user_name: d.data().user_name, email: d.data().email, phone: d.data().phone, status: d.data().status, created_at: d.data().created_at }));
  const tasks = tasksSnap.docs.map((d) => ({ id: d.id, ...d.data(), video_url: d.data().video_url || '', active: d.data().active !== false })).sort((a, b) => (a.order || 999) - (b.order || 999) || (a.created_at_ms || 0) - (b.created_at_ms || 0));
  const transactions = txSnap.docs.map((d) => ({ id: d.id, ...d.data() })), s = setSnap.data() || {};

  res.json({
    counts: { total_users: users.length, pending_deposits: deposits.filter((d) => ['WAITING_NUMBER', 'NUMBER_SENT', 'PENDING'].includes(d.status)).length, pending_withdrawals: withdrawals.filter((w) => w.status === 'PENDING').length },
    users, deposits, withdrawals, passwordResets, tasks, transactions,
    payment_numbers: { admin_whatsapp: s.admin_whatsapp || '', bkash_number: s.bkash_number || '', nagad_number: s.nagad_number || '' },
    sandboxUsdtSettings: getSandboxUsdtConfig(s),
    notice: { enabled: Boolean(s.notice_enabled), title: s.notice_title || 'Notice & Rules', body: s.notice_body || '' },
    workSchedule: { weekly_off_day: s.weekly_off_day !== undefined ? s.weekly_off_day : 'Friday', work_closed_now: Boolean(s.work_closed_now) }
  });
});

app.post('/api/admin/users/:id/sandbox-usdt', requireAdmin, async (req, res) => {
  const uid = String(req.params.id), action = req.body.action, amt = Number(req.body.amount || 100);
  try {
    await db.runTransaction(async (tx) => {
      const ref = db.collection('users').doc(uid), snap = await tx.get(ref);
      if (!snap.exists) throw new Error('NOT_FOUND');
      const cur = Number(snap.data().sandbox_usdt_balance ?? snap.data().demo_usdt_balance ?? 0);
      if (action === 'reset') {
        tx.update(ref, { sandbox_usdt_balance: 0 });
        const txRef = db.collection('transactions').doc();
        tx.set(txRef, { id: txRef.id, user_id: uid, type: 'ADMIN_SANDBOX_RESET', currency: 'vUSDT', amount: 0, status: 'COMPLETED', description: 'Admin reset Sandbox USDT virtual balance to 0', created_at: nowIso(), created_at_ms: Date.now() });
      } else {
        if (!Number.isFinite(amt) || amt <= 0 || amt > 50000) throw new Error('BAD_AMT');
        tx.update(ref, { sandbox_usdt_balance: Number((cur + amt).toFixed(2)) });
        const txRef = db.collection('transactions').doc();
        tx.set(txRef, { id: txRef.id, user_id: uid, type: 'ADMIN_SANDBOX_GRANT', currency: 'vUSDT', amount: amt, status: 'COMPLETED', description: `Admin granted +${amt} Sandbox USDT`, created_at: nowIso(), created_at_ms: Date.now() });
      }
    });
    res.json({ message: action === 'reset' ? 'Sandbox USDT reset to 0.' : `+${amt} Sandbox USDT granted!` });
  } catch (err) { res.status(400).json({ error: err.message === 'BAD_AMT' ? 'Invalid amount.' : 'User not found.' }); }
});

app.put('/api/admin/sandbox-usdt-settings', requireAdmin, async (req, res) => {
  const addr = String(req.body.sandbox_usdt_address || '').trim(), fee = Number(req.body.sandbox_usdt_fee);
  const minDep = Number(req.body.sandbox_usdt_min_dep), maxDep = Number(req.body.sandbox_usdt_max_dep);
  const minWd = Number(req.body.sandbox_usdt_min_wd), maxWd = Number(req.body.sandbox_usdt_max_wd);
  if (!isValidTrc20Format(addr)) return res.status(400).json({ error: 'Sample Sandbox TRC20 address must be 34 chars starting with T.' });
  if (!Number.isFinite(fee) || fee < 0 || minDep < 1 || maxDep < minDep || minWd < 1 || maxWd < minWd) return res.status(400).json({ error: 'Enter valid numeric limits and fee.' });
  await db.collection('settings').doc('main').set({ sandbox_usdt_address: addr, sandbox_usdt_fee: fee, sandbox_usdt_min_dep: minDep, sandbox_usdt_max_dep: maxDep, sandbox_usdt_min_wd: minWd, sandbox_usdt_max_wd: maxWd }, { merge: true });
  res.json({ message: 'Sandbox USDT settings saved!' });
});

app.put('/api/admin/work-schedule', requireAdmin, async (req, res) => {
  const offDay = String(req.body.weekly_off_day || 'Friday');
  if (!['None', ...DAYS_OF_WEEK].includes(offDay)) return res.status(400).json({ error: 'Invalid off day.' });
  await db.collection('settings').doc('main').set({ weekly_off_day: offDay, work_closed_now: Boolean(req.body.work_closed_now) }, { merge: true });
  res.json({ message: 'Work schedule updated.' });
});

app.put('/api/admin/notice', requireAdmin, async (req, res) => {
  await db.collection('settings').doc('main').set({ notice_enabled: Boolean(req.body.enabled), notice_title: String(req.body.title || 'Notice & Rules').trim().slice(0, 100), notice_body: String(req.body.body || '').trim().slice(0, 1500) }, { merge: true });
  res.json({ message: 'Notice updated.' });
});

app.post('/api/admin/tasks', requireAdmin, async (req, res) => {
  const title = String(req.body.title || '').trim(), description = String(req.body.description || '').trim(), v = validateVideoUrl(req.body.video_url);
  if (!title || !description || !v.url) return res.status(400).json({ error: 'Title, description, and https:// video link required.' });
  const ref = db.collection('tasks').doc();
  await ref.set({ id: ref.id, title, description, video_url: v.url, active: true, order: 99, created_at_ms: Date.now() });
  res.status(201).json({ message: 'Video task added!' });
});

app.put('/api/admin/tasks/:id', requireAdmin, async (req, res) => {
  const taskId = String(req.params.id), title = String(req.body.title || '').trim(), description = String(req.body.description || '').trim(), v = validateVideoUrl(req.body.video_url);
  if (!title || !description || !v.valid) return res.status(400).json({ error: 'Invalid task details or video URL.' });
  const ref = db.collection('tasks').doc(taskId);
  if (!(await ref.get()).exists) return res.status(404).json({ error: 'Task not found.' });
  await ref.update({ title, description, video_url: v.url, active: Boolean(v.url) });
  res.json({ message: v.url ? 'Video task saved & activated!' : 'Task saved.' });
});

app.patch('/api/admin/tasks/:id/toggle', requireAdmin, async (req, res) => {
  const ref = db.collection('tasks').doc(String(req.params.id)), snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Task not found.' });
  const next = snap.data().active === false;
  if (next && !snap.data().video_url) return res.status(400).json({ error: 'Paste a video link first.' });
  await ref.update({ active: next });
  res.json({ message: `Task ${next ? 'activated' : 'paused'}.` });
});

app.delete('/api/admin/tasks/:id', requireAdmin, async (req, res) => { await db.collection('tasks').doc(String(req.params.id)).delete(); res.json({ message: 'Task deleted.' }); });

app.post('/api/admin/password-resets/:id/generate-code', requireAdmin, async (req, res) => {
  const resetId = String(req.params.id), code = crypto.randomInt(100000, 1000000).toString(), exp = Date.now() + RESET_CODE_TTL_MS;
  try {
    let phone = '', email = '';
    await db.runTransaction(async (tx) => {
      const ref = db.collection('password_resets').doc(resetId), snap = await tx.get(ref);
      if (!snap.exists) throw new Error('NOT_FOUND');
      if (snap.data().status === 'USED') throw new Error('USED');
      phone = snap.data().phone; email = snap.data().email;
      tx.update(ref, { status: 'CODE_SENT', code_hash: sha256(code), attempts: 0, expires_at_ms: exp, issued_by: req.admin.id });
    });
    const whatsappUrl = `https://wa.me/${formatBdWhatsapp(phone)}?text=${encodeURIComponent(`Your My Income password reset code: ${code} (Email: ${email}, 15 min)`)}`;
    res.json({ code, whatsappUrl, message: `Reset code: ${code}` });
  } catch { res.status(400).json({ error: 'Cannot generate code.' }); }
});

app.post('/api/admin/password-resets/:id/reject', requireAdmin, async (req, res) => { await db.collection('password_resets').doc(String(req.params.id)).update({ status: 'REJECTED' }).catch(() => {}); res.json({ message: 'Rejected.' }); });

app.post('/api/admin/deposits/:id/assign-number', requireAdmin, async (req, res) => {
  const depositId = String(req.params.id), num = String(req.body.assigned_number || '').trim();
  if (num.length < 8) return res.status(400).json({ error: 'Enter valid payment number.' });
  try {
    await db.runTransaction(async (tx) => {
      const ref = db.collection('deposits').doc(depositId), snap = await tx.get(ref);
      if (!snap.exists || snap.data().method === 'USDT_SANDBOX' || !['WAITING_NUMBER', 'NUMBER_SENT'].includes(snap.data().status)) throw new Error('ERR');
      tx.update(ref, { assigned_number: num, status: 'NUMBER_SENT' });
    });
    res.json({ message: 'Payment number sent.' });
  } catch { res.status(409).json({ error: 'Cannot assign number.' }); }
});

app.post('/api/admin/deposits/:id/approve', requireAdmin, async (req, res) => {
  const depositId = String(req.params.id);
  try {
    await db.runTransaction(async (tx) => {
      const depRef = db.collection('deposits').doc(depositId), depSnap = await tx.get(depRef);
      if (!depSnap.exists) throw new Error('ERR');
      const d = depSnap.data();
      if (d.status !== 'PENDING' || !d.trx_id) throw new Error('ERR');
      const userRef = db.collection('users').doc(d.user_id);

      if (d.method === 'USDT_SANDBOX') {
        const uSnap = await tx.get(userRef), cur = Number(uSnap.data()?.sandbox_usdt_balance ?? uSnap.data()?.demo_usdt_balance ?? 0);
        tx.update(depRef, { status: 'APPROVED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
        tx.update(userRef, { sandbox_usdt_balance: Number((cur + Number(d.amount)).toFixed(2)) });
        const txRef = db.collection('transactions').doc();
        tx.set(txRef, { id: txRef.id, user_id: d.user_id, type: 'SANDBOX_USDT_DEPOSIT', currency: 'vUSDT', amount: d.amount, status: 'APPROVED', description: `Sandbox USDT approved (Sim-TXID: ${d.trx_id})`, created_at: nowIso(), created_at_ms: Date.now() });
        return;
      }

      const [uSnap, allDeps] = await Promise.all([tx.get(userRef), tx.get(db.collection('deposits').where('user_id', '==', d.user_id))]);
      let prev = 0; allDeps.forEach((doc) => { if (doc.data().method !== 'USDT_SANDBOX' && doc.data().status === 'APPROVED') prev += Number(doc.data().amount || 0); });
      const bal = resolveUserBalances(uSnap.data(), prev), newDep = Number((bal.deposit_balance + Number(d.amount)).toFixed(2));
      tx.update(depRef, { status: 'APPROVED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
      tx.update(userRef, { deposit_balance: newDep, earning_balance: bal.earning_balance, balance: Number((newDep + bal.earning_balance).toFixed(2)) });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: d.user_id, type: 'DEPOSIT', currency: 'BDT', amount: d.amount, status: 'APPROVED', description: `${d.method} deposit approved (TrxID: ${d.trx_id})`, created_at: nowIso(), created_at_ms: Date.now() });
    });
    res.json({ message: 'Deposit approved!' });
  } catch { res.status(409).json({ error: 'Deposit already processed or missing TXID.' }); }
});

app.post('/api/admin/deposits/:id/reject', requireAdmin, async (req, res) => {
  const depositId = String(req.params.id);
  try {
    await db.runTransaction(async (tx) => {
      const depRef = db.collection('deposits').doc(depositId), depSnap = await tx.get(depRef);
      if (!depSnap.exists || !['WAITING_NUMBER', 'NUMBER_SENT', 'PENDING'].includes(depSnap.data().status)) throw new Error('ERR');
      const d = depSnap.data();
      tx.update(depRef, { status: 'REJECTED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: d.user_id, type: d.method === 'USDT_SANDBOX' ? 'SANDBOX_USDT_DEPOSIT' : 'DEPOSIT', currency: d.method === 'USDT_SANDBOX' ? 'vUSDT' : 'BDT', amount: d.amount, status: 'REJECTED', description: `${d.method} deposit #${d.short_id || depositId} rejected`, created_at: nowIso(), created_at_ms: Date.now() });
    });
    res.json({ message: 'Deposit rejected.' });
  } catch { res.status(409).json({ error: 'Already finalized.' }); }
});

app.post('/api/admin/withdrawals/:id/approve', requireAdmin, async (req, res) => {
  const wdId = String(req.params.id);
  try {
    await db.runTransaction(async (tx) => {
      const wdRef = db.collection('withdrawals').doc(wdId), wdSnap = await tx.get(wdRef);
      if (!wdSnap.exists || wdSnap.data().status !== 'PENDING') throw new Error('ERR');
      const w = wdSnap.data();
      tx.update(wdRef, { status: 'APPROVED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: w.user_id, type: w.method === 'USDT_SANDBOX' ? 'SANDBOX_USDT_WITHDRAW' : 'WITHDRAW', currency: w.method === 'USDT_SANDBOX' ? 'vUSDT' : 'BDT', amount: w.amount, status: 'APPROVED', description: `${w.method} withdrawal approved to ${w.account_number}`, created_at: nowIso(), created_at_ms: Date.now() });
    });
    res.json({ message: 'Withdrawal approved.' });
  } catch { res.status(409).json({ error: 'Already processed.' }); }
});

app.post('/api/admin/withdrawals/:id/reject', requireAdmin, async (req, res) => {
  const wdId = String(req.params.id);
  try {
    await db.runTransaction(async (tx) => {
      const wdRef = db.collection('withdrawals').doc(wdId), wdSnap = await tx.get(wdRef);
      if (!wdSnap.exists || wdSnap.data().status !== 'PENDING') throw new Error('ERR');
      const w = wdSnap.data(), userRef = db.collection('users').doc(w.user_id);

      if (w.method === 'USDT_SANDBOX') {
        const uSnap = await tx.get(userRef), cur = Number(uSnap.data()?.sandbox_usdt_balance ?? uSnap.data()?.demo_usdt_balance ?? 0);
        tx.update(wdRef, { status: 'REJECTED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
        tx.update(userRef, { sandbox_usdt_balance: Number((cur + Number(w.amount)).toFixed(2)) });
        const txRef = db.collection('transactions').doc();
        tx.set(txRef, { id: txRef.id, user_id: w.user_id, type: 'SANDBOX_USDT_REFUND', currency: 'vUSDT', amount: w.amount, status: 'COMPLETED', description: 'Refunded rejected Sandbox USDT withdrawal', created_at: nowIso(), created_at_ms: Date.now() });
        return;
      }

      const [uSnap, depSnap] = await Promise.all([tx.get(userRef), tx.get(db.collection('deposits').where('user_id', '==', w.user_id))]);
      let prev = 0; depSnap.forEach((d) => { if (d.data().method !== 'USDT_SANDBOX' && d.data().status === 'APPROVED') prev += Number(d.data().amount || 0); });
      const bal = resolveUserBalances(uSnap.data(), prev), newEarn = Number((bal.earning_balance + Number(w.amount)).toFixed(2));
      tx.update(wdRef, { status: 'REJECTED', reviewed_by: req.admin.id, reviewed_at: nowIso() });
      tx.update(userRef, { deposit_balance: bal.deposit_balance, earning_balance: newEarn, balance: Number((bal.deposit_balance + newEarn).toFixed(2)) });
      const txRef = db.collection('transactions').doc();
      tx.set(txRef, { id: txRef.id, user_id: w.user_id, type: 'WITHDRAW_REFUND', currency: 'BDT', amount: w.amount, status: 'COMPLETED', description: `Refunded rejected ${w.method} withdrawal`, created_at: nowIso(), created_at_ms: Date.now() });
    });
    res.json({ message: 'Withdrawal rejected and refunded.' });
  } catch { res.status(409).json({ error: 'Already processed.' }); }
});

app.put('/api/admin/payment-numbers', requireAdmin, async (req, res) => {
  const { admin_whatsapp, bkash_number, nagad_number } = req.body;
  if (!admin_whatsapp || !bkash_number || !nagad_number) return res.status(400).json({ error: 'All numbers required.' });
  await db.collection('settings').doc('main').set({ admin_whatsapp: String(admin_whatsapp).trim(), bkash_number: String(bkash_number).trim(), nagad_number: String(nagad_number).trim() }, { merge: true });
  res.json({ message: 'Numbers updated.' });
});

app.listen(PORT, () => console.log(`My Income (Sandbox Simulation) running on port ${PORT}`));
