require('dotenv').config();
const express = require('express');
const axios = require('axios');
const cron = require('node-cron');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const PORT = Number(process.env.PORT || 3000);
const AUTH_SECRET = process.env.AUTH_SECRET || 'k-smm-dev-secret-change-me';

const db = new sqlite3.Database('./smm_fullauto.db');

const runAsync = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve(this);
    });
  });

const getAsync = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });

const allAsync = (sql, params = []) =>
  new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, key] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload) {
  const exp = Date.now() + 1000 * 60 * 60 * 24 * 7;
  const data = Buffer.from(JSON.stringify({ ...payload, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  if (!parsed.exp || Date.now() > parsed.exp) return null;
  return parsed;
}

function normalizeCategory(rawCat = '') {
  const c = String(rawCat).toLowerCase();
  if (c.includes('insta') || c.includes('인스타')) return '인스타그램';
  if (c.includes('youtube') || c.includes('유튜브')) return '유튜브';
  if (c.includes('tiktok') || c.includes('틱톡')) return '틱톡';
  if (c.includes('naver') || c.includes('네이버') || c.includes('블로그') || c.includes('플레이스')) return '네이버';
  if (c.includes('facebook') || c.includes('페북') || c.includes('페이스북')) return '페이스북';
  if (c.includes('store') || c.includes('스토어') || c.includes('쿠팡')) return '스마트스토어';
  if (c.includes('kakao') || c.includes('카카오')) return '카카오톡';
  if (c.includes('telegram') || c.includes('텔레그램')) return '텔레그램';
  if (c.includes('google') || c.includes('구글') || c.includes('seo')) return '구글';
  if (c.includes('thread') || c.includes('스레드')) return '스레드';
  return rawCat || '기타';
}

async function writeLog(level, type, message, meta = null) {
  await runAsync(
    `INSERT INTO automation_logs (level, type, message, meta) VALUES (?, ?, ?, ?)`,
    [level, type, message, meta ? JSON.stringify(meta).slice(0, 2000) : null]
  );
}

async function writeLedger(userId, type, deltaKrw, balanceAfter, memo) {
  await runAsync(
    `INSERT INTO point_ledger (user_id, type, delta_krw, balance_after, memo) VALUES (?, ?, ?, ?, ?)`,
    [userId, type, deltaKrw, balanceAfter, memo]
  );
}

async function initDb() {
  await runAsync(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    balance INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS services (
    service_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    raw_category TEXT,
    cost_usd REAL DEFAULT 0,
    cost_krw INTEGER NOT NULL,
    price_krw INTEGER NOT NULL,
    min INTEGER NOT NULL,
    max INTEGER NOT NULL,
    enabled INTEGER DEFAULT 1,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    provider_order_id TEXT NOT NULL,
    service_id INTEGER NOT NULL,
    service_name TEXT NOT NULL,
    link TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    cost_krw INTEGER NOT NULL,
    charge_krw INTEGER NOT NULL,
    refunded_krw INTEGER DEFAULT 0,
    status TEXT DEFAULT 'Pending',
    remains INTEGER DEFAULT 0,
    is_mock INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS deposits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    depositor_name TEXT NOT NULL,
    amount INTEGER NOT NULL,
    status TEXT DEFAULT 'Pending',
    matched_raw TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS point_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    delta_krw INTEGER NOT NULL,
    balance_after INTEGER NOT NULL,
    memo TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  await runAsync(`CREATE TABLE IF NOT EXISTS automation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL,
    type TEXT NOT NULL,
    message TEXT NOT NULL,
    meta TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  const defaultSettings = {
    provider_mode: 'mock',
    provider_api_url: '',
    provider_api_key: '',
    margin_multiplier: '1.4',
    usd_to_krw: '1420',
    auto_sync_enabled: '1',
    webhook_secret: 'my_super_secret_token_1234',
    bank_info: '국민은행 123456-78-901234 (예금주: 팔로우미)',
    notice_text: '전 상품 무재고 API 자동 발주 · 취소/부분완료 시 포인트 자동 환불'
  };

  for (const [k, v] of Object.entries(defaultSettings)) {
    await runAsync(`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`, [k, v]);
  }

  const adminUser = process.env.ADMIN_INIT_USER || 'admin';
  const adminPass = process.env.ADMIN_INIT_PASS || 'admin1234!';
  const existingAdmin = await getAsync(`SELECT id FROM users WHERE username = ?`, [adminUser]);
  if (!existingAdmin) {
    const res = await runAsync(
      `INSERT INTO users (username, password_hash, role, balance) VALUES (?, ?, 'admin', 500000)`,
      [adminUser, hashPassword(adminPass)]
    );
    await writeLedger(res.lastID, 'BONUS', 500000, 500000, '초기 관리자 예치금 지급');
  }

  const svcCount = await getAsync(`SELECT COUNT(*) AS cnt FROM services`);
  if (!svcCount || svcCount.cnt === 0) {
    await seedMockServices(1.4, 1420);
  }
}

async function getSettingsMap() {
  const rows = await allAsync(`SELECT key, value FROM settings`);
  const map = {};
  for (const r of rows) map[r.key] = r.value;
  return map;
}

async function seedMockServices(margin, usdRate) {
  const samples = [
    { service: 101, name: '인스타그램 한국인 팔로워 [최고품질 / 이탈률 1% 미만 / 30일 리필]', category: '인스타그램', rate: 0.85, min: 50, max: 20000 },
    { service: 102, name: '인스타그램 릴스 조회수 [초고속 시작 / 노출 최적화]', category: '인스타그램', rate: 0.12, min: 100, max: 500000 },
    { service: 201, name: '유튜브 한국인 구독자 [안정적 유입 / 유지 보장]', category: '유튜브', rate: 4.5, min: 50, max: 10000 },
    { service: 202, name: '유튜브 쇼츠 조회수 [알고리즘 부스트]', category: '유튜브', rate: 0.35, min: 500, max: 1000000 },
    { service: 301, name: '틱톡 한국인 조회수 [즉시 시작]', category: '틱톡', rate: 0.08, min: 500, max: 1000000 },
    { service: 401, name: '네이버 블로그 체류 트래픽 [일일 분산 유입]', category: '네이버', rate: 1.8, min: 100, max: 50000 },
    { service: 501, name: '페이스북 게시물 좋아요 [실유저 패턴]', category: '페이스북', rate: 0.6, min: 50, max: 30000 },
    { service: 601, name: '스마트스토어 상품 클릭 트래픽 [모바일/PC]', category: '스마트스토어', rate: 2.2, min: 100, max: 50000 },
    { service: 701, name: '카카오톡 채널 친구 추가 [안정형]', category: '카카오톡', rate: 5.0, min: 50, max: 5000 },
    { service: 801, name: '텔레그램 채널 멤버 [비이탈형]', category: '텔레그램', rate: 1.1, min: 100, max: 50000 },
    { service: 901, name: '구글 검색 노출 트래픽 [SEO 보조]', category: '구글', rate: 1.4, min: 100, max: 50000 },
    { service: 1001, name: '스레드 팔로워 [BEST / 한국인 혼합]', category: '스레드', rate: 2.8, min: 50, max: 10000 }
  ];

  for (const s of samples) {
    const costKrw = Math.max(10, Math.ceil(s.rate * usdRate));
    const priceKrw = Math.max(costKrw + 10, Math.ceil(costKrw * margin));
    await runAsync(
      `INSERT OR REPLACE INTO services
       (service_id, name, category, raw_category, cost_usd, cost_krw, price_krw, min, max, enabled, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)`,
      [s.service, s.name, normalizeCategory(s.category), s.category, s.rate, costKrw, priceKrw, s.min, s.max]
    );
  }
}

async function callProviderApi(settings, params) {
  if (settings.provider_mode !== 'live' || !settings.provider_api_url || !settings.provider_api_key) {
    throw new Error('LIVE_MODE_NOT_CONFIGURED');
  }
  const form = new URLSearchParams();
  form.append('key', settings.provider_api_key.trim());
  for (const [k, v] of Object.entries(params)) {
    form.append(k, String(v));
  }
  const res = await axios.post(settings.provider_api_url.trim(), form, {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    timeout: 20000
  });
  return res.data;
}

function attachAuth(req, _res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  req.authUser = verifyToken(token);
  next();
}

function requireAuth(req, res, next) {
  if (!req.authUser) return res.status(401).json({ error: '로그인이 필요합니다.' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.authUser || req.authUser.role !== 'admin') {
    return res.status(403).json({ error: '관리자 권한이 필요합니다.' });
  }
  next();
}

app.use(attachAuth);

app.post('/api/auth/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!/^[a-zA-Z0-9_]{4,20}$/.test(username)) {
      return res.status(400).json({ error: '아이디는 영문/숫자/밑줄 4~20자여야 합니다.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: '비밀번호는 6자 이상이어야 합니다.' });
    }
    const exists = await getAsync(`SELECT id FROM users WHERE username = ?`, [username]);
    if (exists) return res.status(409).json({ error: '이미 사용 중인 아이디입니다.' });

    const inserted = await runAsync(
      `INSERT INTO users (username, password_hash, role, balance) VALUES (?, ?, 'user', 0)`,
      [username, hashPassword(password)]
    );
    const token = signToken({ id: inserted.lastID, username, role: 'user' });
    res.json({ success: true, token, user: { id: inserted.lastID, username, role: 'user', balance: 0 } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const user = await getAsync(`SELECT * FROM users WHERE username = ?`, [username]);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: '아이디 또는 비밀번호가 일치하지 않습니다.' });
    }
    const token = signToken({ id: user.id, username: user.username, role: user.role });
    res.json({
      success: true,
      token,
      user: { id: user.id, username: user.username, role: user.role, balance: user.balance }
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/me', requireAuth, async (req, res) => {
  const user = await getAsync(`SELECT id, username, role, balance FROM users WHERE id = ?`, [req.authUser.id]);
  if (!user) return res.status(404).json({ error: '사용자를 찾을 수 없습니다.' });
  res.json(user);
});

app.get('/api/public-config', async (_req, res) => {
  const s = await getSettingsMap();
  res.json({
    provider_mode: s.provider_mode,
    bank_info: s.bank_info,
    notice_text: s.notice_text
  });
});

app.get('/api/services', async (_req, res) => {
  const rows = await allAsync(`SELECT * FROM services WHERE enabled = 1 ORDER BY category, price_krw ASC`);
  res.json(rows);
});

app.post('/api/orders', requireAuth, async (req, res) => {
  const userId = req.authUser.id;
  const serviceId = Number(req.body.service_id);
  const link = String(req.body.link || '').trim();
  const quantity = Number(req.body.quantity);

  if (!serviceId || !/^https?:\/\//i.test(link) || !Number.isFinite(quantity) || quantity <= 0) {
    return res.status(400).json({ error: '서비스, 올바른 URL, 수량을 정확히 입력하세요.' });
  }

  const service = await getAsync(`SELECT * FROM services WHERE service_id = ? AND enabled = 1`, [serviceId]);
  if (!service) return res.status(404).json({ error: '존재하지 않는 서비스입니다.' });
  if (quantity < service.min || quantity > service.max) {
    return res.status(400).json({ error: `수량은 ${service.min} ~ ${service.max} 사이여야 합니다.` });
  }

  const chargeKrw = Math.max(10, Math.ceil((service.price_krw / 1000) * quantity));
  const costKrw = Math.max(1, Math.ceil((service.cost_krw / 1000) * quantity));
  const settings = await getSettingsMap();

  await runAsync('BEGIN IMMEDIATE');
  let newBalance = 0;
  try {
    const user = await getAsync(`SELECT balance FROM users WHERE id = ?`, [userId]);
    if (!user || user.balance < chargeKrw) {
      await runAsync('ROLLBACK');
      return res.status(400).json({ error: `잔액이 부족합니다. (필요: ₩ ${chargeKrw.toLocaleString()})` });
    }
    newBalance = user.balance - chargeKrw;
    await runAsync(`UPDATE users SET balance = ? WHERE id = ?`, [newBalance, userId]);
    await writeLedger(userId, 'ORDER', -chargeKrw, newBalance, `주문 차감: ${service.name} (${quantity}개)`);
    await runAsync('COMMIT');
  } catch (e) {
    await runAsync('ROLLBACK').catch(() => {});
    return res.status(500).json({ error: '잔액 처리 오류: ' + e.message });
  }

  let providerOrderId = '';
  let isMock = 0;
  try {
    if (settings.provider_mode === 'live') {
      const apiRes = await callProviderApi(settings, {
        action: 'add',
        service: service.service_id,
        link,
        quantity
      });
      if (!apiRes || !apiRes.order) {
        throw new Error(apiRes?.error || '도매처 주문번호 반환 실패');
      }
      providerOrderId = String(apiRes.order);
    } else {
      isMock = 1;
      providerOrderId = 'MOCK-' + Date.now().toString().slice(-7);
    }
  } catch (apiErr) {
    await runAsync('BEGIN IMMEDIATE');
    try {
      const u = await getAsync(`SELECT balance FROM users WHERE id = ?`, [userId]);
      const refundedBal = (u ? u.balance : 0) + chargeKrw;
      await runAsync(`UPDATE users SET balance = ? WHERE id = ?`, [refundedBal, userId]);
      await writeLedger(userId, 'REFUND', chargeKrw, refundedBal, `도매 발주 실패 자동 환불: ${apiErr.message}`);
      await runAsync('COMMIT');
    } catch (_) {
      await runAsync('ROLLBACK').catch(() => {});
    }
    await writeLog('ERROR', 'ORDER', `발주 실패 및 자동 환불 (₩${chargeKrw})`, { error: apiErr.message, serviceId });
    return res.status(502).json({ error: `도매처 발주 실패로 전액 환불되었습니다: ${apiErr.message}` });
  }

  const inserted = await runAsync(
    `INSERT INTO orders
     (user_id, provider_order_id, service_id, service_name, link, quantity, cost_krw, charge_krw, status, remains, is_mock)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?)`,
    [userId, providerOrderId, service.service_id, service.name, link, quantity, costKrw, chargeKrw, quantity, isMock]
  );

  await writeLog('INFO', 'ORDER', `주문 #${inserted.lastID} 발주 완료 (${providerOrderId})`, { chargeKrw, costKrw });
  res.json({
    success: true,
    order_id: inserted.lastID,
    provider_order_id: providerOrderId,
    charge_krw: chargeKrw,
    balance_after: newBalance
  });
});

app.get('/api/orders', requireAuth, async (req, res) => {
  const rows =
    req.authUser.role === 'admin'
      ? await allAsync(`SELECT * FROM orders ORDER BY id DESC LIMIT 200`)
      : await allAsync(`SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 200`, [req.authUser.id]);
  res.json(rows);
});

app.get('/api/ledger', requireAuth, async (req, res) => {
  const rows = await allAsync(
    `SELECT * FROM point_ledger WHERE user_id = ? ORDER BY id DESC LIMIT 100`,
    [req.authUser.id]
  );
  res.json(rows);
});

app.post('/api/deposits', requireAuth, async (req, res) => {
  const depositorName = String(req.body.depositor_name || '').trim();
  const amount = Number(req.body.amount);
  if (!depositorName || !Number.isFinite(amount) || amount < 1000) {
    return res.status(400).json({ error: '입금자명과 1,000원 이상의 금액을 입력하세요.' });
  }
  const inserted = await runAsync(
    `INSERT INTO deposits (user_id, depositor_name, amount, status) VALUES (?, ?, ?, 'Pending')`,
    [req.authUser.id, depositorName, Math.floor(amount)]
  );
  res.json({ success: true, deposit_id: inserted.lastID });
});

app.get('/api/deposits', requireAuth, async (req, res) => {
  const rows =
    req.authUser.role === 'admin'
      ? await allAsync(`SELECT * FROM deposits ORDER BY id DESC LIMIT 100`)
      : await allAsync(`SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 100`, [req.authUser.id]);
  res.json(rows);
});

app.post('/api/webhook/deposit', async (req, res) => {
  try {
    const settings = await getSettingsMap();
    const secret = String(req.body.secret || req.headers['x-webhook-secret'] || '');
    if (secret !== settings.webhook_secret) {
      return res.status(403).json({ error: '유효하지 않은 Webhook 토큰입니다.' });
    }

    let amount = Number(req.body.amount || 0);
    let depositorName = String(req.body.depositor_name || '').trim();
    const message = String(req.body.message || '');

    if (message && (!amount || !depositorName)) {
      const amtMatch = message.match(/([\d,]+)\s*원/);
      if (amtMatch && !amount) amount = Number(amtMatch[1].replace(/,/g, ''));
      const nameMatch = message.match(/원\s+([가-힣a-zA-Z0-9_]+)/);
      if (nameMatch && !depositorName) depositorName = nameMatch[1].trim();
    }

    if (!amount || !depositorName) {
      return res.status(400).json({ error: '입금자명 또는 금액 파싱 실패' });
    }

    await runAsync('BEGIN IMMEDIATE');
    const deposit = await getAsync(
      `SELECT * FROM deposits WHERE depositor_name = ? AND amount = ? AND status = 'Pending' ORDER BY id ASC LIMIT 1`,
      [depositorName, amount]
    );
    if (!deposit) {
      await runAsync('ROLLBACK');
      await writeLog('WARN', 'DEPOSIT', `미매칭 입금 알림: ${depositorName} / ${amount}원`);
      return res.json({ matched: false, message: '대기 중인 입금 신청과 일치하지 않습니다.' });
    }

    const user = await getAsync(`SELECT balance FROM users WHERE id = ?`, [deposit.user_id]);
    const nextBal = (user ? user.balance : 0) + deposit.amount;
    await runAsync(
      `UPDATE deposits SET status = 'Completed', matched_raw = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [message || `${depositorName}:${amount}`, deposit.id]
    );
    await runAsync(`UPDATE users SET balance = ? WHERE id = ?`, [nextBal, deposit.user_id]);
    await writeLedger(deposit.user_id, 'DEPOSIT', deposit.amount, nextBal, `무통장 자동 충전 (${depositorName})`);
    await runAsync('COMMIT');

    await writeLog('INFO', 'DEPOSIT', `입금 자동 충전 완료: ${depositorName} ₩${deposit.amount.toLocaleString()}`);
    res.json({ matched: true, deposit_id: deposit.id, balance_after: nextBal });
  } catch (e) {
    await runAsync('ROLLBACK').catch(() => {});
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/admin/settings', requireAdmin, async (_req, res) => {
  const s = await getSettingsMap();
  res.json({
    ...s,
    provider_api_key_masked: s.provider_api_key
      ? `${s.provider_api_key.slice(0, 4)}••••${s.provider_api_key.slice(-4)}`
      : ''
  });
});

app.post('/api/admin/settings', requireAdmin, async (req, res) => {
  try {
    const allowed = [
      'provider_mode',
      'provider_api_url',
      'provider_api_key',
      'margin_multiplier',
      'usd_to_krw',
      'auto_sync_enabled',
      'webhook_secret',
      'bank_info',
      'notice_text'
    ];
    for (const key of allowed) {
      if (req.body[key] === undefined) continue;
      const val = String(req.body[key]).trim();
      if (key === 'provider_api_key' && (val === '' || val.includes('••••'))) continue;
      await runAsync(`INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)`, [key, val]);
    }

    if (req.body.reprice_existing) {
      const s = await getSettingsMap();
      const margin = Math.max(1.0, Number(s.margin_multiplier || 1.4));
      const rate = Math.max(1, Number(s.usd_to_krw || 1420));
      const services = await allAsync(`SELECT service_id, cost_usd, cost_krw FROM services`);
      for (const svc of services) {
        const costKrw = svc.cost_usd > 0 ? Math.max(10, Math.ceil(svc.cost_usd * rate)) : svc.cost_krw;
        const priceKrw = Math.max(costKrw + 10, Math.ceil(costKrw * margin));
        await runAsync(`UPDATE services SET cost_krw = ?, price_krw = ?, updated_at = CURRENT_TIMESTAMP WHERE service_id = ?`, [
          costKrw,
          priceKrw,
          svc.service_id
        ]);
      }
    }

    await writeLog('INFO', 'ADMIN', '도매 API 및 자동화 설정 저장 완료');
    res.json({ success: true, message: '설정이 저장되었습니다.' });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

async function syncServicesFromProvider() {
  const s = await getSettingsMap();
  const margin = Math.max(1.0, Number(s.margin_multiplier || 1.4));
  const rate = Math.max(1, Number(s.usd_to_krw || 1420));

  if (s.provider_mode !== 'live') {
    await seedMockServices(margin, rate);
    await writeLog('INFO', 'SYNC', '테스트(MOCK) 도매 상품 동기화 완료');
    return { count: 12, mode: 'mock' };
  }

  const list = await callProviderApi(s, { action: 'services' });
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error('도매처에서 상품 목록을 반환하지 않았습니다.');
  }

  await runAsync('BEGIN IMMEDIATE');
  try {
    await runAsync(`UPDATE services SET enabled = 0`);
    let count = 0;
    for (const item of list) {
      const sid = Number(item.service);
      const costUsd = Number(item.rate || 0);
      if (!sid || !Number.isFinite(costUsd)) continue;
      const costKrw = Math.max(10, Math.ceil(costUsd * rate));
      const priceKrw = Math.max(costKrw + 10, Math.ceil(costKrw * margin));
      const rawCat = String(item.category || '기타');
      const cat = normalizeCategory(rawCat);
      await runAsync(
        `INSERT OR REPLACE INTO services
         (service_id, name, category, raw_category, cost_usd, cost_krw, price_krw, min, max, enabled, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)`,
        [
          sid,
          String(item.name || `서비스 #${sid}`),
          cat,
          rawCat,
          costUsd,
          costKrw,
          priceKrw,
          Number(item.min || 10),
          Number(item.max || 100000)
        ]
      );
      count++;
    }
    await runAsync('COMMIT');
    await writeLog('INFO', 'SYNC', `실시간 도매 상품 ${count}개 동기화 완료 (마진 x${margin}, 환율 ${rate})`);
    return { count, mode: 'live' };
  } catch (e) {
    await runAsync('ROLLBACK').catch(() => {});
    throw e;
  }
}

app.post('/api/admin/sync-services', requireAdmin, async (_req, res) => {
  try {
    const r = await syncServicesFromProvider();
    res.json({ success: true, ...r, message: `${r.count}개 상품 동기화 완료 (${r.mode.toUpperCase()})` });
  } catch (e) {
    await writeLog('ERROR', 'SYNC', `상품 동기화 실패: ${e.message}`);
    res.status(502).json({ error: e.message });
  }
});

async function syncOrdersFromProvider() {
  const s = await getSettingsMap();
  const activeOrders = await allAsync(
    `SELECT * FROM orders WHERE status IN ('Pending', 'In progress', 'Processing')`
  );
  let updated = 0;

  for (const order of activeOrders) {
    let nextStatus = order.status;
    let remains = order.remains;

    if (s.provider_mode !== 'live' || order.is_mock) {
      const ageSec = (Date.now() - new Date(order.created_at).getTime()) / 1000;
      if (ageSec > 25) {
        nextStatus = 'Completed';
        remains = 0;
      } else if (ageSec > 8) {
        nextStatus = 'In progress';
        remains = Math.max(0, Math.floor(order.quantity * 0.4));
      }
    } else {
      try {
        const st = await callProviderApi(s, { action: 'status', order: order.provider_order_id });
        if (!st || !st.status) continue;
        nextStatus = String(st.status);
        remains = Math.max(0, Number(st.remains ?? order.remains));
      } catch (e) {
        await writeLog('WARN', 'CRON', `주문 #${order.id} 상태 조회 실패: ${e.message}`);
        continue;
      }
    }

    if (nextStatus !== order.status || remains !== order.remains) {
      await runAsync(
        `UPDATE orders SET status = ?, remains = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
        [nextStatus, remains, order.id]
      );
      updated++;

      const refundableMax = Math.max(0, order.charge_krw - order.refunded_krw);
      let refundAmt = 0;
      if (nextStatus === 'Canceled' || nextStatus === 'Refunded') {
        refundAmt = refundableMax;
      } else if (nextStatus === 'Partial' && remains > 0 && order.quantity > 0) {
        const calc = Math.floor((order.charge_krw / order.quantity) * remains);
        refundAmt = Math.min(refundableMax, Math.max(0, calc));
      }

      if (refundAmt > 0) {
        await runAsync('BEGIN IMMEDIATE');
        try {
          const u = await getAsync(`SELECT balance FROM users WHERE id = ?`, [order.user_id]);
          const nextBal = (u ? u.balance : 0) + refundAmt;
          await runAsync(`UPDATE users SET balance = ? WHERE id = ?`, [nextBal, order.user_id]);
          await runAsync(`UPDATE orders SET refunded_krw = refunded_krw + ? WHERE id = ?`, [refundAmt, order.id]);
          await writeLedger(order.user_id, 'REFUND', refundAmt, nextBal, `주문 #${order.id} (${nextStatus}) 자동 환불`);
          await runAsync('COMMIT');
        } catch (_) {
          await runAsync('ROLLBACK').catch(() => {});
        }
      }
    }
  }

  return { checked: activeOrders.length, updated };
}

app.post('/api/admin/sync-orders', requireAdmin, async (_req, res) => {
  try {
    const r = await syncOrdersFromProvider();
    res.json({ success: true, ...r, message: `${r.checked}건 점검, ${r.updated}건 업데이트` });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('/api/admin/logs', requireAdmin, async (_req, res) => {
  const rows = await allAsync(`SELECT * FROM automation_logs ORDER BY id DESC LIMIT 100`);
  res.json(rows);
});

app.get('/api/admin/stats', requireAdmin, async (_req, res) => {
  const users = await getAsync(`SELECT COUNT(*) AS cnt, COALESCE(SUM(balance),0) AS total_balance FROM users`);
  const orders = await getAsync(
    `SELECT COUNT(*) AS cnt, COALESCE(SUM(charge_krw),0) AS revenue, COALESCE(SUM(cost_krw),0) AS cost, COALESCE(SUM(refunded_krw),0) AS refunded FROM orders`
  );
  const pendingDeposits = await getAsync(`SELECT COUNT(*) AS cnt FROM deposits WHERE status = 'Pending'`);
  res.json({
    users: users.cnt,
    total_balance: users.total_balance,
    orders: orders.cnt,
    revenue: orders.revenue,
    cost: orders.cost,
    refunded: orders.refunded,
    profit: orders.revenue - orders.cost - orders.refunded,
    pending_deposits: pendingDeposits.cnt
  });
});

cron.schedule('*/3 * * * *', async () => {
  const s = await getSettingsMap();
  if (s.auto_sync_enabled !== '1') return;
  await syncOrdersFromProvider().catch(() => {});
});

cron.schedule('0 4 * * *', async () => {
  const s = await getSettingsMap();
  if (s.auto_sync_enabled !== '1') return;
  await syncServicesFromProvider().catch(() => {});
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`K-SMM 풀오토 패널 실행 중: http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error('DB 초기화 실패:', err);
    process.exit(1);
  });