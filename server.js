// Multi-account verify service. ENV: DATABASE_URL (Neon), BOT_TOKEN, STATUS_KEY
const express = require('express'), crypto = require('crypto'), path = require('path'), { Pool } = require('pg');
const app = express();
app.use(express.json());
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false }, max: 3 });
const q = (t, p) => pool.query(t, p);
const BOT = process.env.BOT_TOKEN, KEY = process.env.STATUS_KEY || '';
const MSG = 'Multiple accounts detected. Your account has been banned.';
const sha = v => crypto.createHash('sha256').update(String(v)).digest('hex');
const tg = (m, b) => fetch(`https://api.telegram.org/bot${BOT}/${m}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).catch(() => {});
const wrap = f => (req, res) => f(req, res).catch(e => { console.log(e.message); res.status(500).json({ error: 'Server error: ' + (e.code || 'check Vercel logs') }); });

let ready;
const init = () => ready || (ready = q(`
CREATE TABLE IF NOT EXISTS v_devices(user_id BIGINT PRIMARY KEY, device_hash TEXT NOT NULL DEFAULT '', exempt BOOL NOT NULL DEFAULT false, first_seen TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS v_bans(id BIGINT PRIMARY KEY, reason TEXT, created_at TIMESTAMPTZ DEFAULT now());`).catch(e => { ready = null; throw e; }));

// Telegram signature check
function verify(initData) {
  if (!initData) return null;
  const p = new URLSearchParams(initData), hash = p.get('hash'); p.delete('hash');
  const str = [...p].map(([k, v]) => k + '=' + v).sort().join('\n');
  const key = crypto.createHmac('sha256', 'WebAppData').update(BOT).digest();
  if (crypto.createHmac('sha256', key).update(str).digest('hex') !== hash) return null;
  if (Date.now() / 1000 - Number(p.get('auth_date')) > 86400) return null;
  return JSON.parse(p.get('user'));
}

const banned = async id => (await q('SELECT 1 FROM v_bans WHERE id=$1', [id])).rowCount > 0;

// The first account on a device is kept; newer ones are banned
async function multiCheck(id, device) {
  if (await banned(id)) return true;
  const dh = sha(device);
  const me = (await q('INSERT INTO v_devices(user_id,device_hash) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET device_hash=$2 RETURNING first_seen, exempt', [id, dh])).rows[0];
  if (me.exempt) return false;
  const older = await q('SELECT 1 FROM v_devices WHERE device_hash=$1 AND user_id<>$2 AND first_seen<$3 LIMIT 1', [dh, id, me.first_seen]);
  if (!older.rowCount) return false;
  await q('INSERT INTO v_bans(id,reason) VALUES($1,$2) ON CONFLICT(id) DO NOTHING', [id, MSG]);
  return true;
}

// Main menu, same as the bot's main_menu command
async function sendMenu(u) {
  const name = String(u.first_name || 'User').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const em = (id, e) => `<tg-emoji emoji-id="${id}">${e}</tg-emoji>`;
  const text = `${em('5859691201250201986', '👋')} <b>Welcome ${name}!</b>\n\n${em('5456140674028019486', '🎯')} <b>Main Menu</b>\n\nChoose an option below and <b>earn more Birr</b>:`;
  const rows = fancy => [
    [['Balance', 'success', '6190336264940559752'], ['Referrals', 'primary', '5944970130554359187']],
    [['Withdrawal', 'danger', '6053003027793578665'], ['Set Wallet', 'success', '5424818078833715060']]
  ].map(r => r.map(([t, style, icon]) => fancy ? { text: t, style, icon_custom_emoji_id: icon } : { text: t }));
  const send = fancy => tg('sendMessage', { chat_id: u.id, text, parse_mode: 'HTML', reply_markup: { keyboard: rows(fancy), resize_keyboard: true } });
  const r = await send(true);
  if (!r || !r.ok) await send(false);
}

app.post('/api/verify', wrap(async (req, res) => {
  const missing = ['DATABASE_URL', 'BOT_TOKEN'].filter(k => !process.env[k]);
  if (missing.length) return res.status(500).json({ error: 'Missing: ' + missing.join(', ') });
  await init();
  const u = verify(req.headers['x-init']);
  if (!u) return res.status(401).json({ error: 'Open this page from the bot.' });
  const device = String(req.headers['x-device'] || '').trim().slice(0, 100);
  if (!device) return res.status(400).json({ error: 'Please reload.' });
  const bad = await multiCheck(u.id, device);
  // No "Verified" message: open the main menu directly
  if (bad) await tg('sendMessage', { chat_id: u.id, text: '🚫 ' + MSG, reply_markup: { remove_keyboard: true } });
  else await sendMenu(u);
  res.json({ banned: bad });
}));

app.get('/api/status', wrap(async (req, res) => {
  if (!KEY || req.query.key !== KEY) return res.status(403).json({ error: 'Forbidden' });
  await init();
  const id = Number(req.query.id) || 0;
  const status = await banned(id) ? 'banned' : (await q('SELECT 1 FROM v_devices WHERE user_id=$1', [id])).rowCount ? 'verified' : 'unverified';
  res.json({ status, verified: status === 'verified' });
}));

app.get(['/', '/index.html'], (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
module.exports = app;
if (require.main === module) app.listen(process.env.PORT || 3000);
