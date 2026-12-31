const crypto = require('crypto');
const { BOT_TOKEN } = process.env;
const DB = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const KEY = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(...cmd) {
  const r = await fetch(DB, { method: 'POST', headers: { Authorization: `Bearer ${KEY}` }, body: JSON.stringify(cmd) });
  const d = await r.json();
  if (d.error) throw new Error(d.error);
  return d.result;
}

// Telegram signature check, so nobody can fake a user ID
function getUser(initData) {
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  p.delete('hash');
  const text = [...p].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const mine = crypto.createHmac('sha256', secret).update(text).digest('hex');
  const fresh = Date.now() / 1000 - Number(p.get('auth_date')) < 3600;
  return mine === hash && fresh ? JSON.parse(p.get('user')) : null;
}

module.exports = async (req, res) => {
  // GET is used by the bot's /menu command
  if (req.method === 'GET') {
    const id = String(req.query.user || '');
    if (await redis('GET', `ban:${id}`)) return res.send('banned');
    return res.send((await redis('GET', `ok:${id}`)) ? 'ok' : 'unverified');
  }
  const { initData, device } = req.body || {};
  const user = initData && getUser(initData);
  if (!user || !/^[0-9a-f-]{36}$/.test(device || '')) return res.status(401).json({ error: 'invalid' });

  const id = String(user.id);
  await redis('SET', `device:${device}`, id, 'NX');   // first account owns the device
  const banned = (await redis('GET', `device:${device}`)) !== id || !!(await redis('GET', `ban:${id}`));
  await redis('SET', `${banned ? 'ban' : 'ok'}:${id}`, '1');

  await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: user.id,
      text: banned ? '🚫 Multi account detected. You are banned.' : '✅ Verified!',
      reply_markup: banned ? undefined : { inline_keyboard: [[{ text: '🏠 Main menu', callback_data: '/menu' }]] },
    }),
  });
  res.json({ banned });
};
