'use strict';

/* =====================================================================
 * NEBULA 仮想経済アプリ / Render・Node.js バックエンド
 * ---------------------------------------------------------------------
 * このファイルが担当すること
 *  1. ブラウザからのAPIリクエストを受け取る
 *  2. ログイン状態・入力値・画像サイズなどを検査する
 *  3. Google Apps Scriptへ安全に処理を依頼する
 *  4. エスクロー期限切れの確認を定期的に行う
 *
 * 注意：ポイントは学習用の仮想値です。現金化や現実の金融商品は扱いません。
 * ===================================================================== */

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');

const app = express();

// Renderの環境変数。どれかが不足している場合は、危険な設定で起動しない。
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || '';
const GAS_URL = process.env.GAS_URL || '';
const GAS_SECRET = process.env.GAS_SECRET || '';
const ESCROW_HOURS = Number(process.env.ESCROW_HOURS || 72);
const MAX_AD_BYTES = 2 * 1024 * 1024; // GASへ送る広告画像を2MB以下に制限する。

if (JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRETには32文字以上のランダムな文字列を設定してください。');
}
if (!GAS_URL.startsWith('https://script.google.com/macros/s/')) {
  throw new Error('GAS_URLにはデプロイしたGoogle Apps ScriptのHTTPS /exec URLを設定してください。');
}
if (GAS_SECRET.length < 24) {
  throw new Error('GAS_SECRETには24文字以上の共有秘密文字列を設定してください。');
}
if (!Number.isFinite(ESCROW_HOURS) || ESCROW_HOURS < 1 || ESCROW_HOURS > 720) {
  throw new Error('ESCROW_HOURSは1〜720時間に設定してください。');
}

app.disable('x-powered-by');
app.set('trust proxy', 1); // Renderのリバースプロキシ配下で動かす設定。
app.use(express.json({ limit: '3mb' })); // 広告画像を含むJSONの最大サイズ。

// ブラウザ側でキャッシュされた古いHTMLが残りにくいようにする。
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (req.path === '/' || req.path.endsWith('.html')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// 同じNode.jsサーバーからHTML・CSS・JavaScriptを配信する。
// ソースコードや設定ファイルを静的公開しない。画面は後段のSPAルートだけで配信する。

// GASへは必ずNode.jsから通信する。共有秘密鍵をブラウザへ送ってはいけない。
async function gas(action, data = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 25000);
  try {
    const response = await fetch(GAS_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: GAS_SECRET, action, data }),
      signal: controller.signal
    });
    if (!response.ok) throw new Error(`GAS通信エラー（HTTP ${response.status}）`);
    const result = await response.json();
    if (!result.ok) throw new Error(result.error || 'スプレッドシート処理に失敗しました。');
    return result.data;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('GASからの応答がタイムアウトしました。');
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

// エラーをJSON形式で返す共通処理。
function fail(res, error, status = 400) {
  return res.status(status).json({ error: error.message || String(error) });
}

// 入力値の検査をまとめ、全APIで同じルールにする。
function validAccount(value) {
  return typeof value === 'string' && /^[A-Za-z0-9]{2,20}$/.test(value);
}
function validPassword(value) {
  return typeof value === 'string' && value.length >= 5 && value.length <= 128;
}
function validAmount(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= 1_000_000_000_000_000;
}
function safeText(value, maxLength) {
  return typeof value === 'string' && value.trim().length > 0 && value.trim().length <= maxLength;
}

// JWTを検証し、ログイン中のアカウント名をreq.accountへ渡す。
function auth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) throw new Error('ログインしてください。');
    const payload = jwt.verify(header.slice(7), JWT_SECRET, { algorithms: ['HS256'] });
    if (!validAccount(payload.account)) throw new Error('認証情報が不正です。');
    req.account = payload.account;
    next();
  } catch (error) {
    return fail(res, new Error('ログイン状態を確認できません。もう一度ログインしてください。'), 401);
  }
}

// トークンは7日間有効。端末側にはトークンを保存して再読み込み後も利用する。
function tokenFor(account) {
  return jwt.sign({ account }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: '7d',
    jwtid: crypto.randomUUID()
  });
}

// APIからブラウザへ返すユーザー情報から、パスワードハッシュを除外する。
function cleanUser(user) {
  return {
    account: user.account,
    nickname: user.nickname || '',
    balance: Number(user.balance || 0),
    createdAt: user.createdAt || ''
  };
}

// セキュリティログは応答を遅らせないよう、バックグラウンドで保存する。
function logSecurity(account, action, detail) {
  gas('securityLog', {
    account: account || 'anonymous',
    action: String(action).slice(0, 80),
    detail: String(detail || '').slice(0, 500)
  }).catch(error => console.error('security log error:', error.message));
}

// ============================= 認証 =============================

app.post('/api/auth/signup', async (req, res) => {
  try {
    const { account, password, nickname = '' } = req.body || {};
    if (!validAccount(account)) throw new Error('アカウント名は半角英数字2〜20文字です。');
    if (!validPassword(password)) throw new Error('パスコードは5〜128文字にしてください。');
    if (typeof nickname !== 'string' || nickname.length > 80) throw new Error('ニックネームは80文字以内です。');
    const passwordHash = await bcrypt.hash(password, 12);
    const user = await gas('signup', {
      account,
      nickname: nickname.trim(),
      passwordHash,
      initialBalance: 10000
    });
    res.json({ token: tokenFor(account), user: cleanUser(user) });
  } catch (error) {
    logSecurity(req.body?.account, 'signup_failed', error.message);
    fail(res, error);
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { account, password } = req.body || {};
    if (!validAccount(account) || !validPassword(password)) {
      throw new Error('アカウント名またはパスコードが正しくありません。');
    }
    const user = await gas('getUser', { account });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      throw new Error('アカウント名またはパスコードが正しくありません。');
    }
    res.json({ token: tokenFor(account), user: cleanUser(user) });
  } catch (error) {
    logSecurity(req.body?.account, 'login_failed', error.message);
    fail(res, error, 401);
  }
});

app.post('/api/auth/logout', auth, (req, res) => {
  // JWTはステートレスのため、ブラウザ側でトークンを破棄する。
  res.json({ message: 'ログアウトしました。' });
});

app.get('/api/me', auth, async (req, res) => {
  try {
    const [user, products] = await Promise.all([
      gas('getUser', { account: req.account }),
      gas('listProducts', {})
    ]);
    if (!user) throw new Error('ユーザーが見つかりません。');
    res.json({ user: cleanUser(user), products });
  } catch (error) { fail(res, error); }
});

app.post('/api/profile', auth, async (req, res) => {
  try {
    const nickname = String(req.body?.nickname ?? '');
    if (nickname.length > 80) throw new Error('ニックネームは80文字以内です。');
    const user = await gas('updateNickname', { account: req.account, nickname });
    res.json({ user: cleanUser(user) });
  } catch (error) { fail(res, error); }
});

// ============================= フリマ =============================

app.post('/api/market/list', auth, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const price = Number(req.body?.price);
    const slots = Number(req.body?.slots);
    if (!safeText(title, 80)) throw new Error('商品名は1〜80文字です。');
    if (!Number.isSafeInteger(price) || price < 1 || price > 1_000_000_000_000_000) {
      throw new Error('価格は1〜1000兆ptの範囲で指定してください。');
    }
    if (!Number.isInteger(slots) || slots < 1 || slots > 10000) throw new Error('購入枠は1〜10000です。');
    const product = await gas('createProduct', {
      id: crypto.randomUUID(), seller: req.account, title, price, slots,
      createdAt: new Date().toISOString()
    });
    res.json({ product });
  } catch (error) {
    logSecurity(req.account, 'listing_rejected', error.message);
    fail(res, error);
  }
});

app.post('/api/market/buy', auth, async (req, res) => {
  try {
    const { productId, insurance } = req.body || {};
    if (typeof productId !== 'string' || typeof insurance !== 'boolean') throw new Error('購入情報が不正です。');
    const result = await gas('buyProduct', {
      buyer: req.account,
      productId,
      insurance,
      escrowDeadline: new Date(Date.now() + ESCROW_HOURS * 60 * 60 * 1000).toISOString()
    });
    res.json(result);
  } catch (error) {
    logSecurity(req.account, 'purchase_rejected', error.message);
    fail(res, error);
  }
});

app.post('/api/market/complete', auth, async (req, res) => {
  try {
    if (typeof req.body?.tradeId !== 'string') throw new Error('取引IDが不正です。');
    res.json(await gas('completeEscrow', { buyer: req.account, tradeId: req.body.tradeId }));
  } catch (error) { fail(res, error); }
});

app.post('/api/market/report', auth, async (req, res) => {
  try {
    if (typeof req.body?.productId !== 'string') throw new Error('商品IDが不正です。');
    res.json(await gas('reportProduct', { reporter: req.account, productId: req.body.productId }));
  } catch (error) {
    logSecurity(req.account, 'report_rejected', error.message);
    fail(res, error);
  }
});

// ============================= P2P送金・ガチャ =============================

app.post('/api/transfer', auth, async (req, res) => {
  try {
    const to = String(req.body?.to || '');
    const amount = Number(req.body?.amount);
    if (!validAccount(to) || !validAmount(amount)) throw new Error('送金先または金額が不正です。');
    res.json(await gas('transfer', { from: req.account, to, amount }));
  } catch (error) {
    logSecurity(req.account, 'transfer_rejected', error.message);
    fail(res, error);
  }
});

app.post('/api/gacha', auth, async (req, res) => {
  try { res.json(await gas('gacha', { account: req.account })); }
  catch (error) { fail(res, error); }
});

// ============================= 会社・株式市場 =============================

app.post('/api/companies/create', auth, async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim();
    const capital = Number(req.body?.capital);
    if (!safeText(name, 60)) throw new Error('会社名は1〜60文字です。');
    if (!Number.isSafeInteger(capital) || capital < 100 || capital > 1_000_000_000_000_000) {
      throw new Error('資本金は100〜1000兆ptで指定してください。');
    }
    res.json(await gas('createCompany', { founder: req.account, name, capital }));
  } catch (error) { fail(res, error); }
});

app.get('/api/stocks', auth, async (req, res) => {
  try { res.json(await gas('stockMarket', { account: req.account })); }
  catch (error) { fail(res, error); }
});

app.post('/api/stocks/list', auth, async (req, res) => {
  try {
    const companyId = String(req.body?.companyId || '');
    const shares = Number(req.body?.shares);
    const unitPrice = Number(req.body?.unitPrice);
    if (!companyId || !Number.isSafeInteger(shares) || shares < 1 || shares > 1000000) {
      throw new Error('会社または株数が不正です。');
    }
    if (!Number.isSafeInteger(unitPrice) || unitPrice < 1 || unitPrice > 1_000_000_000_000) {
      throw new Error('1株あたりの価格は1〜10億ptです。');
    }
    res.json(await gas('createStockOrder', { owner: req.account, companyId, shares, unitPrice }));
  } catch (error) { fail(res, error); }
});

app.post('/api/stocks/buy', auth, async (req, res) => {
  try {
    const orderId = String(req.body?.orderId || '');
    if (!orderId) throw new Error('注文IDが不正です。');
    res.json(await gas('buyStockOrder', { buyer: req.account, orderId }));
  } catch (error) { fail(res, error); }
});

app.post('/api/stocks/cancel', auth, async (req, res) => {
  try {
    const orderId = String(req.body?.orderId || '');
    if (!orderId) throw new Error('注文IDが不正です。');
    res.json(await gas('cancelStockOrder', { owner: req.account, orderId }));
  } catch (error) { fail(res, error); }
});

// ============================= 週間広告 =============================

// PNG/JPEG/WebPの画像寸法を、ブラウザの自己申告ではなくサーバーで読み取る。
function readImageDimensions(buffer, mime) {
  // PNG：ファイル先頭の署名とIHDRチャンクに幅・高さがある。
  if (mime === 'image/png') {
    const signature = '89504e470d0a1a0a';
    if (buffer.length >= 24 && buffer.toString('hex', 0, 8) === signature) {
      return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) };
    }
    return null;
  }

  // JPEG：SOFマーカーを探して画像の幅・高さを取得する。
  if (mime === 'image/jpeg') {
    if (buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) return null;
    let offset = 2;
    const sof = new Set([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf]);
    while (offset + 9 < buffer.length) {
      if (buffer[offset] !== 0xff) { offset += 1; continue; }
      const marker = buffer[offset + 1];
      if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        offset += 2;
        continue;
      }
      const length = buffer.readUInt16BE(offset + 2);
      if (length < 2 || offset + 2 + length > buffer.length) return null;
      if (sof.has(marker)) {
        return { height: buffer.readUInt16BE(offset + 5), width: buffer.readUInt16BE(offset + 7) };
      }
      offset += 2 + length;
    }
    return null;
  }

  // WebPのVP8X・VP8L形式に対応する。VP8(非ロスレス)はSOF情報を読む。
  if (mime === 'image/webp' && buffer.length >= 30 &&
      buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') {
    const chunk = buffer.toString('ascii', 12, 16);
    if (chunk === 'VP8X') {
      return { width: 1 + buffer.readUIntLE(24, 3), height: 1 + buffer.readUIntLE(27, 3) };
    }
    if (chunk === 'VP8 ' && buffer.length >= 30 && buffer[23] === 0x9d && buffer[24] === 0x01 && buffer[25] === 0x2a) {
      return { width: buffer.readUInt16LE(26) & 0x3fff, height: buffer.readUInt16LE(28) & 0x3fff };
    }
    if (chunk === 'VP8L' && buffer.length >= 25 && buffer[20] === 0x2f) {
      const b1 = buffer[21], b2 = buffer[22], b3 = buffer[23], b4 = buffer[24];
      return {
        width: 1 + (((b2 & 0x3f) << 8) | b1),
        height: 1 + (((b4 & 0x0f) << 10) | (b3 << 2) | ((b2 & 0xc0) >> 6))
      };
    }
  }
  return null;
}

app.get('/api/ads', auth, async (req, res) => {
  try { res.json(await gas('listAds', {})); }
  catch (error) { fail(res, error); }
});

app.post('/api/ads', auth, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const mime = String(req.body?.mime || '');
    const imageData = String(req.body?.imageData || '');
    if (!safeText(title, 70)) throw new Error('広告タイトルは1〜70文字です。');
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(mime)) throw new Error('PNG・JPEG・WebPだけ利用できます。');
    const match = imageData.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
    if (!match || match[1] !== mime) throw new Error('画像データの形式が不正です。');
    const imageBuffer = Buffer.from(match[2], 'base64');
    if (imageBuffer.length < 100 || imageBuffer.length > MAX_AD_BYTES) {
      throw new Error('広告画像は100バイト以上・2MB以下にしてください。');
    }
    const dimensions = readImageDimensions(imageBuffer, mime);
    if (!dimensions || dimensions.width !== 1200 || dimensions.height !== 600) {
      throw new Error('広告画像は1200×600pxちょうどにしてください。');
    }
    const result = await gas('createAd', {
      owner: req.account,
      title,
      mime,
      imageBase64: match[2],
      createdAt: new Date().toISOString()
    });
    res.json(result);
  } catch (error) {
    logSecurity(req.account, 'ad_rejected', error.message);
    fail(res, error);
  }
});

// ============================= 取引履歴 =============================

app.get('/api/history', auth, async (req, res) => {
  try { res.json(await gas('listHistory', { account: req.account })); }
  catch (error) { fail(res, error); }
});

// ============================= ヘルスチェック・SPA =============================

app.get('/health', (req, res) => res.json({ ok: true, service: 'nebula' }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

// エスクロー期限切れを毎分確認する。GAS側の処理も期限を必ず再確認する。
let escrowSweepRunning = false;
async function expireEscrows() {
  if (escrowSweepRunning) return;
  escrowSweepRunning = true;
  try {
    const result = await gas('expireEscrows', { now: new Date().toISOString() });
    if (result && result.refunded > 0) console.log(`escrow refunds: ${result.refunded}`);
  } catch (error) {
    console.error('escrow sweep error:', error.message);
  } finally {
    escrowSweepRunning = false;
  }
}
const escrowTimer = setInterval(expireEscrows, 60 * 1000);
if (typeof escrowTimer.unref === 'function') escrowTimer.unref();

app.listen(PORT, () => {
  console.log(`NEBULA listening on port ${PORT}`);
  expireEscrows();
});
