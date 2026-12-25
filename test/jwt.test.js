const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { JWTHandler } = require('../dist/index.js');

const SECRET = 'a-test-secret-with-more-than-32-bytes!';
const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
// a token made without the library, so a mistake in sign() cannot hide the same mistake in verify()
const make = (payload, header = { alg: 'HS256', typ: 'JWT' }, key = SECRET) => {
  const input = `${b64(header)}.${b64(payload)}`;
  return `${input}.${crypto.createHmac('sha256', key).update(input).digest('base64url')}`;
};
const now = () => Math.floor(Date.now() / 1000);
const at = (seconds, fn) => {
  const real = Date.now;
  Date.now = () => seconds * 1000;
  try { return fn(); } finally { Date.now = real; }
};

test('sign and verify give the payload back', () => {
  const jwt = new JWTHandler(SECRET);
  const out = jwt.verify(jwt.sign({ userId: 123, name: 'Zoë' }));
  assert.equal(out.userId, 123);
  assert.equal(out.name, 'Zoë');
});

test('exp and iat are whole seconds, as RFC 7519 asks', () => {
  const token = at(1700000000.9, () => new JWTHandler(SECRET).sign({}, 60));
  const [head, body] = token.split('.').map((p) => { try { return JSON.parse(Buffer.from(p, 'base64url')); } catch { return null; } });
  assert.deepEqual(head, { alg: 'HS256', typ: 'JWT' });
  assert.deepEqual(body, { iat: 1700000000, exp: 1700000060 });
});

test('accepts the example token of RFC 7515, A.1, and sees that it expired in 2011', () => {
  const key = Buffer.from('AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow', 'base64url');
  const token = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const jwt = new JWTHandler(key);
  assert.throws(() => jwt.verify(token), /Token expired/);
  assert.equal(at(1300819379, () => jwt.verify(token)).iss, 'joe');
  assert.throws(() => at(1300819380, () => jwt.verify(token)), /Token expired/);
});

test('accepts valid tokens from elsewhere, with and without exp', () => {
  const jwt = new JWTHandler(SECRET);
  assert.equal(jwt.verify(make({ a: 1, exp: now() + 60 })).a, 1);
  assert.equal(jwt.verify(make({ a: 2 })).a, 2);
});

test('refuses expired, not yet active and wrongly timed tokens', () => {
  const jwt = new JWTHandler(SECRET);
  assert.throws(() => jwt.verify(jwt.sign({}, -1)), /Token expired/);
  assert.throws(() => jwt.verify(jwt.sign({}, 0)), /Token expired/);
  assert.throws(() => jwt.verify(make({ nbf: now() + 60 })), /Token not active yet/);
  assert.equal(jwt.verify(make({ nbf: now() - 60 })).nbf <= now(), true);
  for (const exp of ['soon', null, String(now() + 60), Date.now() + 60000]) {
    assert.throws(() => jwt.verify(make({ exp })), /Invalid exp claim/);
  }
});

test('refuses changed tokens and other keys', () => {
  const jwt = new JWTHandler(SECRET);
  const [h, b, s] = jwt.sign({ role: 'user' }).split('.');
  assert.throws(() => jwt.verify(`${h}.${b64({ role: 'admin' })}.${s}`), /Invalid signature/);
  assert.throws(() => jwt.verify(`${h}.${b}.${s.slice(0, -1)}`), /Invalid signature/);
  assert.throws(() => jwt.verify(`${h}.${b}.`), /Invalid signature/);
  assert.throws(() => jwt.verify(`${h}.${b}.${'é'.repeat(43)}`), /Invalid signature/);
  assert.throws(() => new JWTHandler('another secret').verify(`${h}.${b}.${s}`), /Invalid signature/);
});

test('refuses "none", other algorithms and unknown critical headers', () => {
  const jwt = new JWTHandler(SECRET);
  assert.throws(() => jwt.verify(`${b64({ alg: 'none' })}.${b64({ a: 1 })}.`), /Invalid signature/);
  assert.throws(() => jwt.verify(make({ a: 1 }, { alg: 'none' })), /Unsupported algorithm/);
  assert.throws(() => jwt.verify(make({ a: 1 }, { alg: 'HS512' })), /Unsupported algorithm/);
  assert.throws(() => jwt.verify(make({ a: 1 }, { alg: 'HS256', crit: ['b64'], b64: false })), /Unsupported critical header/);
});

test('refuses things that are not a token', () => {
  const jwt = new JWTHandler(SECRET);
  for (const bad of ['', 'a', 'a.b', 'a.b.c.d', undefined, null, 42]) assert.throws(() => jwt.verify(bad), /Malformed token/);
  assert.throws(() => jwt.verify(make('not json')), /Malformed token/);
  assert.throws(() => jwt.verify(make([1])), /Malformed token/);
});

test('refuses an empty secret, a bad payload and a bad lifetime', () => {
  for (const s of ['', new Uint8Array(0), undefined, null]) assert.throws(() => new JWTHandler(s), /Secret must not be empty/);
  const jwt = new JWTHandler(SECRET);
  for (const p of ['text', null, [1]]) assert.throws(() => jwt.sign(p), /Payload must be an object/);
  for (const t of [NaN, Infinity, '60']) assert.throws(() => jwt.sign({}, t), /expiresIn must be a number/);
});
