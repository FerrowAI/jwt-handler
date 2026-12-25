import crypto from 'crypto';

/** HMAC key: text, or raw bytes. RFC 7518 asks for at least 32 bytes for HS256. */
export type JWTSecret = string | Uint8Array;

const HEADER = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');

// JWT times are whole seconds since 1970. A value this large (the year 5138) is a time in milliseconds,
// which would otherwise be read as a token that practically never expires.
const TOO_LARGE_FOR_SECONDS = 1e11;

const isObject = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);

function decode(part: string): Record<string, any> {
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed token');
  }
  if (!isObject(value)) throw new Error('Malformed token');
  return value;
}

function checkTime(name: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value >= TOO_LARGE_FOR_SECONDS) {
    throw new Error(`Invalid ${name} claim`);
  }
  return value;
}

export class JWTHandler {
  private readonly key: Buffer;

  constructor(secret: JWTSecret) {
    this.key = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : Buffer.from(secret ?? []);
    if (this.key.length === 0) throw new Error('Secret must not be empty');
  }

  /** Creates an HS256 token. `expiresIn` is in seconds; `iat` and `exp` are always set by this method. */
  sign(payload: Record<string, any>, expiresIn = 3600): string {
    if (!isObject(payload)) throw new TypeError('Payload must be an object');
    if (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn)) throw new TypeError('expiresIn must be a number of seconds');
    const now = Math.floor(Date.now() / 1000);
    const claims = { ...payload, iat: now, exp: now + Math.floor(expiresIn) };
    const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
    return `${HEADER}.${body}.${this.signature(`${HEADER}.${body}`)}`;
  }

  /** Checks signature, algorithm and times, and returns the payload. Throws an Error when anything is wrong. */
  verify(token: string): Record<string, any> {
    const parts = typeof token === 'string' ? token.split('.') : [];
    if (parts.length !== 3) throw new Error('Malformed token');
    const [header, body, signature] = parts;

    const given = Buffer.from(signature);
    const expected = Buffer.from(this.signature(`${header}.${body}`));
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) throw new Error('Invalid signature');

    const head = decode(header);
    if (head.alg !== 'HS256') throw new Error('Unsupported algorithm');
    // RFC 7515, 4.1.11: a token with critical extensions we do not know must be refused.
    if (head.crit !== undefined) throw new Error('Unsupported critical header');

    const payload = decode(body);
    const now = Date.now() / 1000;
    if (payload.exp !== undefined && now >= checkTime('exp', payload.exp)) throw new Error('Token expired');
    if (payload.nbf !== undefined && now < checkTime('nbf', payload.nbf)) throw new Error('Token not active yet');
    return payload;
  }

  private signature(input: string): string {
    return crypto.createHmac('sha256', this.key).update(input).digest('base64url');
  }
}

export default JWTHandler;
