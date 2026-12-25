# JWT Handler

![CI](https://github.com/FerrowAI/jwt-handler/actions/workflows/ci.yml/badge.svg)

Creates and checks JSON Web Tokens signed with HMAC-SHA256 (HS256). One small class, no dependencies.

```sh
npm install @ferrow/jwt-handler
```

```javascript
const { JWTHandler } = require('@ferrow/jwt-handler');

const jwt = new JWTHandler(process.env.JWT_SECRET);
const token = jwt.sign({ userId: 123 }, 3600); // valid for one hour
const payload = jwt.verify(token);             // { userId: 123, iat: ..., exp: ... }
```

## API

### `new JWTHandler(secret)`
`secret` is a string or raw bytes. Use at least 32 random bytes, for example from `openssl rand -base64 32`. An empty secret throws.

### `sign(payload, expiresIn = 3600)`
Returns a token. `expiresIn` is in seconds. `iat` and `exp` are set for you, in whole seconds as RFC 7519 asks, so other JWT libraries read them correctly.

### `verify(token)`
Returns the payload, or throws an `Error` with one of these messages:

| Message | Meaning |
|---|---|
| `Malformed token` | Not three parts, or a part is not a JSON object |
| `Invalid signature` | Changed token or another secret |
| `Unsupported algorithm` | The header asks for anything but HS256 |
| `Unsupported critical header` | The header has a `crit` entry |
| `Token expired` | `exp` has passed |
| `Token not active yet` | `nbf` is still ahead |
| `Invalid exp claim`, `Invalid nbf claim` | The time is not a number of seconds |

Signatures are compared in constant time. A token without `exp` is accepted, because the claim is optional in the standard.

## What it does not do
RS256 and other key pairs, encrypted tokens, refresh tokens, or checks of `iss` and `aud`. Check those two yourself after `verify`, or use a full JWT library.

## Changes in 1.1.0
- `exp` is now in seconds. It was in milliseconds before, so tokens did not work with other libraries. Tokens from the old code are refused with `Invalid exp claim`.
- `verify` now checks the algorithm, `nbf` and the shape of the token, and compares signatures in constant time.
- The package now contains the built code. Version 1.0.0 could not be loaded after installing.

## License
MIT

---
Part of the [ferrow-toolkit](https://github.com/FerrowAI/ferrow-toolkit) collection · Sponsored by [Ferrow](https://ferrow.ai)
