---
name: jwt-attacks
description: "Invoke this skill when the task is authorized testing of JSON Web Token trust in a web or API target: alg:none, algorithm confusion, weak HMAC secrets, kid/jku/jwk header injection, and expired or tampered claim acceptance. Only a token the server accepts with a measured authorization or data difference is a finding; a decoded token is not a finding."
---

# JWT Attacks (token trust and claim forgery)

This is the JWT deep dive that extends the JWT checklist in `api-security`. The evidence bar in
`finding-evidence` applies: a JSON Web Token you can decode proves nothing, and a token you can forge
is still only a candidate until the target accepts it and its behaviour changes because of the claim.

## When to use

- A request carries a JWT-looking compact token (`header.payload.signature`): `Authorization: Bearer`,
  a cookie, a query parameter, a hidden form field, `localStorage`/`sessionStorage`, or an API reply.
- The app has identity or authorization claims (`sub`, `role`, `scope`, `is_admin`, `tenant`), token
  refresh/rotation, or `/.well-known/openid-configuration` / JWKS endpoints.
- You hold a legitimate token for an account you are authorized to use; that token is the control.
- Also read `api-security` for OAuth flows and `playwright-cli` if a token must be read from a browser.

## Boundaries

- Test only tokens and endpoints inside the authorized scope. A token minted for one service must not
  be replayed at another service unless that service is also in scope.
- **Offline only** for HMAC secret cracking: capture a token and run a local dictionary; never hammer
  the login or token endpoint with guesses.
- Do not use tokens found for real users to take over their accounts. If a token is exposed in a
  public artifact, record the exposure as a lead and stop.
- No DoS: no oversized or compressed JWT payloads, no JWE zip bombs, no key-exhaustion load.
- Proof must be minimal: read back the smallest record that shows the changed identity or privilege;
  do not dump user data, and keep state changes on objects you own.

## Recon / probe checklist

- [ ] Capture the exact request/response for a legitimate request (record its traffic id) and note
      which token, header or cookie field carries it.
- [ ] Decode header and payload with base64url (no verification): record `alg`, `typ`, `kid`, `jku`,
      `x5u`, `jwk`, `crit`, then claims `sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, roles/scopes.
- [ ] Map which claims the server acts on. Fetch `/me`-style identity endpoints, a role-protected
      endpoint, and an action the baseline identity is allowed to perform. Save the control result.
- [ ] Find public key material: `/.well-known/jwks.json`, `jwks_uri` in OIDC metadata, public keys or
      certs shipped in JS, `/.well-known/`, TLS certificate (`openssl s_client -showcerts`), docs.
- [ ] Note token lifetime and whether logout, password change, or refresh invalidates old tokens.
- [ ] Search JS bundles and responses for claim names the UI expects; the UI's notion of `role` may differ from the server's.

## Payload families and attack probes

Run these cheap-first. After every variant send the same request as the baseline and compare.

### 2.1 `alg: none` and unsigned tokens

```json
{"alg":"none","typ":"JWT"}
```

- Keep the payload, change one identity claim (e.g. `sub` to another authorized identity or `role` to
  `admin`), strip the signature, keep the trailing dot: `header.payload.`.
- Try `"none"`, `"None"`, `"NONE"` and `"nOnE"`; also try a token with only two segments. Some decoders accept an empty signature only after an explicit `alg` value.
- `jwt_tool <token> -X a -I -pc role -pv admin` builds variants; verify flags with `jwt_tool -h`.
- A 200 that is the same public page is not proof: the forged claim must change identity, role, data or an action outcome.

### 2.2 Algorithm confusion (asymmetric to HMAC)

The classic case is an RS256 verifier that accepts `HS256` and uses the RSA **public key** as the HMAC
secret. Take the public key the server actually uses (JWKS `n`/`e`, PEM, DER), sign a modified payload
with HMAC using those bytes as the secret, and set `"alg":"HS256"`.

```python
import base64, hashlib, hmac, json
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
def sign(header, payload, secret):
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    s = hmac.new(secret, h + b"." + p, hashlib.sha256).digest()
    return (h + b"." + p + b"." + b64(s)).decode()
# secret = PEM/DER bytes of the server's public key; try the exact encoding it would read.
```

- Try the public-key encodings the library may read: SPKI PEM, PKCS#1 PEM, raw DER, base64url DER.
- `jwt_tool <token> -X k -pk public.pem -I -pc role -pv admin` is the scripted variant.
- `ES256`/`PS256` public keys as HMAC secrets are less common; try only when errors or code suggest
  the library accepts a mixed algorithm family.
- Confirm by acceptance plus claim effect, not by the local library saying "valid".

### 2.3 Weak HMAC secret (offline dictionary)

- `jwt_tool <token> -C -d wordlist.txt`; `hashcat -m 16500 token.txt wordlist.txt`; `john` with a JWT
  wrapper if installed.
- Use a short, targeted word list (common secrets, project name, defaults from public docs/config in
  scope). No online guessing, no credential stuffing.
- A recovered secret is only a candidate: mint a token with a changed claim and send it. If the target
  accepts it and the control request differs, it is confirmed.

### 2.4 `kid` injection

`kid` selects the key. Probe harmless values and watch for differences:

- Path traversal or absolute path used as an HMAC key file: `../../../../../../dev/null` (empty key) or
  a known readable file. Try POSIX and Windows separators (`..\..\..\windows\win.ini`); sign with
  the file contents the verifier would read. `/dev/null` means an empty secret.
- SQL injection in a `kid` lookup is a lead: boolean/timing probes only; do not dump data.
- Command injection in a `kid` lookup is a lead; no shell command beyond a harmless callback.
- Confirmed only when a token signed with the derived key is accepted and changes the claim effect.

### 2.5 `jku` / `x5u` / `jwk` header injection

- `jku` / `x5u`: point the header at a JWKS or certificate URL you control and serve a key you
  generated. Sign the token with the matching private key. The service must fetch that URL and trust
  it. Host the JWKS on an in-scope listener you control — a callback-only platform `dnslog`
  allocation cannot serve a document; use it only to observe an inbound fetch. Never use a public
  callback service or jwt_tool's default httpbin URL. Record the inbound request.
  `jwt_tool <token> -X s -ju <url>` and `-X i` (inline JWKS) cover the common variants.
- `jwk`: embed your public key in the header (`{"jwk":{...}}`); accepted only when the verifier trusts
  token-supplied keys.
- Record the callback and the accepted response. If the validator rejects the URL, stop; do not burn
  the engagement bypassing a URL allowlist unless that is the assigned objective.

### 2.6 Expiry, replay and claim confusion

- **Expired token still accepted**: use an old captured token after its `exp`, or with `exp` in the
  past if you can sign. Call an action that matters (profile change, protected read). "Expired token
  accepted on a public endpoint" is not a finding.
- **Post-logout / rotation replay**: capture the token, perform logout/refresh, replay the token. If
  it still authorizes the session action that logout was meant to end, that is a measurable session
  invalidation gap.
- **Missing or wrong `exp` handling**: missing `exp` accepted, `exp` as string, `nbf` ignored, huge
  lifetime. Impact must be shown.
- **Claim confusion**: `role` vs `roles` vs `groups`; `admin: true` vs `is_admin`; `scope` as an array
  vs a space-delimited string; `sub` vs `user_id` vs `username`; nested `user.role`; case variants;
  duplicate JSON keys (`{"role":"user","role":"admin"}`) to test parser differentials. Change one at
  a time, with a signature you can produce (unsigned or recovered key).
- **Audience/issuer not checked**: a token from another service sharing the key accepted here. Only
  when both services are in scope.
- **Nested / `crit` / `cty` JWT** and JWE `zip` handling are leads only; do not escalate to a payload
  or CPU bomb.

## Tools

| Tool | Use | Notes |
|---|---|---|
| `jwt_tool` | tamper, `alg:none`, key confusion, JWKS/spoof variants, offline crack | verify flags with `jwt_tool -h`; `-C -d <dict>`, `-X a`, `-X k -pk`, `-X i`, `-X s -ju` |
| hashcat `-m 16500` | offline HMAC secret dictionary | never against an online endpoint |
| Python `hmac` / `openssl` | public key to HS256 forge; read certs | use the exact key bytes the target verifies with |

## Success criteria

A JWT finding is confirmed only when all of these hold; otherwise it stays a candidate:

- [ ] The forged/tampered token is **accepted by the target** (not merely by a local library).
- [ ] The response shows a **measured difference from the control**: a different identity's data is
      returned, a privilege-gated action succeeds, a role-gated field appears, or log-out/expiry
      revocation is bypassed for an action that the original flow ended.
- [ ] The difference follows from the forged claim, not from caching, a public route, or a
      missing-token response. Run a no-token control and an unmodified-token baseline.
- [ ] The proof is bounded: one minimal read or one reversible own-object action. Record the touched
      object id and state the observed outcome as a count ("1 of 1 forged role token accepted at the
      admin-only endpoint; baseline token 403; unauthenticated 401").

A decoded token is not a finding. A decoded header, an error message, a client-side-only change, or a
cracker's valid line is not a confirmed finding.

## False positives

- **Token decoded / `alg` known**: every JWT is decodable; this proves nothing.
- **Public endpoint returns 200 without a token**: replay the same request with no token; if the body is identical, no authorization boundary was crossed.
- **Claim ignored server-side**: a changed payload that produces the baseline response is not an auth bypass; the server may keep identity in a session or look claims up in a datastore.
- **401/403 after the forged token**: the verifier rejected it; no finding. Do not report "leaked internal error" as acceptance.
- **Expired token on a route with no auth requirement**, or within configured clock skew: no impact.
- **`kid` path traversal that returns 500, a stack trace, or a different error** without an accepted token: a lead at most.
- **`jku` callback from your own scanner or a prefetcher**, or a fetch that never results in token acceptance: not proof.
- **Cached CDN response** returning a protected page: rerun with a unique value and compare identity.
- **Key-confusion accepted by your own test harness** but rejected by the target: not a finding.
- **A token for a different environment** (staging key, test secret) accepted only there: confirm the target version and configuration first.
- **Replaying your own valid token**: that is the control, not a finding.

## Evidence to reach verified

Follow `finding-evidence` exactly; the server checks the receipt, not the narrative.

- Bind real captures with `bind_finding_traffic`: a `baseline` from the valid token, a `proof` from
  the accepted forged token, and (when useful) a `verification` replay. Note the exact forged request.
- `report_finding` only after the accepted-token proof exists; carry `vulnclass` (e.g. `jwt`),
  the asset, the measured impact, and traffic refs.
- `update_finding_report`: declare `poe_level` **3 or 4** (POE L3+ is the minimum), pass the current
  `evidence_version`, and pass `evidence_quotes` as exact quotes copied verbatim from the bound proof
  or verification response body — the protected data, role-gated field, or action result that
  changed. Whitespace is normalized before the check; keep each quote at least 8 runes and do not
  quote the token or your decode output.
- If the important effect is in a header or an out-of-band callback, still quote the target response
  body that proves the accepted claim (and record the callback as a `tool_output` fact); a quote from
  a `jwt_tool`/jwt.io decode is not a bound response quote.
- State the proof basis (`executed-live`) and what the defense blocked. If the token is rejected, do
  not fill in quotes from an unrelated response; leave it unverified and record the negative result.

## Completion self-check

- [ ] baseline and forged requests captured and bound, with real traffic ids
- [ ] the accepted token produced a measured identity/privilege/data difference vs the control
- [ ] `poe_level` at least 3 and every evidence quote copied from a bound proof response body
- [ ] no online brute force, no out-of-scope token replay, no real-user data touched
