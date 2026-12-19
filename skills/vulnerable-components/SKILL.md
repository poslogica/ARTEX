---
name: vulnerable-components
description: "Invoke this skill when the task is authorized testing for known-vulnerable third-party components: fingerprint exact library or framework versions from bundled manifests, JS bundles, lockfiles and headers, map them to advisories, then confirm the actual vulnerable behaviour with a benign bounded trigger. A version banner or CVE match alone is a lead, never a finding."
---

# Vulnerable Components (CVE lead to triggered proof)

Known-vulnerable third-party components are a lead, not a finding. A version string, a CVE record and
a scanner template hit do not prove the vulnerable code is reachable on this target with this
configuration. This skill moves from a component@version lead to a triggered, bounded proof of the
actual vulnerable behaviour, under the evidence bar in `finding-evidence`.

## When to use

- You found an exact component/version from a bundled manifest, lockfile, JS bundle, SBOM, error
  message, or response, or a scanner (e.g. Nuclei) flagged a CVE candidate.
- An advisory names a reachable entry point and a non-destructive trigger you can test.
- A component has **no** applicable CVE: do not invent one. Switch to the relevant bug-class playbook.

## Boundaries

- Authorized, in-scope assets only. Do not point scanners at third-party CDNs or external origins.
- No DoS: no crash, reboot, OOM, or resource-exhaustion triggers. A memory-corruption or DoS-only CVE
  is not a live-proof target; do not trigger it on the target. Record it as an unverified lead.
- No real-user data, no destructive state. Minimal proof: read a harmless marker or canary you placed,
  echo a nonce, or get an OOB callback. Keep state changes on objects you own and restore them.
- Do not run public PoCs blind. Read them first, use the smallest trigger, and follow
  `skills/third-party-code-review/SKILL.md` before using third-party code.
- Rate-limit scanners to the engagement budget. Prefer one manual request over a template spray.
- Scope discipline: a component on a shared CDN or third-party host is out of scope unless listed.

## Recon / probe checklist

- [ ] Headers as a cheap clue only: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`,
      `Via`, `X-Runtime`. They can be spoofed, stripped, or generic.
- [ ] Bundled manifests and dependency lists: `/package.json`, `/package-lock.json`, `/yarn.lock`,
      `/pnpm-lock.yaml`, `/composer.json`, `/composer.lock`, `/requirements.txt`, `/Pipfile.lock`,
      `/poetry.lock`, `/pom.xml`, `/build.gradle`, `/gradle.lockfile`, `/Gemfile.lock`, `/go.mod`,
      `/go.sum`, `/Cargo.lock`, `/packages.lock.json`, `*.deps.json`, `/WEB-INF/web.xml`,
      `/META-INF/MANIFEST.MF`, `/bower.json`, `/deno.lock`.
- [ ] JS bundles and source maps: `*.js.map` (`sourcesContent`), bundle banners, embedded
      `package.json`, `sourceMappingURL`, vendor chunks, `__webpack_require__` module names,
      `/*! lib vX.Y.Z */` headers, versioned paths such as `/assets/lib.v2.3.4.min.js`.
- [ ] Framework endpoints and disclosures: `/actuator/info`, `/actuator/env` (only if exposed),
      `/health`, `/version`, `/api/version`, `/swagger.json`, `/openapi.json`, `/graphql`
      introspection, `/changelog`, debug pages, stack traces, directory listings, `/vendor/`.
- [ ] HTML comments, generator meta tags, cookie names, ETag/build ids, license files.
- [ ] Source/white-box when provided: lockfiles, SBOM, `npm ls`, `mvn dependency:tree`, `pip list`,
      `osv-scanner`, `trivy`, `grype`, `npm audit`, `pip-audit`. Prefer `codeaudit` / `gsc-sast` when
      usable. Scanners report candidates; the deployed path is what matters.
- [ ] Record provenance per version claim: URL/path, file hash, version string, timestamp. A version
      in a README or CHANGELOG is not the running version.
- [ ] Determine which copy is actually loaded/served: dev vs production bundle, CDN vs self-hosted,
      vendored copy vs `node_modules`, several versions on one host. Confirm loaded assets with
      `playwright-cli requests` (see `skills/playwright-cli/SKILL.md`).

## Version to CVE: lead triage

- Map component + exact version to authoritative advisories: vendor advisories, GitHub Security
  Advisories, OSV, NVD/CVE record, distribution trackers. Check CVE id, affected range, fixed version,
  configuration requirements, and public PoC availability.
- Read the advisory root cause and the patch (see `skills/patch-diff/SKILL.md`). Identify the
  vulnerable code path and required conditions (module, config flag, OS, protocol, feature enabled,
  authenticated role).
- Check whether the version string is authoritative:
  - **patched backport**: a distribution version may include the fix without an upstream bump
    (`1.2.3-1+deb12u1`). Read the changelog (`apt changelog`, `rpm -q --changelog`, package metadata)
    and compare the patch.
  - A vendor fork may keep upstream version numbers; compare the specific guard/function against the
    fixed upstream release.
  - Pre-release ordering, build metadata, vendored fork version, self-reported version.
- Check the CVE is not rejected, disputed or duplicated, and that the affected range is parsed
  correctly (`< 2.4.1` vs `<= 2.4.1`, pre-release ordering).
- Write down one lead: component@version (with evidence), advisory id, affected range, required
  configuration, candidate trigger endpoint, expected benign observation.

## Benign trigger and success proof

Only after reaching a candidate endpoint:

- [ ] Reproduce the vulnerable condition with the **smallest benign trigger**, not a full exploit
      chain.
- [ ] Use a per-run nonce or harmless marker and compare with a negative control (same request
      without the trigger, or a non-vulnerable input).
- [ ] Bounded proof examples:
  - path traversal / file read: read a non-sensitive known marker file or a canary you placed (not
    `/etc/shadow`, not secrets);
  - SSRF / URL fetch: callback to the platform `dnslog` allocation with a nonce (never a public
    callback service), or a bounded read of an in-scope internal service;
  - command or expression injection: `echo <nonce>` or `id`/`whoami`; no shell chain;
  - auth bypass: access an action or data the control identity is denied; state the difference;
  - prototype pollution: set a marker property and observe a behaviour change caused by it.
- [ ] Treat `nuclei` templates as leads only. Read the template first; many `http/cves/*` matchers
      only match a version banner or a static file. A template match is not confirmation. Verify the
      actual vulnerable response or behaviour (`skills/nuclei/SKILL.md`). Do not run exploit-style
      templates that crash or mass-scan.
- [ ] If the bug is memory corruption or DoS-only, do not trigger it on the target. Record a
      static/unverified lead, or validate only in an authorized lab replica with a safe harness.
- [ ] State measured impact: e.g. "1 of 1 benign trigger returned the 32-byte marker; control
      request returned 404".

## Success criteria

A component finding is confirmed only when both hold: (a) the component and version were identified
from a target artifact with provenance, and (b) the actual vulnerable behaviour is triggered on the
target with a bounded benign effect that a control does not show.

Success requires a triggered, bounded proof of the vulnerable behaviour, not a version banner. A
version match, a CVE record, or a scanner template hit is only a lead.

- [ ] at least one target-observed effect matching the advisory's vulnerable behaviour (not just a
      scanner match or version banner)
- [ ] negative control run and recorded; nonce or marker unique per attempt
- [ ] proof basis `executed-live`; measured count; no DoS and no destruction
- [ ] No CVE / no trigger: an outdated version with no applicable advisory is not a finding; a CVE
      that cannot be triggered because the config, feature or backport differs is a hardening note
      at most.

## False positives

- A version banner from a proxy, WAF, CDN, or spoofed `Server` header; generic headers do not
  identify the vulnerable application component.
- Stale JS banner/comment; a minified version string differs from the loaded file; two copies (one
  patched) served; the version in docs or a CHANGELOG is not deployed.
- The manifest lists a dependency that is not deployed (devDependency, optional, peer, build-only,
  unused plugin); the vulnerable module or config is unreachable.
- **Patched backport** with an unchanged upstream version string; the vendor advisory says fixed and
  the distribution changelog shows a patch.
- Version range mismatch: affected `<=` vs `<`, pre-release ordering, bundle version vs
  `package.json` semver.
- The CVE requires a non-default configuration, OS, protocol (e.g. HTTP/2), specific module, or
  feature not enabled; or requires auth you do not have.
- NVD/OSV CVE is rejected, disputed, duplicated, or has a CVSS score with no reachable path.
- Nuclei or other version-scanner match not checked against the response: the template matched only
  a banner, a 200 page, or a redirect.
- Callback from your own scanner, browser prefetch, or an unrelated SSRF; check source, timestamp,
  and nonce.
- A public exploit fails on this build (patched, different minor, JDK, architecture); a failing
  exploit is not evidence.
- An "old" copyright year, a polyfill loaded on one page only, or a stale source map is not proof of
  exploitability.
- Triggering a memory-corruption crash: DoS is out of scope; call it an unverified lead or hardening
  note.

## Evidence to reach verified

Follow `finding-evidence`; bind baseline and proof traffic with `bind_finding_traffic` and keep the
full request/response.

- `poe_level` **3 or 4** (POE L3+ is the minimum); `evidence_quotes` are exact quotes copied
  **verbatim from the bound proof or verification response body** (whitespace-normalized, ≥8 runes).
  Quote the target's response to the benign trigger: the returned marker, echoed nonce, or data the
  control was denied.
- Include `traffic_refs` for the version-artifact capture (manifest/JS/header responses, role
  `supporting`) as well as the trigger proof. A scanner output is a supporting `tool_output` fact,
  not proof.
- `report_finding` with `vulnclass` (e.g. `vulnerable component`), exact component@version, the
  verified advisory/CVE identifier (never invent one), measured impact, and proof basis
  (`executed-live`). If you cannot get a live trigger, do not declare POE L3+ or quote a banner as
  if it proved behaviour; leave it unverified and say so.
- If the proof is only an OOB callback, record it as a `source=tool_output` fact quoting the `dnslog`
  poll result and keep the bound target response. Do not fabricate response-body quotes.
- Re-read `evidence_version` with `get_finding_traffic` before `update_finding_report`; refetch and
  rewrite if evidence changed.

## Completion self-check

- [ ] component@version provenance recorded (path, hash, advisory), not just a header
- [ ] vulnerable behaviour actually triggered with a benign nonce/marker; control recorded
- [ ] backport, config and version-range questions answered; no CVE invented
- [ ] quotes exact from a bound proof response; `poe_level` at least 3; scanner leads kept separate
