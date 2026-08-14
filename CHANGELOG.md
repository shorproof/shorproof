# Changelog

All notable changes to **shorproof** are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] — 2026-08-14

0.1.0 could tell you **what** quantum-vulnerable cryptography you had. This
release is about **what to do with that**: the order the work has to happen in,
what it will cost you, and what your identity providers are doing about it.

It also carries five rounds of fixes that only surfaced when the scanner was
pointed at a real 5,000-file monorepo instead of a fixture — including two cases
where it was reporting a service as at-risk when its actual usage was provably
safe. Several of those changes lower or reclassify findings you saw in 0.1.0;
see **Upgrade notes** at the end of this entry.

### Highlights

| | |
| --- | --- |
| **`--format plan`** | An ordered migration plan. Signature work has a real trap — switch a signer to ML-DSA before every verifier accepts it and every token in production is rejected — so Track A is ordered and Track B (encryption) is not. |
| **`--format agility`** | How many distinct places you would actually have to edit. A count of edit points, not a score: call sites sharing one constant collapse to one edit. |
| **`shorproof oidc <issuer>`** | Audit live OpenID Connect issuers — discovery document, JWKS, and advertised signing algorithms. The only command that touches the network. |
| **Scan progress** | A "collapse" display for long scans. Written to stderr, so stdout stays byte-identical. |
| **Confirmed usage wins** | A dependency says what a project *can* do; a call site says what it *does*. When source confirms usage, the manifest entry steps aside. |

### Added

#### Commands and output formats

- **`shorproof oidc <issuer-url>...`** — audit live OpenID Connect issuers.
  Reads each issuer's discovery document, follows `jwks_uri`, and classifies the
  published keys and the advertised signing algorithms. Key classification
  reuses `analyzeJwks` — the same function that reads a `jwks.json` on disk — so
  a deployed issuer and a committed key file cannot get different verdicts.
  `kty: AKP` (RFC 9964) is reported `safe`. Works with every output format,
  including `--format plan`, and with `--fail-on`.
  - An advertised algorithm is a **capability, not a usage**: an endpoint
    offering only Shor-breakable algorithms is confirmed, while an endpoint that
    also offers a quantum-safe option is `review`. The verdict is computed **per
    endpoint**, so ML-DSA support for request objects cannot mask ID tokens that
    are still RSA-only.
  - **This is the only command that touches the network.** A plain `shorproof`
    scan makes no requests and does not even load the module that could. It
    fetches only URLs typed by a human — there is deliberately no
    "audit URLs found in source" mode, which would make the scanner an SSRF
    vector in CI. Requests are bounded: https only (plain http for loopback
    alone, re-checked after every redirect), 10s timeout, 1MB body cap, 3
    redirect hops. `fetch` is injectable, and the test suite makes no real
    requests. One unreachable issuer is reported as a skip and never hides the
    others.
- **`--format plan`** — an ordered Markdown migration plan, not another view of
  the findings list. It exists because signature migration has an ordering trap
  a findings list cannot express: switch a signer to ML-DSA before every
  verifier accepts it, and every token in production is rejected.
  - **Track A (signatures) is ordered** — teach every verifier both algorithms →
    create and publish the new key → switch signing → retire the classical key.
    All four steps are always printed, including any that matched nothing: this
    scan sees one repository, and verifiers and key files routinely live
    elsewhere, so "no sites found" must never read as "skip this step".
  - **Track B (encryption and key agreement) is unordered but urgent** — no
    deadlock to avoid, but recorded ciphertext is already exposed.
  - Sites are grouped by call shape and algorithm with every location kept;
    each step carries a short recipe with its RFC/FIPS references.
  - Nothing `safe` is presented as work, nothing `review` is folded into a
    confident step, and no effort estimates or timelines are invented.
  - Steps show their cost where it differs from the site count:
    `10 sites · 7 edit points`.
- **`--format agility`** — a crypto-agility report: not how exposed you are, but
  how many places you would have to change. Three codebases can be identically
  quantum-vulnerable while migrating one costs fourteen edits, another one, and
  another none — and nothing was measuring that.
  - Every algorithm decision is classified by where it actually comes from:
    `inline` (a literal at the call site), `local` (a const in a function),
    `module` (a module-level const), `imported`, `config` (`process.env.X` or a
    function parameter), `dynamic`. Each is an **AST fact** — a parameter is a
    parameter, an import is an import — never an inference from an identifier's
    name.
  - **"Blast radius" is a count of distinct edit points, not a score.** No
    weights, nothing tunable; call sites sharing one constant collapse to a
    single edit, which is the entire measurement. Reported as an honest lower
    bound: imported and computed values cannot be located, and
    configuration-driven ones need no edit and are excluded rather than counted
    as free work.
  - Agility is **never a severity**: it does not reach `--fail-on`, SARIF alerts
    or the CBOM, and findings with no algorithm choice in code carry none at all.
- **`--ignore <dir>`** — skip a directory name anywhere in the tree, repeatable.
- **Scan progress display** — a band of cells in superposition that collapses
  into solid blocks as files are finished. Forward motion comes only from
  completed files (`done / total`); while the file total is still unknown
  nothing collapses, because there is no honest fraction to draw. Written to
  **stderr**, so `--json`/`--format sarif`/`--format cbom` on stdout are
  byte-for-byte unchanged. Nothing is drawn for scans under 120ms, and the
  display is skipped entirely when output is piped, in CI, or on `TERM=dumb`.
  New `--no-progress` flag; `SHORPROOF_PROGRESS=0|1` and `SHORPROOF_ASCII=1`
  environment overrides. The cursor is restored on exit and on Ctrl-C.

#### Finding fields (additive in the JSON schema)

- **`role`** — `verify` | `keygen` | `keystore` | `publish` | `sign` | `encrypt`
  | `inventory`. Severity says how bad something is; `role` says where it sits in
  a migration. It has to live on the finding because the rule id cannot carry it:
  `jsonwebtoken.sign` and `jsonwebtoken.verify` both emit `jsonwebtoken/<alg>`,
  and those two belong in different steps. Rules declare it as data, and a test
  fails if any rule or finding lacks one.
- **`agility`** (AST findings) — `{ source, line, column, name }`, naming the
  definition you would edit.
- **`context: "test"`** — set for findings in test code. Never affects severity.

#### Library API

- **`ScanOptions.onProgress`** — structured progress events
  (`ScanProgressEvent`), and **`ScanOptions.signal`** for cancellation via an
  `AbortSignal`. Both are part of the public library API: the engine reports
  what it is doing and stops when told to, without knowing anything about a
  terminal. `ScanOptions.ignoreDirs` mirrors `--ignore`.
- **`scanSource`** is exported for single-file analysis, and **`RECIPES`** for
  the migration recipes — reviewed data in the rules layer, each with its
  references, so a recipe goes through the same discipline as a rule's `why`.

### Changed

#### Detection and reporting

- **A library's documented default algorithm is now confirmed usage.**
  `jwt.sign(payload, key, { expiresIn })` gives no `algorithm`, and jsonwebtoken
  signs with HS256 (`sign.js`: `alg: options.algorithm || 'HS256'`), rejecting a
  key that does not match. The scanner used to say nothing at all here, as a
  false-positive guard. Silence turned out to have a cost: with no confirmed
  usage, the package's manifest entry kept full severity, so the report warned
  about a library whose actual use in that codebase was provably safe. Two
  services on a real backend were flagged `high` for exactly this. It is now
  reported as `safe` — true, and the half of the job that says what you already
  got right. `verify` is deliberately given no default: with no `algorithms` it
  infers the allowed set from the *key type*, which cannot be read statically.
  An options object that cannot be resolved still yields silence, never the
  default.
- **The dependency scanner now reads every manifest in the tree**, not only the
  one at the scan root. A monorepo typically has no `package.json` at its top
  level, so pointing shorproof at one reported *zero* dependencies while saying
  nothing at all about the manifests beneath it. On a real fintech monorepo that
  was nine manifests and fifteen findings, silently absent. Silent
  under-reporting is the one failure mode this project refuses everywhere else —
  it is why `skipped[]` exists — and here it was happening by design. A
  malformed manifest is now reported as a skip rather than aborting the scan.
- **In a monorepo, confirmed usage no longer crosses package boundaries.** A
  manifest entry is superseded only by usage under its *own* directory. One
  service's confirmed `jsonwebtoken` usage was downgrading the manifest of every
  sibling that listed the same library — including services whose usage had
  never been confirmed at all. A root manifest still absorbs everything beneath
  it, which is correct: root dependencies are shared.
- **Test code is marked, never re-scored.** Findings under `__tests__`, `test/`,
  `spec/`, `e2e/`, `*.test.*` and the like carry `context: "test"` and are shown
  as `[test code]`. Severity is deliberately unchanged — an RSA key generated in
  a test is still RSA — but describing a throwaway test key as "exposed to
  harvest-now-decrypt-later" is not a true sentence, and on a real scan two of
  five `high` findings were exactly that. Re-scoring by path is a slope with no
  bottom; marking is information without a claim.
- **A SARIF rule descriptor no longer misdescribes half its results.**
  `jsonwebtoken/hs256` is emitted by both signing and verifying, and the
  descriptor took its title from whichever finding came first — labelling every
  verify alert in GitHub as "jsonwebtoken.sign — HS256". Where a rule's findings
  disagree on their title, the shared form is used.
- **Confirmed usage now supersedes the manifest claim.** A dependency says what
  a project *can* do; a call site says what it *does*. When the AST scanner
  confirms usage of a package, its `deps` finding drops to `info` and the
  severity stays with the call sites — one risk, counted once, at the place it
  can be fixed.

  This closes a real gap. A service signing only with `ML-DSA-65` still got a
  `review` for having `jose` in its manifest, telling it to "check which `alg`
  values you actually use" — printed directly above a `safe` finding naming the
  algorithm it uses. That is the "import guilt" this project criticises in other
  scanners, arriving through the manifest instead of the import. Such a project
  now reports nothing vulnerable at all.

  Bounded deliberately: it only ever *lowers* a severity, so no finding can be
  invented by it; it fires only on confirmation, and only for packages the AST
  scanner has rules for, so `node-forge` or `elliptic` — where there is no
  ground truth — are untouched; and the entry is downgraded rather than removed,
  because the package is still installed and "no vulnerable usage found" is not
  proof that none exists. `info` ranks below every `--fail-on` threshold, so a
  superseded entry can never fail a build. v0.0.1 manifest-only behaviour is
  unchanged, since nothing can be confirmed without source.
- **An unresolved algorithm now says why.** `{ algorithm: process.env.JWT_ALG }`
  was reported the same way as a computed expression — "couldn't be resolved
  statically" — which reads as a complaint about what is in fact the most agile
  arrangement available. Configuration-driven and imported values are now named
  as such, and a configured one is told plainly that switching algorithms will
  be a config change rather than a code change. Severity is unchanged: the
  algorithm genuinely is unknown, so it stays `review`.
#### Scope and performance

- **Framework build output is no longer parsed, and `--ignore <dir>` was added.**
  The walker skipped `node_modules`, `.git` and `dist`, but not `.next`,
  `.nuxt`, `.svelte-kit`, `.output`, `.turbo`, `.cache`, `coverage` and friends.
  On a real monorepo `.next/` alone was 110 MB across 214 files — 82% of
  everything parsed, 22 seconds of the runtime — and produced not one finding,
  which is unsurprising: build output is generated, and a finding there is
  either a duplicate of the source finding that produced it or comes from a
  bundled dependency. Neither can be fixed at that location. That scan went from
  45s to 21s with identical results. `build` and `out` are deliberately *not*
  skipped by default — they are ordinary source directories in some projects,
  and a silent miss is worse than a slow scan — so `--ignore` exists for them.
- The engine **walks the tree once** for the union of every scanner's
  extensions and hands each scanner its own slice, instead of each scanner
  walking the whole tree itself. The tree is read once rather than twice, and
  the per-scanner file counts are known before scanning starts — which is what
  lets progress quote a real denominator. `Scanner` gains an optional
  `extensions` field; `ScanContext` gains `files`, `tick` and `signal`.
- `--help` and `--version` no longer load the AST parser they never use
  (~450ms → ~80ms). The engine is imported on demand, which also means the
  progress display is already running during that load.
- Scanning yields the event loop on a time budget while a scan is being observed
  or is cancellable, so a long scan can repaint and can be interrupted. An
  unobserved scan (piped, CI, or a plain library call) never yields and pays
  nothing.

### Fixed

- Library layer (`engine`, `scanners`, `rules`, `reporters`) no longer touches
  `process`, and an eslint rule now enforces that — it must stay host-agnostic
  so an editor extension can drive the same scan.
- Reporters no longer relativize a remote location. A finding whose location is
  a URL was being run through `path.relative()`, which treats it as a path and
  produces confident nonsense (`https://acme.com/jwks.json` rendering as
  `jwks.json`). SARIF additionally no longer pins a remote URI to `SRCROOT`, and
  omits `originalUriBaseIds` entirely when nothing references it.
- The migration plan names each artifact that shares a location. Four keys in
  one JWKS have one URL and no line numbers, so the plan listed that URL four
  times and named none of the keys needing rotation; each entry now carries its
  `kid`.
- The CBOM described HMAC as a `block-cipher` whose functions were
  encrypt/decrypt. HMAC authenticates; it does not encrypt. CycloneDX 1.6 has
  `mac`, which is what HS256 is, with `tag`/`verify`. `curve` was also taken
  from whatever sat in parentheses, reading "HS256" out of `HMAC (HS256)` and
  "ES256, P-256" out of an ECDSA label; it is now matched against real curve
  names, and Ed25519 gains the curve it always should have had.

### Upgrade notes

Nothing here is a breaking API change — every new field is additive and the
existing JSON keys, exit codes and rule ids are unchanged. But **your finding
counts will move**, and mostly downwards:

- **Dependencies whose usage is confirmed in source now report as `info`**
  instead of their knowledge-base severity. On a real backend this turned
  `2 high` into `1 high`; the risk did not go away, it moved to the call site
  that can actually be fixed. `info` ranks below every `--fail-on` threshold, so
  a build that failed on a superseded dependency alone will now pass. That is
  intended: it was failing on a capability, not a usage.
- **`jwt.sign(…)` with no `algorithm` option is now a `safe` finding** rather
  than silence. Expect new `safe` entries, and expect the corresponding
  `jsonwebtoken` manifest entry to drop to `info` as a result.
- **Monorepos will report more dependencies**, because every `package.json` in
  the tree is read rather than only the root's. If your root has no manifest,
  0.1.0 reported none at all.
- **Scan scope is smaller and faster.** Framework build directories (`.next`,
  `.nuxt`, `.output`, `.svelte-kit`, `.turbo`, `.cache`, `coverage`, …) are no
  longer walked. If your project keeps real source in one of those names, pass
  `--ignore` for the ones you *do* want skipped and open an issue about the one
  you don't.
- **Interactive runs now animate on stderr.** stdout is byte-for-byte
  unchanged, and the display is skipped automatically when piped or in CI, so
  scripts and pipelines are unaffected. `--no-progress` disables it outright.

## [0.1.0] — 2026-07-19

The first real scanner release. v0.0.1 was a dependency-manifest checker; 0.1.0
adds AST source scanning, artifact scanning, and four reporters — while keeping
the two-runtime-dependency footprint and the "no false positives by design"
promise.

### Added

- **AST source scanner** with **binding-aware detection** — keys off the
  resolved import binding, never the local variable name, and confirms a
  quantum-vulnerable *usage* before reporting. Recognizes all import styles
  (default, named, namespace, renamed, `require`, dynamic `import()`) and
  follows aliasing and method-extraction through the scope.
  - Node `crypto`: `createSign`/`createVerify`, `generateKeyPair(Sync)`
    (`rsa`, `rsa-pss`, `dsa`, `ec`, `ed25519`, `ed448`, `x25519`, `x448`),
    `createECDH`, `createDiffieHellman(Group)`, `publicEncrypt`/`privateDecrypt`,
    and one-shot `crypto.sign`/`verify` (as `review` — the same API signs ML-DSA
    on Node 24.7+).
  - **WebCrypto** `crypto.subtle.*` (`generateKey`/`importKey`/`sign`/`verify`/
    `deriveKey`/`deriveBits`/`encrypt`/`decrypt`) for RSA/ECDSA/ECDH/Ed25519,
    with operation-aware severity.
  - **JWT stack**: `jsonwebtoken`, `jose` (incl. `SignJWT` builder),
    `express-jwt` — algorithm options resolved by best-effort constant
    propagation, with **ML-DSA-44/65/87 recognized as post-quantum (safe)**.
- **Artifact scanner** for JWKS/JWK, PEM private/public keys, and X.509
  certificates, parsed with native `node:crypto`. `kty: AKP` (RFC 9964, ML-DSA)
  is positively detected as safe; certificates valid past ~2030 are elevated.
- **Reporters**: `text` (default), `json` (stable documented schema),
  **`sarif`** (SARIF 2.1.0 for GitHub code scanning), and **`cbom`**
  (CycloneDX 1.6 Cryptographic Bill of Materials, validated against the schema).
- **`--fail-on <critical|high|medium|review>`** exit-code threshold
  (`--strict` is shorthand for `--fail-on high`). Exit codes: `0` clean/reported,
  `1` threshold met, `2` usage/IO error.
- **Positive detection**: ML-KEM/ML-DSA/SLH-DSA usage is reported as `safe`
  ("already post-quantum ✓"), not silently ignored.
- **Resilient scanning**: a file that can't be parsed, or whose AST traversal
  throws (e.g. a duplicate declaration in a vendored/concatenated bundle), is
  recorded in `skipped` and surfaced (text footer + JSON `skipped` array) — never
  silently dropped, and never aborting the scan. One un-analyzable file can't hide
  its neighbours' findings. SARIF `tool.driver.semanticVersion` is populated.
- Fixture-based precision **and** recall test suite, including a dedicated
  false-positive suite (safe-usage, comment/string, shadowing, non-tracked libs).

### Changed

- The v0.0.1 dependency-manifest scan is now the `deps` sub-scanner and merges
  into combined results — existing behavior is preserved.
- Severity encodes the harvest-now-decrypt-later / lifetime philosophy
  consistently across scanners: the RSA family stays `high`+ (encryption-leaning,
  long-lived), while bare elliptic-curve key generation is `medium`; a confirmed
  long-lived or auth usage escalates.

### Security

- Untrusted PEM/JWKS/X.509 input is parsed only with OpenSSL-backed native
  `node:crypto`; every parse is guarded so malformed input is skipped, never
  crashed on and never turned into a false positive.

## [0.0.1] — 2025

### Added

- Initial release: dependency-manifest scanner. Reads `package.json` and reports
  quantum-vulnerable crypto packages against a curated knowledge base. Zero
  dependencies.

[0.2.0]: https://github.com/shorproof/shorproof/releases/tag/v0.2.0
[0.1.0]: https://github.com/shorproof/shorproof/releases/tag/v0.1.0
[0.0.1]: https://github.com/shorproof/shorproof/releases/tag/v0.0.1
