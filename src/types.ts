/**
 * Core shared types for shorproof.
 *
 * Everything here is data-shaped, not behavioural: rules are typed data objects
 * consumed by scanners; findings are a discriminated union that reporters walk
 * with exhaustive `switch` statements. Keep this file dependency-free.
 */

// --- Severity ------------------------------------------------------------

/**
 * Severity ladder, most severe first. Encodes the brand's severity philosophy:
 * - critical: Shor-breakable asymmetric crypto protecting long-lived secrets/signatures.
 * - high:     Shor-breakable usage with typical exposure (JWT signing, TLS-adjacent keys).
 * - medium:   quantum-weakened but manageable, or classically-weak-already.
 * - review:   crypto-capable surface where usage could not be confirmed statically.
 * - safe:     verified post-quantum / symmetric-at-strength / password hashing.
 * - info:     inventory only — a crypto-capable import with no confirmed vulnerable usage.
 */
export const SEVERITIES = ['critical', 'high', 'medium', 'review', 'safe', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Numeric rank for sorting and threshold comparison. Lower = more severe. */
export const SEVERITY_RANK: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  review: 3,
  safe: 4,
  info: 5,
});

// --- Category ------------------------------------------------------------

/**
 * The cryptographic function a rule concerns. Fixed set — contributors classify
 * every rule into one of these so reporters (esp. CBOM) can map cleanly.
 */
export const CATEGORIES = [
  'signature',
  'kem',
  'key-exchange',
  'hash',
  'symmetric',
  'artifact',
] as const;
export type Category = (typeof CATEGORIES)[number];

// --- Migration role ------------------------------------------------------

/**
 * What a finding *does* in the crypto lifecycle. Severity says how bad
 * something is; this says where it sits in a migration, which is a different
 * question and the one a plan has to answer.
 *
 * It exists because signature migration has an ordering trap. Switching a
 * signer to ML-DSA before every verifier accepts it rejects every token in
 * production — so verifiers must move first, and a plan cannot work that out
 * from severity, category or rule id alone. In particular, `jsonwebtoken.sign`
 * and `jsonwebtoken.verify` produce the *same* rule id (`jsonwebtoken/rs256`),
 * so the signer/verifier distinction has to be carried on the finding.
 *
 * - `verify`    — accepts a signature. Migrates first: accepting both algorithms
 *                 breaks nothing and unblocks everything after it.
 * - `keygen`    — creates or loads key material in code.
 * - `keystore`  — key material at rest (a private-key file).
 * - `publish`   — key material published for others to verify against
 *                 (a JWKS entry, a certificate, a public key).
 * - `sign`      — produces a signature. Migrates only once verifiers accept the
 *                 new algorithm and the new key is published.
 * - `encrypt`   — encryption or key agreement. A different clock entirely:
 *                 no ordering constraint, but recorded ciphertext is already
 *                 exposed to harvest-now-decrypt-later.
 * - `inventory` — a dependency-manifest match. A capability, not a call site.
 */
export const MIGRATION_ROLES = [
  'verify',
  'keygen',
  'keystore',
  'publish',
  'sign',
  'encrypt',
  'inventory',
] as const;
export type MigrationRole = (typeof MIGRATION_ROLES)[number];

// --- Crypto agility ------------------------------------------------------

/**
 * Where a call site's algorithm choice is written — and therefore what it costs
 * to change it. Ordered least to most agile.
 *
 * This is not a severity and must never be treated as one: two call sites can
 * be equally quantum-vulnerable while migrating one costs fourteen edits and
 * the other costs none. Severity answers "how exposed am I"; this answers "how
 * hard is it to change", which is the question every migration plan runs into
 * and no scanner has been measuring.
 *
 * - `inline`   — a literal at the call site. One edit per site.
 * - `local`    — a `const` inside a function. One edit for that function.
 * - `module`   — a module-level `const`. One edit changes every site in the file.
 * - `imported` — defined in another module: a single edit point, outside this scan.
 * - `config`   — `process.env.X`, or a function parameter. Chosen at run time;
 *                no code edit at all. The agile end of the scale.
 * - `dynamic`  — computed, and not statically resolvable.
 *
 * Every value is an AST fact — a parameter is a parameter, an import is an
 * import — never a guess about what an identifier's name suggests.
 */
export const AGILITY_SOURCES = [
  'inline',
  'local',
  'module',
  'imported',
  'config',
  'dynamic',
] as const;
export type AgilitySource = (typeof AGILITY_SOURCES)[number];

/** How a finding's algorithm choice is supplied, and where to change it. */
export interface Agility {
  readonly source: AgilitySource;
  /** 1-based position of the literal that supplies the value — the edit point. */
  readonly line?: number;
  readonly column?: number;
  /** The binding or environment variable the value travelled through. */
  readonly name?: string;
}

// --- Confidence ----------------------------------------------------------

/**
 * How sure we are the finding is real. Deliberately a coarse enum, not a number:
 * fake-precise numeric scores are a competitor anti-pattern we reject.
 */
export const CONFIDENCES = ['high', 'medium', 'low'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

// --- Rules ---------------------------------------------------------------

/**
 * Shared metadata every rule carries. Scanner-specific rule types extend this
 * with their matching criteria (e.g. a package name, an API signature). The
 * engine and reporters only ever depend on this shared shape.
 */
export interface Rule {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: Category;
  /** The concrete algorithm/primitive, e.g. "RSA", "ECDSA", "ML-DSA-65". */
  readonly algorithm: string;
  readonly confidence: Confidence;
  /** One honest sentence a cryptographer would sign off on. */
  readonly why: string;
  /** Concrete migration hint, e.g. "ML-DSA via jose >= v6 or Node 24.7+". */
  readonly migration: string;
  /**
   * True when severity turns on a *lifetime* clock (data-at-rest that must stay
   * secret for years, or signatures/certs valid past the migration deadline)
   * rather than on immediate exposure. Drives wording, not drama.
   */
  readonly lifetimeSensitive: boolean;
}

/** A dependency-manifest rule: matches an exact npm package name. */
export interface DepRule extends Rule {
  /** The npm package name this rule fires on. */
  readonly package: string;
}

/**
 * An AST source rule. Fires when a call expression's callee resolves — through
 * the binding layer, regardless of local variable name — to one of `exports`
 * imported from one of `modules`.
 *
 * Most rules fire on the call unconditionally (the API itself is the finding).
 * A few APIs select their primitive via the first argument (Node's
 * `generateKeyPair('rsa', …)`); those are expressed as sibling rules that share
 * an export and differ by `firstArg`, plus one `firstArgFallback` rule that
 * fires only when the argument can't be resolved to a known value. This keeps
 * argument dispatch in the rule data, not the engine.
 */
export interface AstRule extends Rule {
  /** Where this call sits in a migration — see {@link MigrationRole}. */
  readonly role: MigrationRole;
  /** Module specifiers the export may come from, e.g. ['crypto', 'node:crypto']. */
  readonly modules: readonly string[];
  /** Exported function name(s) this rule matches, e.g. ['generateKeyPair', 'generateKeyPairSync']. */
  readonly exports: readonly string[];
  /** If set, fire only when the call's first argument is exactly this string literal. */
  readonly firstArg?: string;
  /**
   * Family fallback: fire only when the same export has `firstArg` siblings but
   * the call's first argument couldn't be resolved to any of them (e.g. a
   * computed key type). Lower confidence by nature — a review-level finding.
   */
  readonly firstArgFallback?: boolean;
}

/**
 * Outcome metadata for a specific JWA/COSE algorithm value (e.g. 'RS256',
 * 'ML-DSA-65'), shared across JWT libraries so one algorithm knowledge base
 * serves jsonwebtoken and jose alike. Post-quantum algs carry `severity: 'safe'`
 * — positive detection ("already post-quantum ✓"), not silence.
 */
export interface AlgOutcome {
  readonly severity: Severity;
  readonly category: Category;
  readonly algorithm: string;
  readonly confidence: Confidence;
  readonly lifetimeSensitive: boolean;
  readonly why: string;
  readonly migration: string;
}

/**
 * How a JWT library call carries its algorithm. The AST scanner reads the
 * argument at `algArgIndex` — either the algorithm directly (jose
 * `generateKeyPair('ES256')`) or, when `algOptionKey` is set, that key of an
 * options object (jsonwebtoken `sign(…, { algorithm })`); an array when
 * `algIsArray` (jsonwebtoken `verify(…, { algorithms: [] })`). Values are
 * resolved by best-effort constant propagation and looked up in the shared JWA
 * table. A confirmed call whose algorithm can't be resolved yields a `review`
 * finding, never a confident classical one.
 */
export interface JwtCallRule {
  readonly modules: readonly string[];
  readonly export: string;
  /**
   * Where this call sits in a migration. Carried here because the rule id
   * cannot say it: `sign` and `verify` share a `ruleIdPrefix`, so both produce
   * `jsonwebtoken/rs256` — and a migration plan has to move verifiers first.
   */
  readonly role: MigrationRole;
  readonly algArgIndex: number;
  /** If set, the alg is `options[algArgIndex][algOptionKey]`; if omitted, the arg itself is the alg. */
  readonly algOptionKey?: string;
  /**
   * The algorithm the library uses when the option is simply absent, where the
   * library documents and enforces one. Only set this from the library's own
   * source, never from an assumption: it turns silence into a positive finding,
   * and a wrong default would be a confident lie.
   *
   * Staying quiet on these is not neutral. A service that signs with the safe
   * default produces no confirmed usage at all, so its manifest entry keeps
   * full severity — the report then warns about a library whose actual use in
   * that codebase is provably fine.
   */
  readonly defaultAlg?: string;
  readonly algIsArray: boolean;
  /** ruleId prefix (`<prefix>/<alg>`) and review-finding metadata. */
  readonly ruleIdPrefix: string;
  readonly reviewRuleId: string;
  readonly reviewTitle: string;
  readonly reviewWhy: string;
  readonly reviewMigration: string;
}

// --- Findings ------------------------------------------------------------

export interface Location {
  /** Absolute or repo-relative path of the file the finding lives in. */
  readonly file: string;
  readonly line?: number;
  readonly column?: number;
}

/** Fields shared by every finding, regardless of which scanner produced it. */
interface FindingBase {
  readonly ruleId: string;
  readonly severity: Severity;
  readonly category: Category;
  /** Where this sits in a migration — see {@link MigrationRole}. */
  readonly role: MigrationRole;
  /**
   * Set when the finding is in test code. Never affects severity — an RSA key
   * generated in a test is still RSA — but a reader weighing "harvest now,
   * decrypt later" against a throwaway key in a unit test deserves to be told
   * which one they are looking at.
   */
  readonly context?: 'test';
  readonly algorithm: string;
  readonly title: string;
  readonly why: string;
  readonly migration: string;
  readonly confidence: Confidence;
  readonly lifetimeSensitive: boolean;
  readonly location: Location;
}

/** A finding from the dependency-manifest scanner. */
export interface DepFinding extends FindingBase {
  readonly source: 'deps';
  readonly package: string;
  readonly range: string;
}

/** A finding from the AST source scanner (M2+). */
export interface AstFinding extends FindingBase {
  readonly source: 'ast';
  readonly snippet: string;
  /**
   * How this call site's algorithm is supplied — present only where an
   * algorithm was actually chosen in code. A dependency in a manifest and a key
   * file on disk have no such choice to describe, so they carry none rather
   * than a filled-in default that would be fiction.
   */
  readonly agility?: Agility;
}

/** A finding from the artifact scanner — JWKS/PEM/certs (M4+). */
export interface ArtifactFinding extends FindingBase {
  readonly source: 'artifact';
  readonly detail?: string;
}

/** Discriminated union of all finding kinds. Switch on `source`. */
export type Finding = DepFinding | AstFinding | ArtifactFinding;

// --- Scanner plug-in contract -------------------------------------------

/** Everything a scanner needs to do its work. Grows as scanners are added. */
export interface ScanContext {
  /** Absolute path to the scan root. */
  readonly root: string;
  /**
   * The files this scanner owns, already filtered to its `extensions`. The
   * engine walks the tree exactly once and hands each scanner its slice, so the
   * tree is read once and the file counts are known before any scanning starts
   * — which is what lets progress report a real denominator. A scanner that
   * declares no extensions (e.g. `deps`, which reads one known path) gets an
   * empty array and finds its own input.
   */
  readonly files: readonly string[];
  /**
   * Called once per file, after the scanner is done with it. This single hook
   * carries three concerns that all live at the same instant:
   *
   * - **progress** — the engine counts the call,
   * - **cancellation** — it throws if `signal` has been aborted,
   * - **yielding** — it returns a promise when the event loop is overdue a
   *   breath, so a terminal renderer (or an editor UI) can actually repaint.
   *
   * It returns `void` on the vast majority of calls and a promise only when it
   * is time to yield, so the common path costs nothing. Callers must await the
   * result when there is one:
   *
   * ```ts
   * const pending = ctx.tick?.(file);
   * if (pending) await pending;
   * ```
   *
   * Call it exactly once per file, on every path — including files that were
   * unreadable or skipped. A missed tick makes the progress bar under-count and
   * never reach the end, which is precisely the kind of dishonest UI this
   * design exists to avoid.
   */
  readonly tick?: (file: string) => void | Promise<void>;
  /** Aborts the scan when signalled. Checked at every `tick` and between phases. */
  readonly signal?: AbortSignal;
}

/**
 * A file a scanner could not analyze (e.g. an unparseable source file, or one
 * whose AST traversal threw). Reported explicitly rather than skipped silently:
 * a hidden skip is a blind spot, and a single such file must never mask the
 * findings in its neighbours.
 */
export interface SkippedFile {
  /** Absolute or repo-relative path of the file that was skipped. */
  readonly file: string;
  /** Short human reason, e.g. "parse error" or "analysis error: Duplicate declaration". */
  readonly reason: string;
}

/** What a scanner returns: its findings, plus any files it could not analyze. */
export interface ScanReport {
  readonly findings: readonly Finding[];
  readonly skipped?: readonly SkippedFile[];
}

/** A pluggable scanner. The engine runs each registered scanner and merges output. */
export interface Scanner {
  /** Stable identifier, e.g. "deps". Used in diagnostics and `--scanner` filtering. */
  readonly name: string;
  /**
   * Lowercase, dot-prefixed file extensions this scanner consumes, e.g.
   * ['.ts', '.js']. The engine walks the tree once for the union of every
   * scanner's extensions and passes back the matching slice in
   * `ScanContext.files`. Omit it for a scanner that reads a known path instead
   * of a tree (the `deps` manifest scan); it then receives no files.
   */
  readonly extensions?: readonly string[];
  /**
   * Narrows the extension match further, when a scanner wants specific files
   * rather than a file type — `deps` wants every `package.json`, not every
   * `.json`. Applied by the engine when it builds the slice, so the scanner's
   * file count is exactly what it will process and progress stays truthful.
   */
  readonly matches?: (file: string) => boolean;
  scan(ctx: ScanContext): Promise<ScanReport> | ScanReport;
}

/** Aggregate counts by severity for summaries and exit-code decisions. */
export type SeverityCounts = Record<Severity, number>;

/** The merged result of a full scan. */
export interface ScanResult {
  readonly tool: 'shorproof';
  readonly version: string;
  readonly root: string;
  readonly findings: readonly Finding[];
  readonly counts: SeverityCounts;
  /** Names of the scanners that ran. */
  readonly scanners: readonly string[];
  /** Files that could not be analyzed, across all scanners. Empty when none. */
  readonly skipped: readonly SkippedFile[];
}
