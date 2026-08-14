import { readFileSync } from 'node:fs';
import type { NodePath, Scope } from '@babel/traverse';
import type { ParseResult } from '@babel/parser';
import type * as t from '@babel/types';
import type {
  Agility,
  AlgOutcome,
  AstFinding,
  AstRule,
  Category,
  Confidence,
  JwtCallRule,
  MigrationRole,
  Scanner,
  ScanContext,
  ScanReport,
  Severity,
  SkippedFile,
} from '../types.ts';
import {
  NODE_CRYPTO_RULES,
  JSONWEBTOKEN_RULES,
  JWT_MIDDLEWARE_RULES,
  JOSE_RULES,
  JOSE_SIGN_BUILDERS,
  JOSE_BUILDER_REVIEW,
  WEBCRYPTO_METHODS,
  webcryptoOutcome,
} from '../rules/index.ts';
import { JWA_ALGS } from '../rules/jwa.ts';
import { parseSource, traverse } from '../babel.ts';
import { resolveCallTarget, resolveCallee, type CallTarget } from './binding.ts';
import {
  objectProperty,
  resolve,
  resolveArray,
  resolveObject,
  type Resolution,
} from './constprop.ts';

/** Source extensions the AST scanner parses. */
const SOURCE_EXTENSIONS = ['.js', '.cjs', '.mjs', '.jsx', '.ts', '.cts', '.mts', '.tsx'] as const;

/** Everything needed to build a finding, independent of which analyzer produced it. */
interface FindingParts {
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: Category;
  readonly role: MigrationRole;
  readonly algorithm: string;
  readonly confidence: Confidence;
  readonly lifetimeSensitive: boolean;
  readonly why: string;
  readonly migration: string;
  readonly agility?: Agility;
}

/** A one-line, whitespace-collapsed excerpt of the call, for the report. */
function snippetOf(call: t.CallExpression, source: string): string {
  const { start, end } = call;
  if (typeof start !== 'number' || typeof end !== 'number') return '';
  const raw = source.slice(start, end).replace(/\s+/g, ' ').trim();
  return raw.length > 100 ? `${raw.slice(0, 99)}…` : raw;
}

function makeAstFinding(
  parts: FindingParts,
  file: string,
  call: t.CallExpression,
  source: string,
): AstFinding {
  const start = call.loc?.start;
  return {
    source: 'ast',
    ruleId: parts.ruleId,
    severity: parts.severity,
    category: parts.category,
    role: parts.role,
    algorithm: parts.algorithm,
    title: parts.title,
    why: parts.why,
    migration: parts.migration,
    confidence: parts.confidence,
    lifetimeSensitive: parts.lifetimeSensitive,
    location: {
      file,
      line: start?.line,
      // Babel columns are 0-based; report 1-based to match editors.
      column: start ? start.column + 1 : undefined,
    },
    snippet: snippetOf(call, source),
    ...(parts.agility ? { agility: parts.agility } : {}),
  };
}

// --- node:crypto analyzer -----------------------------------------------

const AST_RULES: readonly AstRule[] = NODE_CRYPTO_RULES;

/** The first argument of a call, if it is a plain string literal. */
function firstStringArg(call: t.CallExpression): string | null {
  const arg = call.arguments[0];
  return arg?.type === 'StringLiteral' ? arg.value : null;
}

/**
 * The node:crypto rules that fire for a resolved call. Unconditional rules (the
 * API itself is the finding) always fire. For a family that discriminates on the
 * first argument (generateKeyPair), the matching `firstArg` rule fires; if the
 * argument can't be resolved, the `firstArgFallback` rule fires as review.
 */
function matchRules(module: string, exportName: string, call: t.CallExpression): AstRule[] {
  const family = AST_RULES.filter(
    (rule) => rule.modules.includes(module) && rule.exports.includes(exportName),
  );
  if (family.length === 0) return [];

  const matched: AstRule[] = [];
  const argValue = firstStringArg(call);
  let hasConditional = false;
  let conditionalHit = false;

  for (const rule of family) {
    if (rule.firstArgFallback) continue;
    if (rule.firstArg === undefined) {
      matched.push(rule);
      continue;
    }
    hasConditional = true;
    if (argValue !== null && rule.firstArg === argValue) {
      matched.push(rule);
      conditionalHit = true;
    }
  }

  if (hasConditional && !conditionalHit) {
    const fallback = family.find((rule) => rule.firstArgFallback);
    if (fallback) matched.push(fallback);
  }

  return matched;
}

/**
 * Agility for a node:crypto rule. A `firstArg` rule can only match a string
 * literal written at the call site, so where one fires the choice is `inline`
 * by construction — no inference involved. The unresolved-family fallback is
 * exactly the opposite case.
 */
function nodeCryptoAgility(rule: AstRule, call: t.CallExpression): Agility | undefined {
  if (rule.firstArgFallback) return { source: 'dynamic' };
  if (rule.firstArg === undefined) return undefined; // the API is the finding; no algorithm was chosen
  const arg = call.arguments[0];
  const start = arg?.loc?.start;
  return { source: 'inline', ...(start ? { line: start.line, column: start.column + 1 } : {}) };
}

function ruleParts(rule: AstRule, call: t.CallExpression): FindingParts {
  const agility = nodeCryptoAgility(rule, call);
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
    role: rule.role,
    ...(agility ? { agility } : {}),
    algorithm: rule.algorithm,
    confidence: rule.confidence,
    lifetimeSensitive: rule.lifetimeSensitive,
    why: rule.why,
    migration: rule.migration,
  };
}

function analyzeNodeCrypto(
  target: CallTarget,
  path: NodePath<t.CallExpression>,
  file: string,
  source: string,
): AstFinding[] {
  return matchRules(target.module, target.exportName, path.node).map((rule) =>
    makeAstFinding(ruleParts(rule, path.node), file, path.node, source),
  );
}

// --- JWT analyzer (jsonwebtoken) ----------------------------------------

const JWT_RULES: readonly JwtCallRule[] = [
  ...JSONWEBTOKEN_RULES,
  ...JWT_MIDDLEWARE_RULES,
  ...JOSE_RULES,
];

/**
 * The role is passed in rather than read from the algorithm outcome: one
 * algorithm (RS256) means different work depending on whether the call signs
 * with it or accepts it, and only the caller knows which.
 */
/** A resolution that yielded nothing and told us nothing about why. */
const UNRESOLVED: Resolution = { value: null, source: 'dynamic' };

/** The agility record for a resolved value: the same facts, minus the value. */
function agilityOf(resolution: Resolution): Agility {
  return {
    source: resolution.source,
    ...(resolution.line !== undefined ? { line: resolution.line } : {}),
    ...(resolution.column !== undefined ? { column: resolution.column } : {}),
    ...(resolution.name !== undefined ? { name: resolution.name } : {}),
  };
}

/**
 * The most informative reason a set of unresolved values failed to resolve.
 * "Configured at run time" is a real answer and a good one; "computed" is an
 * admission. Preferring the former stops a genuinely agile call site from being
 * reported with the same shrug as an unanalysable one.
 */
function pickReason(unresolved: readonly Resolution[]): Resolution {
  return (
    unresolved.find((r) => r.source === 'config') ??
    unresolved.find((r) => r.source === 'imported') ??
    unresolved[0] ??
    UNRESOLVED
  );
}

function algParts(
  ruleIdPrefix: string,
  label: string,
  alg: string,
  outcome: AlgOutcome,
  role: MigrationRole,
  agility?: Agility,
): FindingParts {
  return {
    ruleId: `${ruleIdPrefix}/${alg.toLowerCase()}`,
    title: `${label} — ${alg}`,
    severity: outcome.severity,
    category: outcome.category,
    role,
    ...(agility ? { agility } : {}),
    algorithm: outcome.algorithm,
    confidence: outcome.confidence,
    lifetimeSensitive: outcome.lifetimeSensitive,
    why: outcome.why,
    migration: outcome.migration,
  };
}

/**
 * A confirmed call whose algorithm could not be read. The wording now depends
 * on *why*, because those are not the same situation: an algorithm supplied by
 * configuration is the agile arrangement this tool wants people to reach, and
 * telling them it "couldn't be resolved" reads as a complaint about good code.
 */
function reviewParts(rule: JwtCallRule, reason: Resolution): FindingParts {
  const configured = reason.source === 'config';
  const named = reason.name ? ` (\`${reason.name}\`)` : '';
  const why = configured
    ? `${rule.reviewWhy} Here it is supplied at run time${named} — good for crypto agility, since switching algorithms needs no code change, but it means the algorithm in use cannot be read from the source. Check what your configuration actually sets.`
    : reason.source === 'imported'
      ? `${rule.reviewWhy} Here it comes from another module${named}, which this scan did not follow.`
      : rule.reviewWhy;

  return {
    ruleId: rule.reviewRuleId,
    title: rule.reviewTitle,
    severity: 'review',
    category: 'signature',
    role: rule.role,
    agility: agilityOf(reason),
    algorithm: 'unresolved',
    confidence: 'low',
    lifetimeSensitive: false,
    why,
    migration: configured
      ? 'Confirm which algorithm the configuration selects; if it is RS/PS/ES, plan a move to ML-DSA (FIPS 204) — the switch itself is already a config change, not a code change.'
      : rule.reviewMigration,
  };
}

/**
 * The finding for a call that relies on its library's default algorithm. The
 * algorithm is as confirmed as an explicit one — the library enforces it — so
 * the outcome comes from the same JWA table, with the wording saying where the
 * value came from rather than implying it was written down.
 */
function defaultAlgFindings(
  rule: JwtCallRule,
  path: NodePath<t.CallExpression>,
  file: string,
  source: string,
): AstFinding[] {
  const alg = rule.defaultAlg;
  if (alg === undefined) return [];
  const outcome = JWA_ALGS[alg];
  if (!outcome) return [];

  const parts = algParts(rule.ruleIdPrefix, `${rule.ruleIdPrefix}.${rule.export}`, alg, outcome, rule.role, {
    source: 'inline',
  });
  return [
    makeAstFinding(
      {
        ...parts,
        title: `${parts.title} (library default)`,
        why: `${outcome.why} No algorithm option was given, and ${rule.ruleIdPrefix} defaults to ${alg}.`,
      },
      file,
      path.node,
      source,
    ),
  ];
}

/** The options object of a JWT call, resolved through a const binding if needed. */
function optionsObject(
  path: NodePath<t.CallExpression>,
  arg: t.Expression | t.SpreadElement | t.ArgumentPlaceholder,
): t.ObjectExpression | null {
  if (arg.type === 'ObjectExpression') return arg;
  if (arg.type === 'Identifier') return resolveObject(path.scope, arg);
  return null;
}

function analyzeJwt(
  target: CallTarget,
  path: NodePath<t.CallExpression>,
  file: string,
  source: string,
): AstFinding[] {
  const rule = JWT_RULES.find(
    (r) => r.modules.includes(target.module) && r.export === target.exportName,
  );
  if (!rule) return [];

  const arg = path.node.arguments[rule.algArgIndex];

  // Omitting the option is itself an answer where the library documents a
  // default. `jsonwebtoken.sign` signs with HS256 and rejects a key that does
  // not match, so this is a confirmed symmetric usage, not an unknown — and
  // reporting it is what stops the manifest entry for a provably-safe service
  // from keeping full severity for want of any confirmed usage at all.
  const optionsAbsent =
    !arg || arg.type === 'FunctionExpression' || arg.type === 'ArrowFunctionExpression';
  if (optionsAbsent) {
    return rule.defaultAlg ? defaultAlgFindings(rule, path, file, source) : [];
  }

  let algNode: t.Node;
  if (rule.algOptionKey !== undefined) {
    // Options-object mode (jsonwebtoken): the alg is a key of an options object.
    const obj = optionsObject(path, arg);
    // An options object we cannot see into says nothing either way — it may
    // well carry an algorithm. Silence here, never the default.
    if (!obj) return [];
    const found = objectProperty(obj, rule.algOptionKey);
    if (!found) {
      return rule.defaultAlg ? defaultAlgFindings(rule, path, file, source) : [];
    }
    algNode = found;
  } else {
    // Direct-arg mode (jose generateKeyPair): the argument itself is the alg.
    algNode = arg;
  }

  const resolutions = rule.algIsArray
    ? (resolveArray(path.scope, algNode) ?? [UNRESOLVED])
    : [resolve(path.scope, algNode)];

  const findings: AstFinding[] = [];
  const seen = new Set<string>();
  let resolvedAny = false;
  const unresolved: Resolution[] = [];

  for (const resolution of resolutions) {
    const alg = resolution.value;
    if (alg === null) {
      unresolved.push(resolution);
      continue;
    }
    const outcome = JWA_ALGS[alg];
    if (!outcome) {
      // A known string we have no rule for — as unknown as an unresolved one,
      // but the value did come from somewhere, so keep that provenance.
      unresolved.push({ ...resolution, value: null });
      continue;
    }
    resolvedAny = true;
    if (seen.has(alg)) continue;
    seen.add(alg);
    const label = `${rule.ruleIdPrefix}.${rule.export}`;
    findings.push(
      makeAstFinding(
        algParts(rule.ruleIdPrefix, label, alg, outcome, rule.role, agilityOf(resolution)),
        file,
        path.node,
        source,
      ),
    );
  }

  if (unresolved.length > 0 && !resolvedAny) {
    findings.push(makeAstFinding(reviewParts(rule, pickReason(unresolved)), file, path.node, source));
  }
  return findings;
}

// --- jose builder analyzer (SignJWT etc.) -------------------------------

const JOSE_BUILDERS = new Set(JOSE_SIGN_BUILDERS);

/** Does an expression chain root at `new <JoseSignBuilder>(…)` bound to jose? */
function isJoseSignBuilder(node: t.Node, scope: Scope, depth = 0): boolean {
  if (depth > 8) return false;
  if (node.type === 'NewExpression') {
    const target = resolveCallee(scope, node.callee);
    return target?.module === 'jose' && JOSE_BUILDERS.has(target.exportName);
  }
  // chained builder method: X.method(...) → unwrap to X
  if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression') {
    return isJoseSignBuilder(node.callee.object, scope, depth + 1);
  }
  // a variable holding the builder: const s = new SignJWT(...)
  if (node.type === 'Identifier') {
    const binding = scope.getBinding(node.name);
    if (!binding || binding.path.node.type !== 'VariableDeclarator' || !binding.path.node.init) {
      return false;
    }
    return isJoseSignBuilder(binding.path.node.init, binding.scope, depth + 1);
  }
  return false;
}

function joseReviewParts(reason: Resolution): FindingParts {
  const configured = reason.source === 'config';
  const named = reason.name ? ` (\`${reason.name}\`)` : '';
  return {
    ruleId: JOSE_BUILDER_REVIEW.ruleId,
    title: JOSE_BUILDER_REVIEW.title,
    severity: 'review',
    category: 'signature',
    // A jose signing builder — a signer even when its algorithm is unresolved.
    role: 'sign',
    agility: agilityOf(reason),
    algorithm: 'unresolved',
    confidence: 'low',
    lifetimeSensitive: false,
    why: configured
      ? `${JOSE_BUILDER_REVIEW.why} Here it is supplied at run time${named} — good for crypto agility, but it means the algorithm in use cannot be read from the source.`
      : JOSE_BUILDER_REVIEW.why,
    migration: JOSE_BUILDER_REVIEW.migration,
  };
}

/**
 * Detect `new SignJWT(payload).setProtectedHeader({ alg })` (and the other jose
 * signing builders). The alg is the `alg` key of setProtectedHeader's object,
 * resolved through const bindings. Unresolvable → review.
 */
function analyzeJoseBuilder(
  path: NodePath<t.CallExpression>,
  file: string,
  source: string,
): AstFinding[] {
  const callee = path.node.callee;
  if (
    callee.type !== 'MemberExpression' ||
    callee.computed ||
    callee.property.type !== 'Identifier' ||
    callee.property.name !== 'setProtectedHeader'
  ) {
    return [];
  }
  if (!isJoseSignBuilder(callee.object, path.scope)) return [];

  const arg = path.node.arguments[0];
  if (!arg || arg.type === 'SpreadElement' || arg.type === 'ArgumentPlaceholder') return [];

  const obj =
    arg.type === 'ObjectExpression'
      ? arg
      : arg.type === 'Identifier'
        ? resolveObject(path.scope, arg)
        : null;
  if (!obj) return [makeAstFinding(joseReviewParts(UNRESOLVED), file, path.node, source)];

  const algNode = objectProperty(obj, 'alg');
  if (!algNode) return []; // no alg key in the header — nothing to confirm

  const resolution = resolve(path.scope, algNode);
  const alg = resolution.value;
  if (alg === null) {
    return [makeAstFinding(joseReviewParts(resolution), file, path.node, source)];
  }

  const outcome = JWA_ALGS[alg];
  if (!outcome) {
    return [makeAstFinding(joseReviewParts({ ...resolution, value: null }), file, path.node, source)];
  }

  return [
    makeAstFinding(
      algParts('jose', 'jose signer', alg, outcome, 'sign', agilityOf(resolution)),
      file,
      path.node,
      source,
    ),
  ];
}

// --- WebCrypto analyzer (crypto.subtle.*) -------------------------------

const GLOBAL_HOSTS = new Set(['globalThis', 'self', 'window', 'global']);

function isNodeWebcrypto(target: CallTarget | null): boolean {
  return (
    target !== null &&
    (target.module === 'node:crypto' || target.module === 'crypto') &&
    target.exportName === 'webcrypto'
  );
}

/** Is `node` a WebCrypto-bearing crypto object (global crypto, globalThis.crypto, node:crypto.webcrypto)? */
function isWebCryptoHost(node: t.Node, scope: Scope): boolean {
  if (node.type === 'Identifier') {
    // A free `crypto` is the WebCrypto global; a bound name may be node:crypto's webcrypto.
    if (!scope.getBinding(node.name)) return node.name === 'crypto';
    return isNodeWebcrypto(resolveCallee(scope, node));
  }
  if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier') {
    if (
      node.property.name === 'crypto' &&
      node.object.type === 'Identifier' &&
      GLOBAL_HOSTS.has(node.object.name) &&
      !scope.getBinding(node.object.name)
    ) {
      return true; // globalThis.crypto / self.crypto / window.crypto
    }
    return isNodeWebcrypto(resolveCallee(scope, node)); // <ns>.webcrypto
  }
  return false;
}

/** The algorithm name from a WebCrypto algorithm arg: 'X', { name: 'X' }, or a const of either. */
function webcryptoAlgName(scope: Scope, arg: t.Node | undefined): Resolution {
  if (!arg) return UNRESOLVED;
  const obj = resolveObject(scope, arg);
  if (obj) {
    const nameNode = objectProperty(obj, 'name');
    return nameNode ? resolve(scope, nameNode) : UNRESOLVED;
  }
  return resolve(scope, arg);
}

/**
 * Detect `crypto.subtle.<method>(algorithm, …)`. The host must be a WebCrypto
 * object (binding-checked, so a local `crypto` isn't it). Only Shor-relevant
 * algorithms produce a finding; an unresolved algorithm stays quiet, because a
 * WebCrypto alg is just as likely symmetric (AES/HMAC) — no false alarms.
 */
function analyzeWebCrypto(
  path: NodePath<t.CallExpression>,
  file: string,
  source: string,
): AstFinding[] {
  const callee = path.node.callee;
  if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier') {
    return [];
  }
  const rule = WEBCRYPTO_METHODS[callee.property.name];
  if (!rule) return [];

  const subtleExpr = callee.object;
  if (
    subtleExpr.type !== 'MemberExpression' ||
    subtleExpr.computed ||
    subtleExpr.property.type !== 'Identifier' ||
    subtleExpr.property.name !== 'subtle'
  ) {
    return [];
  }
  if (!isWebCryptoHost(subtleExpr.object, path.scope)) return [];

  const arg = path.node.arguments[rule.algArgIndex];
  const algArg = arg && arg.type !== 'SpreadElement' && arg.type !== 'ArgumentPlaceholder' ? arg : undefined;
  const resolution = webcryptoAlgName(path.scope, algArg);
  const algName = resolution.value;
  if (algName === null) return [];

  const outcome = webcryptoOutcome(algName, rule.kind);
  if (!outcome) return []; // AES / SHA / HMAC / PBKDF2 / HKDF — not Shor-relevant

  const label = `crypto.subtle.${callee.property.name}`;
  return [
    makeAstFinding(
      algParts('webcrypto', label, algName, outcome, rule.role, agilityOf(resolution)),
      file,
      path.node,
      source,
    ),
  ];
}

// --- scanner ------------------------------------------------------------

/** Traverse a parsed AST and collect findings. May throw if Babel's scope builder rejects the tree. */
function analyzeAst(ast: ParseResult<t.File>, file: string, source: string): AstFinding[] {
  const findings: AstFinding[] = [];
  traverse(ast, {
    CallExpression(path: NodePath<t.CallExpression>) {
      // jose builders and WebCrypto are method calls on an instance/host, not
      // resolved module-export calls — analyze them directly.
      findings.push(...analyzeJoseBuilder(path, file, source));
      findings.push(...analyzeWebCrypto(path, file, source));

      const target = resolveCallTarget(path);
      if (!target) return;
      findings.push(...analyzeNodeCrypto(target, path, file, source));
      findings.push(...analyzeJwt(target, path, file, source));
    },
  });
  return findings;
}

/**
 * Scan one source string. Exposed (beyond the Scanner) so tests can exercise the
 * binding layer + rule matching on a snippet without touching the filesystem.
 * Returns no findings for an unparseable snippet; may throw if traversal does.
 */
export function scanSource(file: string, source: string): AstFinding[] {
  const ast = parseSource(source, file);
  if (!ast) return [];
  return analyzeAst(ast, file, source);
}

/**
 * The AST source scanner. Walks source files under the root, parses each with
 * Babel, and reports confirmed quantum-vulnerable call sites. A crypto import
 * alone is never a finding — only a confirmed vulnerable *usage* is.
 *
 * A file that cannot be parsed, or whose traversal throws (e.g. Babel's scope
 * builder rejecting a duplicate declaration in a vendored/concatenated file), is
 * recorded in `skipped` and does not abort the scan — one bad file must never
 * hide the findings in the rest of the tree, and the skip is reported, not
 * swallowed.
 */
export const astScanner: Scanner = {
  name: 'ast',
  extensions: SOURCE_EXTENSIONS,
  async scan({ files, tick }: ScanContext): Promise<ScanReport> {
    const findings: AstFinding[] = [];
    const skipped: SkippedFile[] = [];

    /** Analyze one file. Never throws: every failure mode lands in `skipped`. */
    const analyzeFile = (file: string): void => {
      let source: string;
      try {
        source = readFileSync(file, 'utf8');
      } catch {
        return; // unreadable file — skip, don't abort the scan
      }

      const ast = parseSource(source, file);
      if (!ast) {
        skipped.push({ file, reason: 'parse error' });
        return;
      }
      try {
        findings.push(...analyzeAst(ast, file, source));
      } catch (err) {
        skipped.push({ file, reason: `analysis error: ${(err as Error).message}` });
      }
    };

    for (const file of files) {
      // analyzeFile swallows its own failures, so the tick below runs for every
      // file on every path — an under-counted file would leave the progress bar
      // permanently short of its own total.
      analyzeFile(file);
      const pending = tick?.(file);
      if (pending) await pending;
    }

    return { findings, skipped };
  },
};
