import type { Binding, Scope } from '@babel/traverse';
import type * as t from '@babel/types';
import type { AgilitySource } from '../types.ts';

/**
 * Best-effort constant propagation for the JWT/WebCrypto analyzers — and the
 * record of *where a value came from*, which is a separate question worth as
 * much as the value itself.
 *
 * Options objects and algorithm names are often written inline
 * (`{ algorithm: 'RS256' }`) but just as often reach a call through a `const`
 * (`const OPTS = { algorithm: ALG }`). These helpers resolve a node to its
 * literal value by following `const`/`let`/`var` identifier bindings, up to a
 * depth limit. "Best-effort" is deliberate: anything we can't resolve is
 * reported as unresolved, and the caller degrades to a `review` finding rather
 * than guessing.
 *
 * ## Why provenance is tracked
 *
 * Three codebases can be equally quantum-vulnerable and be worlds apart in what
 * migrating costs:
 *
 * ```js
 * sign(payload, key, { algorithm: 'RS256' });              // 14 sites → 14 edits
 * sign(payload, key, { algorithm: SIGNING_ALG });          // 14 sites → 1 edit
 * sign(payload, key, { algorithm: process.env.JWT_ALG });  // 14 sites → 0 edits
 * ```
 *
 * Reporting all three identically hides the only number anybody planning a
 * migration actually wants. So a resolution carries how the value arrived and
 * where its literal is written — the *edit point* — and that becomes the
 * crypto-agility report.
 *
 * Every classification here is an AST fact, never a guess: a parameter is a
 * parameter, an import is an import, `process.env.X` is `process.env.X`. There
 * is no "this identifier looks like configuration" heuristic, because a wrong
 * agility number is as bad as a wrong finding.
 */

const MAX_DEPTH = 8;

/** Where a resolved value came from, and the place you would edit to change it. */
export interface Resolution {
  /** The string value, or null when it could not be resolved statically. */
  readonly value: string | null;
  readonly source: AgilitySource;
  /** 1-based position of the literal that supplies the value — the edit point. */
  readonly line?: number;
  readonly column?: number;
  /** The binding or env var the value travelled through, for grouping and display. */
  readonly name?: string;
}

const DYNAMIC: Resolution = { value: null, source: 'dynamic' };

/** The initializer of a variable-declarator binding, or null. */
function declaratorInit(binding: Binding): t.Expression | null {
  const node = binding.path.node;
  return node.type === 'VariableDeclarator' && node.init ? node.init : null;
}

/** 1-based position of a node, matching how editors count. */
function positionOf(node: t.Node): { line?: number; column?: number } {
  const start = node.loc?.start;
  return start ? { line: start.line, column: start.column + 1 } : {};
}

/** A binding declared at the top level of the module, so every call site in the file shares it. */
function isModuleScope(scope: Scope): boolean {
  return scope.block.type === 'Program';
}

/**
 * `process.env.X` or `process.env['X']`, where `process` is the global rather
 * than something local that happens to be named `process` — the same
 * binding-first check the WebCrypto host detection uses.
 */
function processEnvName(node: t.Node, scope: Scope): string | null {
  if (node.type !== 'MemberExpression') return null;
  const object = node.object;
  if (
    object.type !== 'MemberExpression' ||
    object.computed ||
    object.object.type !== 'Identifier' ||
    object.object.name !== 'process' ||
    object.property.type !== 'Identifier' ||
    object.property.name !== 'env' ||
    scope.getBinding('process') !== undefined
  ) {
    return null;
  }
  const key = node.property;
  if (!node.computed && key.type === 'Identifier') return key.name;
  if (node.computed && key.type === 'StringLiteral') return key.value;
  return 'process.env';
}

/**
 * Resolve a node to a string constant, recording how it got there.
 *
 * The `source` describes the *definition* that supplies the value, not the
 * first hop taken to reach it: with `const A = 'RS256'` at module scope and
 * `const B = A` inside a function, editing `A` is what changes every caller, so
 * the resolution reports the module-level definition. The edit point is always
 * the literal's own position.
 */
export function resolve(scope: Scope, node: t.Node, depth = 0): Resolution {
  if (depth > MAX_DEPTH) return DYNAMIC;

  if (node.type === 'StringLiteral') {
    return { value: node.value, source: 'inline', ...positionOf(node) };
  }

  const envName = processEnvName(node, scope);
  if (envName !== null) {
    // Chosen at run time. The algorithm cannot be seen from here — but nothing
    // needs editing to change it either, which is the agile end of the scale.
    return { value: null, source: 'config', name: envName };
  }

  if (node.type !== 'Identifier') return DYNAMIC;

  const binding = scope.getBinding(node.name);
  if (!binding) return DYNAMIC;

  // A parameter is supplied by the caller: runtime configuration by another name.
  if (binding.kind === 'param') return { value: null, source: 'config', name: node.name };
  // An import: a single definition, in a module this scan is not looking at.
  if (binding.kind === 'module') return { value: null, source: 'imported', name: node.name };

  const init = declaratorInit(binding);
  if (!init) return DYNAMIC;

  const inner = resolve(binding.scope, init, depth + 1);
  if (inner.value === null) return inner; // config/imported/dynamic propagates unchanged
  // A deeper binding already owns the edit point; don't reclassify it as this one.
  if (inner.source !== 'inline') return inner;

  return {
    value: inner.value,
    source: isModuleScope(binding.scope) ? 'module' : 'local',
    line: inner.line,
    column: inner.column,
    name: node.name,
  };
}

/** Resolve each element of an array expression independently, keeping provenance. */
export function resolveArray(scope: Scope, node: t.Node, depth = 0): Resolution[] | null {
  if (depth > MAX_DEPTH) return null;
  if (node.type === 'ArrayExpression') {
    return node.elements.map((el) =>
      el && el.type !== 'SpreadElement' ? resolve(scope, el, depth + 1) : DYNAMIC,
    );
  }
  if (node.type === 'Identifier') {
    const binding = scope.getBinding(node.name);
    if (binding?.kind === 'param') return [{ value: null, source: 'config', name: node.name }];
    if (binding?.kind === 'module') return [{ value: null, source: 'imported', name: node.name }];
    const init = binding && declaratorInit(binding);
    return init ? resolveArray(binding.scope, init, depth + 1) : null;
  }
  return null;
}

/** Resolve a node to a string constant. The value-only view of {@link resolve}. */
export function resolveString(scope: Scope, node: t.Node, depth = 0): string | null {
  return resolve(scope, node, depth).value;
}

/**
 * Resolve a node to an array of string constants (each element resolved
 * independently; unresolvable elements are null). Follows const bindings.
 */
export function resolveStringArray(scope: Scope, node: t.Node, depth = 0): (string | null)[] | null {
  return resolveArray(scope, node, depth)?.map((r) => r.value) ?? null;
}

/** Resolve a node to an object expression, following const identifier bindings. */
export function resolveObject(scope: Scope, node: t.Node, depth = 0): t.ObjectExpression | null {
  if (depth > MAX_DEPTH) return null;
  if (node.type === 'ObjectExpression') return node;
  if (node.type === 'Identifier') {
    const binding = scope.getBinding(node.name);
    const init = binding && declaratorInit(binding);
    return init ? resolveObject(binding.scope, init, depth + 1) : null;
  }
  return null;
}

/** The value node of a non-computed object property by key, or null. */
export function objectProperty(obj: t.ObjectExpression, key: string): t.Node | null {
  for (const prop of obj.properties) {
    if (prop.type !== 'ObjectProperty' || prop.computed) continue;
    const k = prop.key;
    const name = k.type === 'Identifier' ? k.name : k.type === 'StringLiteral' ? k.value : null;
    if (name === key) return prop.value;
  }
  return null;
}
