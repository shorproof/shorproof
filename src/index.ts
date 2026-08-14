/**
 * Public library API. Importing `shorproof` gives you the engine, the reporters,
 * and the types — the same building blocks the CLI uses.
 *
 * Everything reachable from here is host-agnostic: no terminal, no `process`,
 * no output formatting decisions. `scan()` reports what it is doing through
 * `onProgress` and stops when told to through `signal`, so an editor extension
 * can drive it exactly as the CLI does. The terminal rendering lives outside
 * this surface, in `src/terminal/`.
 */
export { scan, DEFAULT_SCANNERS } from './engine.ts';
export type { ScanOptions } from './engine.ts';
export type { ScanProgressEvent, ProgressListener } from './progress.ts';
export { scanSource } from './scanners/ast.ts';
export { renderText, renderJson, renderPlan, renderAgility } from './reporters/index.ts';
export type { ReportFormat, TextReportOptions } from './reporters/index.ts';
export { MIGRATION_ROLES, AGILITY_SOURCES } from './types.ts';
export { RECIPES } from './rules/recipes.ts';
export type { Recipe } from './rules/recipes.ts';
// Live-issuer auditing. Kept out of the default scan path on purpose: importing
// it is the only way to reach code that makes a network request.
export { auditIssuer, auditIssuers, discoveryUrl } from './oidc/fetch.ts';
export type { OidcOptions, IssuerAudit } from './oidc/fetch.ts';
export { analyzeDiscovery } from './oidc/analyze.ts';
export { depsScanner } from './scanners/deps.ts';
export { DEP_RULES } from './rules/index.ts';
export { VERSION } from './version.ts';
export type {
  Severity,
  Category,
  MigrationRole,
  AgilitySource,
  Agility,
  Confidence,
  Rule,
  DepRule,
  Finding,
  DepFinding,
  AstFinding,
  ArtifactFinding,
  Location,
  Scanner,
  ScanContext,
  ScanReport,
  ScanResult,
  SkippedFile,
  SeverityCounts,
} from './types.ts';
