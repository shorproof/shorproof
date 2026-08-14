/**
 * Reporter registry. Text is the default; JSON, SARIF and CBOM are machine
 * formats; plan is Markdown for a human to act on.
 */
export { renderText } from './text.ts';
export type { TextReportOptions } from './text.ts';
export { renderJson } from './json.ts';
export { renderSarif } from './sarif.ts';
export { renderCbom } from './cbom.ts';
export { renderPlan } from './plan.ts';
export { renderAgility } from './agility.ts';

export const REPORT_FORMATS = ['text', 'json', 'sarif', 'cbom', 'plan', 'agility'] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

/** Narrow an untrusted string to a supported report format. */
export function isReportFormat(value: string): value is ReportFormat {
  return (REPORT_FORMATS as readonly string[]).includes(value);
}
