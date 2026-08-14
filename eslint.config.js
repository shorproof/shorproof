import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    // `scripts/demo/project` is a fixture the demo GIF is generated from, not
    // source: it is deliberately written the way a real project would be.
    ignores: [
      'dist/**',
      'node_modules/**',
      'test/fixtures/**',
      'bin/**',
      'scripts/demo/project/**',
      'scripts/demo/.work/**',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      // Enforce the erasableSyntaxOnly stance at lint time too.
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
    },
  },
  {
    // The library layer must stay host-agnostic. A future VS Code extension is
    // meant to drive the same engine, scanners, rules and reporters, so nothing
    // here may reach for the terminal or for process-global state: progress is
    // reported as events and cancellation arrives as an AbortSignal. Only
    // `src/cli.ts` and `src/terminal/**` are allowed to know about a terminal —
    // this rule is what keeps that boundary from eroding one convenient
    // `process.stdout.write` at a time.
    files: [
      'src/engine.ts',
      'src/progress.ts',
      'src/types.ts',
      'src/walk.ts',
      'src/babel.ts',
      'src/version.ts',
      'src/scanners/**/*.ts',
      'src/rules/**/*.ts',
      'src/reporters/**/*.ts',
    ],
    rules: {
      'no-restricted-globals': [
        'error',
        {
          name: 'process',
          message:
            'The library layer must stay host-agnostic (VS Code extension reuse). Take the value as a parameter, or move the code to src/cli.ts / src/terminal/.',
        },
        {
          name: 'console',
          message:
            'The library layer must not write output. Return data, or report it through the progress events in src/progress.ts.',
        },
      ],
      'no-restricted-imports': [
        'error',
        {
          paths: [
            {
              name: 'node:tty',
              message: 'Terminal-only code belongs in src/terminal/, not the library layer.',
            },
          ],
        },
      ],
    },
  },
  {
    // Tests may use looser assertions, and the progress tests assert on the
    // literal ANSI escapes the display writes — control characters are the
    // subject matter there, not an accident.
    files: ['test/**/*.ts'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'off',
      'no-control-regex': 'off',
    },
  },
  {
    // Plain-JS dev scripts run on Node; declare the globals they use.
    files: ['scripts/**/*.mjs'],
    languageOptions: {
      globals: { process: 'readonly', console: 'readonly', URL: 'readonly' },
    },
  },
);
