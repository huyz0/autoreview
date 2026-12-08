import { defineConfig } from 'eslint/config';

export default defineConfig([
  {
    files: ['src/**/*.ts'],
    ignores: ['src/ui/Status.ts'],
    rules: {
      'no-restricted-imports': ['error', {
        paths: [{ name: '@example/status', message: 'Import the local status wrapper.' }],
      }],
    },
  },
  {
    files: ['src/**/*.test.ts'],
    rules: { 'no-restricted-imports': 'off' },
  },
]);
