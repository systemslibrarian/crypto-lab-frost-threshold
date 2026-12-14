import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-frost-threshold/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'frost-threshold-python-kit.zip',
      prefix: 'frost-threshold-python-kit',
    }),
  ],
  worker: { format: 'es' },
  build: {
    target: 'es2022',
    sourcemap: true,
  },
  test: {
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
  // Pin the preview port. Without this, `vite preview` binds its default 4173 —
  // a port a dozen labs in this fleet shared — so this lab could squat on a
  // sibling's harness. It also matches the BASE_URL fallback in
  // scripts/a11y-check.mjs, which only connects to a URL and never starts a
  // server. Callers that pin their own port (playwright.config.ts on 4640, the
  // verify:a11y script on 4400) pass --port explicitly and still override this.
  preview: { port: 4640, strictPort: true }
});
