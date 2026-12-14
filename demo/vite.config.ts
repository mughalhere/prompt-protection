import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sitePlugin } from './site/plugin.ts';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  plugins: [react(), sitePlugin({ repoRoot: resolve(__dirname, '..'), demoRoot: __dirname })],
  resolve: {
    alias: {
      'prompt-protection/react': resolve(
        __dirname,
        '../src/react/usePromptProtection.ts',
      ),
      'prompt-protection/guard': resolve(__dirname, '../src/guard/index.ts'),
      'prompt-protection/ml': resolve(__dirname, '../src/ml/index.ts'),
      'prompt-protection': resolve(__dirname, '../src/index.ts'),
    },
  },
  base: '/prompt-protection/',
});
