import { defineConfig } from 'vite'

export default defineConfig({
  build: {
    outDir: '../python/bindiff/web',
    emptyOutDir: true,
    license: { fileName: 'assets/licenses.md' },
  },
})
