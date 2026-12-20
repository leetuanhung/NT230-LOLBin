// Optional: `npm run build` bundles to dist/ (hashed assets). The site also runs unbundled
// from any static server, e.g. `python3 -m http.server`, because it uses native ES modules.
import { defineConfig } from 'vite';
export default defineConfig({ base: './', build: { target: 'es2022' } });
