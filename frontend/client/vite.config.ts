import { defineConfig, type Plugin } from 'vite';
import uni from '@dcloudio/vite-plugin-uni';
import { demoImage } from '../shared/vite-demo-image.mts';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

// Only the existing isolated H5 builder writes this small provenance record.
// Bind the emitted chunks to the subsequently checked stage/final COPY bytes;
// never print raw module IDs, source text or arbitrary paths.
function h5BundleOrigin(): Plugin {
  const hash = (bytes: Buffer | string) => createHash('sha256').update(bytes).digest('hex');
  return {
    name: 'campuseats-h5-bundle-origin',
    apply: 'build',
    enforce: 'post',
    writeBundle(output, bundle) {
      const cwd = resolve(process.cwd());
      const out = resolve(cwd, 'dist/build/h5');
      const evidence = '/workspace/build-evidence';
      if (cwd !== '/workspace/frontend/client' || !output.dir ||
          resolve(cwd, output.dir) !== out || !existsSync(evidence)) return;
      const recordPath = resolve(evidence, 'h5-bundle-origin.json');
      if (existsSync(recordPath)) {
        writeFileSync(recordPath, JSON.stringify({ schema: 'campuseats-h5-bundle-origin-v1', repeatedOrIncompleteOutput: true }));
        return;
      }
      const chunks: { file: string; bytes: number; sha256: string; modules: number }[] = [];
      let moduleRecords = 0, ownerModules = 0, directOwnerMarkers = 0, unboundJavaScript = 0;
      for (const emitted of Object.values(bundle)) {
        if (emitted.type !== 'chunk') {
          if (/\.(?:mjs|cjs|js)$/i.test(emitted.fileName)) unboundJavaScript++;
          continue;
        }
        if (!/^[A-Za-z0-9._/-]+\.(?:mjs|cjs|js)$/.test(emitted.fileName) ||
            emitted.fileName.split('/').some(part => !part || part === '.' || part === '..')) {
          unboundJavaScript++;
          continue;
        }
        const ids = Object.keys(emitted.modules);
        moduleRecords += ids.length;
        ownerModules += ids.filter(id => id.replace(/\\/g, '/').includes('/node_modules/@dcloudio/uni-cli-shared/')).length;
        if (['@dcloudio/uni-cli-shared', 'lib/dom2/', 'lib/vapor/'].some(marker => emitted.code.includes(marker))) directOwnerMarkers++;
        chunks.push({ file: emitted.fileName, bytes: Buffer.byteLength(emitted.code),
          sha256: hash(emitted.code), modules: ids.length });
      }
      const licensePath = resolve(out, 'THIRD_PARTY_LICENSES.md');
      const license = existsSync(licensePath) ? readFileSync(licensePath) : null;
      const manifest = readFileSync(resolve(cwd, 'src/manifest.json'));
      const pkg = readFileSync(resolve(cwd, 'package.json'));
      const oldMentions = license ? license.toString('utf8').split(/\r?\n/).filter(line =>
        (['@intlify/core-base', '@intlify/shared', 'vue-i18n'].some(name => line.includes(name)) && line.includes('11.4.6')) ||
        (line.includes('@vue/server-renderer') && line.includes('3.5.14'))).length : null;
      writeFileSync(recordPath, JSON.stringify({
        schema: 'campuseats-h5-bundle-origin-v1',
        actualH5Output: true,
        actualAppXEnvironment: ['true', '1'].includes(process.env.UNI_APP_X || ''),
        manifestSha256: hash(manifest), packageSha256: hash(pkg),
        chunks, moduleRecords, ownerModules, directOwnerMarkers, unboundJavaScript,
        license: license ? { file: 'THIRD_PARTY_LICENSES.md', bytes: license.length,
          sha256: hash(license), oldCoordinateVersionMentions: oldMentions } : null,
        notUniversalAbsenceOfCompilerInfluence: true,
      }), { flag: 'wx' });
    },
  };
}

export default defineConfig({
  plugins: [uni(), demoImage(), h5BundleOrigin()],
  build: { license: { fileName: 'THIRD_PARTY_LICENSES.md' } },
  server: {
    port: 5174,
    proxy: {
      '/api': process.env.API_PROXY || 'http://localhost:8080',
      '/uploads': process.env.API_PROXY || 'http://localhost:8080',
    },
  },
});
