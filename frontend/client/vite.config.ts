import { defineConfig, type Plugin } from 'vite';
import uni from '@dcloudio/vite-plugin-uni';
import { demoImage } from '../shared/vite-demo-image.mts';
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, openSync, readSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

// Open once; inspect and read that descriptor, never a path previously checked.
function readBundleInput(path: string, limit: number, optional = false): Buffer | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (optional && (error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
  try {
    const before = fstatSync(fd, { bigint: true });
    const size = Number(before.size);
    if (!before.isFile() || !Number.isSafeInteger(size) || size < 0 || size > limit) {
      throw new Error('Invalid H5 bundle provenance input');
    }
    const content = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
      const count = readSync(fd, content, offset, size - offset, null);
      if (!count) throw new Error('Truncated H5 bundle provenance input');
      offset += count;
    }
    const extra = Buffer.alloc(1);
    const trailing = readSync(fd, extra, 0, 1, null);
    const after = fstatSync(fd, { bigint: true });
    if (trailing !== 0 || before.dev !== after.dev ||
        before.ino !== after.ino || before.size !== after.size ||
        before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) {
      throw new Error('Changed H5 bundle provenance input');
    }
    return content;
  } finally {
    closeSync(fd);
  }
}

function writeBundleEvidence(path: string, record: object): void {
  // Exclusive ordinary file: no existence check followed by an overwrite.
  // A repeated output cannot qualify and must not change the earlier receipt.
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT |
    constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    const before = fstatSync(fd, { bigint: true });
    const content = Buffer.from(JSON.stringify(record));
    if (!before.isFile() || Number(before.nlink) !== 1 || Number(before.size) !== 0) {
      throw new Error('Invalid H5 bundle provenance output');
    }
    writeFileSync(fd, content);
    fsyncSync(fd);
    const after = fstatSync(fd, { bigint: true });
    if (before.dev !== after.dev || before.ino !== after.ino ||
        Number(after.nlink) !== 1 || Number(after.size) !== content.length) {
      throw new Error('Changed H5 bundle provenance output');
    }
  } finally {
    closeSync(fd);
  }
}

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
          resolve(cwd, output.dir) !== out) return;
      const recordPath = resolve(evidence, 'h5-bundle-origin.json');
      const chunks: { file: string; bytes: number; sha256: string; modules: number }[] = [];
      const ownerRoot = resolve(cwd, 'node_modules/@dcloudio/uni-cli-shared');
      const ownerPrefix = ownerRoot.replace(/\\/g, '/') + '/';
      const oldMarkers = ['lib/dom2', 'lib/vapor', '@intlify/core-base', '@intlify/shared',
        'vue-i18n', '@vue/server-renderer', '11.4.6', '3.5.14'];
      const ownerModuleRecords: {
        publicFile: string | null; kind: string; reason: string;
        sourceBytes?: number; sourceSha256?: string; transformedBytes?: number;
        transformedSha256?: string; originalLength?: number; renderedLength?: number;
        oldMarkerCount?: number;
        nestedPublicPackage?: { name: string; version: string; manifestBytes: number; manifestSha256: string };
      }[] = [];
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
        for (const id of ids.filter(id => id.replace(/\\/g, '/').includes('/node_modules/@dcloudio/uni-cli-shared/'))) {
          ownerModules++;
          // Identify the actual public file, including only standard Rollup
          // CommonJS virtual wrappers. Unknown virtual IDs stay unresolved.
          const normalized = id.replace(/\\/g, '/');
          const base = normalized.startsWith('\0') ? normalized.slice(1) : normalized;
          const raw = base.startsWith(ownerPrefix) ? base.slice(ownerPrefix.length) : '';
          const [relative, query, ...extra] = raw.split('?');
          const allowedQuery = query === undefined || ['commonjs-proxy', 'commonjs-es-import', 'commonjs-module', 'commonjs-exports'].includes(query);
          if (!relative || !allowedQuery || extra.length || !/^[A-Za-z0-9@._+-]+(?:\/[A-Za-z0-9@._+-]+)*\.(?:js|mjs|cjs|ts|json)$/.test(relative) ||
              relative.split('/').some(part => part === '.' || part === '..')) {
            ownerModuleRecords.push({ publicFile: null, kind: 'unqualified', reason: 'unknown-public-module-id' });
            continue;
          }
          const oldSubtree = ['lib/dom2/@intlify/core-base/', 'lib/dom2/@intlify/shared/', 'lib/dom2/vue-i18n/',
            'lib/vapor/@vue/server-renderer/'].some(prefix => relative.startsWith(prefix));
          // Exactly the observed unrelated Vue runtime file is a separately
          // locked public package, not one of the four DCloud embedded old bundles.
          const exactVueShared = relative === 'node_modules/@vue/shared/dist/shared.esm-bundler.js';
          if (oldSubtree || /^(?:lib\/(?:dom2|vapor)\/)/.test(relative) ||
              (!exactVueShared && /(?:^|\/)(?:node_modules|vendor|bundled|bundle)(?:\/|$)|\.min\./.test(relative))) {
            ownerModuleRecords.push({ publicFile: relative, kind: 'unqualified', reason: oldSubtree ? 'old-vulnerable-subtree' : 'possible-embedded-bundle' });
            continue;
          }
          try {
            const physical = readBundleInput(resolve(ownerRoot, relative), 256 * 1024);
            const info = this.getModuleInfo(id);
            const transformed = info?.code;
            const actual = emitted.modules[id];
            if (!physical || !physical.length || typeof transformed !== 'string' ||
                !transformed.length || Buffer.byteLength(transformed) > 256 * 1024 || !info ||
                info.isExternal || !actual || !Number.isSafeInteger(actual.originalLength) ||
                actual.originalLength < 0 || !Number.isSafeInteger(actual.renderedLength) || actual.renderedLength < 0) {
              ownerModuleRecords.push({ publicFile: relative, kind: 'unqualified', reason: 'missing-source-or-transformed-evidence' });
              continue;
            }
            let nestedPublicPackage: { name: string; version: string; manifestBytes: number; manifestSha256: string } | undefined;
            if (exactVueShared) {
              // Official locked @vue/shared 3.4.21 package and file: exact
              // npm tar integrity was checked separately; bind both actual bytes.
              const nested = readBundleInput(resolve(ownerRoot, 'node_modules/@vue/shared/package.json'), 64 * 1024);
              if (!nested || nested.length !== 1082 ||
                  hash(nested) !== '85a8b32bb4a95752a7f958c7668bd69d656823f6401b76cbbb5921b4144c264c' ||
                  physical.length !== 20762 || hash(physical) !== '84052e948a75e01a987b726c7fafa042e0911348c22168252644bf9146f9cef9') {
                ownerModuleRecords.push({ publicFile: relative, kind: 'unqualified', reason: 'exact-vue-shared-package-or-bytes-differ' });
                continue;
              }
              const manifest = JSON.parse(nested.toString('utf8'));
              if (manifest.name !== '@vue/shared' || manifest.version !== '3.4.21') {
                ownerModuleRecords.push({ publicFile: relative, kind: 'unqualified', reason: 'exact-vue-shared-package-or-bytes-differ' });
                continue;
              }
              nestedPublicPackage = { name: manifest.name, version: manifest.version, manifestBytes: nested.length, manifestSha256: hash(nested) };
            }
            const source = new TextDecoder('utf-8', { fatal: true }).decode(physical);
            const imports = [...info.importedIds, ...info.dynamicallyImportedIds];
            const examined = [source, transformed, ...imports.map(name => name.replace(/\\/g, '/'))];
            const oldMarkerCount = oldMarkers.filter(marker => examined.some(text => text.includes(marker))).length;
            const proof = { publicFile: relative, sourceBytes: physical.length, sourceSha256: hash(physical),
              transformedBytes: Buffer.byteLength(transformed), transformedSha256: hash(transformed),
              originalLength: actual.originalLength, renderedLength: actual.renderedLength, oldMarkerCount, nestedPublicPackage };
            ownerModuleRecords.push({ ...proof,
              kind: oldMarkerCount ? 'unqualified' : 'other-public-owner-module',
              reason: oldMarkerCount ? 'old-coordinate-or-subtree-reference' : 'exact-file-and-transformed-module-bound' });
          } catch {
            ownerModuleRecords.push({ publicFile: relative, kind: 'unqualified', reason: 'public-module-source-unavailable' });
          }
        }
        if (['@dcloudio/uni-cli-shared', 'lib/dom2/', 'lib/vapor/'].some(marker => emitted.code.includes(marker))) directOwnerMarkers++;
        chunks.push({ file: emitted.fileName, bytes: Buffer.byteLength(emitted.code),
          sha256: hash(emitted.code), modules: ids.length });
      }
      const licensePath = resolve(out, 'THIRD_PARTY_LICENSES.md');
      const license = readBundleInput(licensePath, 16 * 1024 * 1024, true);
      const manifest = readBundleInput(resolve(cwd, 'src/manifest.json'), 64 * 1024);
      const pkg = readBundleInput(resolve(cwd, 'package.json'), 64 * 1024);
      if (manifest === null || pkg === null) throw new Error('Missing H5 bundle provenance input');
      const oldMentions = license ? license.toString('utf8').split(/\r?\n/).filter(line =>
        (['@intlify/core-base', '@intlify/shared', 'vue-i18n'].some(name => line.includes(name)) && line.includes('11.4.6')) ||
        (line.includes('@vue/server-renderer') && line.includes('3.5.14'))).length : null;
      writeBundleEvidence(recordPath, {
        schema: 'campuseats-h5-bundle-origin-v1',
        actualH5Output: true,
        actualAppXEnvironment: ['true', '1'].includes(process.env.UNI_APP_X || ''),
        manifestSha256: hash(manifest), packageSha256: hash(pkg),
        chunks, moduleRecords, ownerModules, ownerModuleRecords, directOwnerMarkers, unboundJavaScript,
        license: license ? { file: 'THIRD_PARTY_LICENSES.md', bytes: license.length,
          sha256: hash(license), oldCoordinateVersionMentions: oldMentions } : null,
        notUniversalAbsenceOfCompilerInfluence: true,
      });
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
