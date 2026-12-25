// Writes Netlify's _headers file after the build. The content security policy lists the hash of every
// inline script on the site, so no other inline script can run.
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export default function headers() {
  return {
    name: 'headers',
    hooks: {
      'astro:build:done': async ({ dir }) => {
        const root = fileURLToPath(dir);
        const pages = (await readdir(root, { recursive: true })).filter((name) => name.endsWith('.html'));
        const hashes = new Set();
        for (const page of pages) {
          const html = await readFile(join(root, page), 'utf8');
          for (const [, attributes, code] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
            if (/\bsrc=|application\/ld\+json/.test(attributes)) continue;
            hashes.add(`'sha256-${createHash('sha256').update(code).digest('base64')}'`);
          }
        }
        const policy = [
          "default-src 'self'",
          // Pagefind runs as WebAssembly. Cloudflare adds its visitor counter to the live pages.
          `script-src 'self' 'wasm-unsafe-eval' https://static.cloudflareinsights.com ${[...hashes].sort().join(' ')}`,
          "connect-src 'self' https://cloudflareinsights.com",
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data:",
          "object-src 'none'",
          "base-uri 'none'",
          "form-action 'self'",
          "frame-ancestors 'none'",
        ].join('; ');
        await writeFile(join(root, '_headers'), [
          '/*',
          `  Content-Security-Policy: ${policy}`,
          '  Strict-Transport-Security: max-age=31536000',
          '  X-Content-Type-Options: nosniff',
          '  X-Frame-Options: DENY',
          '  Referrer-Policy: strict-origin-when-cross-origin',
          '  Permissions-Policy: camera=(), microphone=(), geolocation=()',
          '/_astro/*',
          '  Cache-Control: public, max-age=31536000, immutable',
          '/fonts/*',
          '  Cache-Control: public, max-age=2592000',
          '',
        ].join('\n'));
      },
    },
  };
}
