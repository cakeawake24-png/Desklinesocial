import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

const html = fs.readFileSync('index.html', 'utf8');
const size = Buffer.byteLength(html);
if (size > 25_000_000) throw new Error(`index.html pesa ${size} bytes (máximo 25000000)`);

let n = 0;
for (const [, attrs, code] of html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)) {
  if (/src=|json|babel/.test(attrs)) continue;
  const file = `/tmp/script-${++n}.${attrs.includes('module') ? 'mjs' : 'js'}`;
  fs.writeFileSync(file, code);
  execFileSync(process.execPath, ['--check', file], { stdio: 'inherit' });
}
console.log(`OK: ${n} scripts revisados, ${size} bytes`);
