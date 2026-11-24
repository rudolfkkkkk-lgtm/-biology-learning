import { createHash } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';

const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && args[0] !== '--check')) {
  console.error('Usage: node scripts/write-vault-version.mjs [--check]');
  process.exit(1);
}
const manifest = new URL('../vault-version.json', import.meta.url);
const temp = new URL(`../vault-version.json.${process.pid}.tmp`, import.meta.url);
try {
  const vault = await readFile(new URL('../vault.bin', import.meta.url));
  if (vault.length < 53 || !vault.subarray(0, 9).equals(Buffer.from('BIOVAULT1'))) {
    throw Error('vault.bin is not a BIOVAULT1 bundle');
  }
  const sha256 = createHash('sha256').update(vault).digest('hex');
  const expected = JSON.stringify({ version: 1, sha256, bytes: vault.length }) + '\n';
  if (args[0] === '--check') {
    if (await readFile(manifest, 'utf8').catch(() => '') !== expected) {
      throw Error('vault-version.json is missing or stale. Run node scripts/write-vault-version.mjs.');
    }
  } else {
    try {
      await writeFile(temp, expected);
      await rename(temp, manifest);
    } finally {
      await rm(temp, { force: true });
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
