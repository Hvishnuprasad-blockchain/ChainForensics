import assert from 'node:assert/strict';
import { readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const readJson = path => JSON.parse(readFileSync(path, 'utf8'));

test('the lock and Hardhat Zod consumers resolve the experimental versions', () => {
  const auditedProject = process.env.ZOD_COMPAT_LOCK_DIR || '.';
  const manifest = readJson(auditedProject + '/package.json');
  const lock = readJson(auditedProject + '/package-lock.json');
  assert.equal(manifest.overrides?.zod, '4.6.6');
  assert.equal(lock.packages['node_modules/hardhat'].version, '3.18.0');
  assert.equal(readJson('node_modules/hardhat/package.json').version, '3.18.0');

  const entries = Object.entries(lock.packages);
  const zodEntries = entries.filter(([name]) => name.endsWith('/zod'));
  assert.ok(zodEntries.length > 0);
  for (const [name, entry] of zodEntries) {
    assert.equal(entry.version, '4.6.6', name);
    assert.equal(readJson(`${name}/package.json`).version, '4.6.6', name);
  }

  const consumers = entries.filter(([name, entry]) =>
    name && (entry.dependencies?.zod || entry.peerDependencies?.zod));
  assert.ok(consumers.length > 0);
  for (const [name] of consumers) {
    const require = createRequire(realpathSync(`${name}/package.json`));
    assert.equal(require('zod/package.json').version, '4.6.6', name);
    console.log(`${name} resolves Zod 4.6.6`);
  }
});

test('Hardhat validates the unchanged localhost network configuration', async () => {
  const { default: config } = await import('./hardhat.config.js');
  const { validateNetworkUserConfig } = await import(
    './node_modules/hardhat/dist/src/internal/builtin-plugins/network-manager/type-validation.js'
  );
  assert.deepEqual(await validateNetworkUserConfig({ networks: config.networks }), []);
});

test('Hardhat reports a field-level error for invalid input', async () => {
  const { z } = await import('zod');
  const { validateUserConfigZodType } = await import('@nomicfoundation/hardhat-zod-utils');
  const issues = await validateUserConfigZodType({ port: 'invalid' }, z.object({ port: z.number() }));
  assert.ok(issues.some(issue => issue.path.join('.') === 'port' && typeof issue.message === 'string'));
});
