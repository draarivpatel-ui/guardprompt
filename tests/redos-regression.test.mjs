import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { inspectOutput } from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');

for (const [name, api] of [['esm', inspectOutput], ['cjs', cjs.inspectOutput]]) {
  test(name + ' public output inspection stays linear on a long run of @ characters', () => {
    const input = 'prefix ' + '@'.repeat(50000) + ' suffix';
    const started = performance.now();
    const report = api(input);
    const elapsed = performance.now() - started;
    assert.equal(typeof report.action, 'string');
    assert.ok(elapsed < 2000, name + ' scan took ' + elapsed + 'ms');
  });
}
