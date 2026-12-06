import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const overviewPath = path.resolve(
  import.meta.dirname,
  '../src/features/scan/ScanOverview.tsx',
);

test('ScanOverview renders structured architecture intelligence sections safely', () => {
  const source = fs.readFileSync(overviewPath, 'utf8');
  assert.match(source, /details\.architecture_intelligence/);
  assert.match(source, /Core Modules/);
  assert.match(source, /Dependency Hubs \(Blast Radius\)/);
  assert.match(source, /Internal Dependency Cycles/);
  assert.match(source, /Entrypoints/);
});
