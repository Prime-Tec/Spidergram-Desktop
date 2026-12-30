#!/usr/bin/env node
/**
 * Autonomous runner for one Desktop test-lab part (<= 45 min cap).
 * Writes normalized results/<part>.json compatible with both summary.mjs and Android e2e/lab/summary.py.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const MANIFEST = JSON.parse(fs.readFileSync(path.join(HERE, 'manifest.json'), 'utf8'));

function runCmd(cmd, args, opts = {}) {
  const started = Date.now();
  const res = spawnSync(cmd, args, {
    cwd: opts.cwd || ROOT,
    env: { ...process.env, ...(opts.env || {}) },
    timeout: (opts.timeoutMinutes || 45) * 60 * 1000,
    encoding: 'utf8',
    shell: process.platform === 'win32',
    maxBuffer: 32 * 1024 * 1024,
  });
  return {
    status: res.status ?? (res.error ? 1 : 0),
    signal: res.signal,
    error: res.error ? String(res.error) : '',
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    durationSec: (Date.now() - started) / 1000,
  };
}

function parseVitestJson(reportPath) {
  if (!fs.existsSync(reportPath)) return undefined;
  const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  return {
    passed: Number(raw.numPassedTests ?? 0),
    failed: Number(raw.numFailedTests ?? 0),
    skipped: Number(raw.numPendingTests ?? 0) + Number(raw.numTodoTests ?? 0),
    success: Boolean(raw.success),
  };
}

function runVitestPart(part, files, resultsDir, extraEnv = {}, runTsc = false) {
  const meta = MANIFEST.parts[part];
  const expectedMin = Number(meta?.expectedMin ?? 1);
  const timeoutMinutes = Math.min(45, Number(meta?.timeoutMinutes ?? 30));
  const reportFile = path.join(resultsDir, `${part}.vitest.json`);
  const logFile = path.join(resultsDir, `${part}.log`);
  if (fs.existsSync(reportFile)) fs.unlinkSync(reportFile);

  const started = Date.now();
  const vitestArgs = [
    'vitest', 'run',
    '--config', 'vitest.spidergram.config.ts',
    '--reporter=default',
    '--reporter=json',
    `--outputFile=${reportFile}`,
    ...files,
  ];
  const vRes = runCmd('npx', vitestArgs, { env: extraEnv, timeoutMinutes });
  const logs = [vRes.stdout, vRes.stderr].filter(Boolean);
  const details = [];
  if (vRes.error) details.push(vRes.error);
  if (vRes.signal) details.push(`killed by ${vRes.signal}`);

  const parsed = parseVitestJson(reportFile);
  let passed = parsed ? parsed.passed : 0;
  let failed = parsed ? parsed.failed : (vRes.status === 0 ? 0 : 1);
  const skipped = parsed ? parsed.skipped : 0;
  let ok = vRes.status === 0 && Boolean(parsed?.success) && failed === 0;

  if (!parsed) {
    details.push('vitest json report not produced');
    ok = false;
  }

  if (runTsc && ok) {
    const tsc1 = runCmd('npx', ['tsc', '-p', 'tsconfig.spidergram.json', '--noEmit'], {
      env: { NODE_OPTIONS: '--max-old-space-size=6144' },
      timeoutMinutes: 10,
    });
    logs.push(tsc1.stdout, tsc1.stderr);
    if (tsc1.status !== 0) {
      ok = false;
      failed += 1;
      details.push('tsc tsconfig.spidergram.json failed');
    } else {
      passed += 1;
    }
  }

  fs.writeFileSync(logFile, logs.join('\n'), 'utf8');
  const durationSec = Math.round(((Date.now() - started) / 1000) * 100) / 100;
  if (passed + failed < expectedMin) {
    ok = false;
    details.push(`executed ${passed + failed} checks < min ${expectedMin}`);
  }

  return {
    part,
    expected: expectedMin,
    passed,
    failed,
    skipped,
    exitCode: ok ? 0 : (vRes.status || 1),
    durationSec,
    status: ok ? 'pass' : 'fail',
    details,
  };
}

function runWinRustPart(part, resultsDir) {
  const meta = MANIFEST.parts[part];
  const expectedMin = Number(meta?.expectedMin ?? 2);
  const started = Date.now();
  const tauriDir = path.join(ROOT, 'tauri');
  const c1 = runCmd('cargo', ['check', '--all-targets'], { cwd: tauriDir, timeoutMinutes: 20 });
  const c2 = c1.status === 0
    ? runCmd('cargo', ['test', '--lib'], { cwd: tauriDir, timeoutMinutes: 15 })
    : { status: 1, stdout: '', stderr: 'skipped because cargo check failed' };
  fs.writeFileSync(
    path.join(resultsDir, `${part}.log`),
    [c1.stdout, c1.stderr, c2.stdout, c2.stderr].filter(Boolean).join('\n'),
    'utf8',
  );
  const passed = (c1.status === 0 ? 1 : 0) + (c2.status === 0 ? 1 : 0);
  const failed = 2 - passed;
  const details = [];
  if (c1.status !== 0) details.push('cargo check failed');
  if (c2.status !== 0) details.push('cargo test --lib failed');
  return {
    part,
    expected: expectedMin,
    passed,
    failed,
    skipped: 0,
    exitCode: failed === 0 ? 0 : 1,
    durationSec: Math.round(((Date.now() - started) / 1000) * 100) / 100,
    status: failed === 0 ? 'pass' : 'fail',
    details,
  };
}

function main() {
  const [part, resultsArg, androidRepoArg] = process.argv.slice(2);
  if (!part || !MANIFEST.parts[part]) {
    console.error(`Usage: node scripts/testlab/run_part.mjs <${Object.keys(MANIFEST.parts).join('|')}> [results_dir] [android_repo_dir]`);
    process.exit(2);
  }
  const resultsDir = path.resolve(resultsArg || path.join(HERE, 'results'));
  fs.mkdirSync(resultsDir, { recursive: true });

  let result;
  switch (part) {
    case 'lab-pc-core':
      result = runVitestPart(part, [
        'src/spidergram/core',
        'src/spidergram/engine',
        'src/spidergram/runtime/a5_switches.test.ts',
        'src/spidergram/runtime/archive.runtime.test.ts',
        'src/spidergram/runtime/backup_e2e.test.ts',
        'src/spidergram/runtime/later.test.ts',
        'src/spidergram/runtime/leaks.test.ts',
        'src/spidergram/runtime/runtime.test.ts',
        'src/spidergram/runtime/stage2.test.ts',
        'src/spidergram/v2/multi_window.test.ts',
        'src/spidergram/v2/v2.test.ts',
        'src/spidergram/v2/v2_desktop_runtime.test.ts',
        'src/spidergram/v2/v2_sync_and_lifecycle.test.ts',
      ], resultsDir, {}, true);
      break;

    case 'lab-pc-critical':
      result = runVitestPart(part, [
        'src/spidergram/runtime/v2_scenarios.test.ts',
      ], resultsDir);
      break;


    case 'lab-interop': {
      const androidDir = androidRepoArg || process.env.SPIDER_ANDROID_DIR || '';
      const env = {};
      if (androidDir) env.SPIDER_ANDROID_DIR = path.resolve(androidDir);
      if (process.env.SPIDER_INTEROP_DIR) env.SPIDER_INTEROP_DIR = process.env.SPIDER_INTEROP_DIR;
      result = runVitestPart(part, [
        'src/spidergram/v2/v2_interop.test.ts',
        'src/spidergram/engine/backup.test.ts',
      ], resultsDir, env);
      break;
    }

    case 'lab-pc-win':
      result = runWinRustPart(part, resultsDir);
      break;

    default:
      process.exit(2);
  }

  const outJson = path.join(resultsDir, `${part}.json`);
  fs.writeFileSync(outJson, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify(result));
  process.exit(result.status === 'pass' ? 0 : 1);
}

main();
