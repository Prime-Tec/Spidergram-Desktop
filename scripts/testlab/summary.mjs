#!/usr/bin/env node
/**
 * Desktop test-lab result aggregator.
 * Same strict contract as Android e2e/lab/summary.py:
 * - missing result JSON for any required part -> MISSING (exit 1)
 * - executed checks (passed + failed) < expectedMin -> INCOMPLETE (exit 1)
 * - failed > 0 or status !== 'pass' -> FAIL (exit 1)
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function evaluate(manifest, profile, resultsDir, partsOverride) {
  const partNames = partsOverride && partsOverride.length > 0
    ? partsOverride
    : manifest.profiles[profile];
  if (!Array.isArray(partNames)) {
    throw new Error(`Unknown profile: ${profile}`);
  }

  const rows = [];
  let allOk = true;
  let totalExpected = 0;
  let totalPassed = 0;
  let totalFailed = 0;
  let totalSkipped = 0;
  let partsMissing = 0;
  let partsFailed = 0;

  for (const name of partNames) {
    const meta = manifest.parts[name];
    const expectedMin = Number(meta?.expectedMin ?? 1);
    totalExpected += expectedMin;
    const filePath = path.join(resultsDir, `${name}.json`);

    if (!fs.existsSync(filePath)) {
      allOk = false;
      partsMissing++;
      rows.push({
        part: name,
        expectedMin,
        passed: 0,
        failed: 0,
        skipped: 0,
        durationSec: 0,
        verdict: 'MISSING',
        reason: `result file not found: ${name}.json`,
      });
      continue;
    }

    let data;
    try {
      data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (err) {
      allOk = false;
      partsFailed++;
      rows.push({
        part: name,
        expectedMin,
        passed: 0,
        failed: 0,
        skipped: 0,
        durationSec: 0,
        verdict: 'INVALID_JSON',
        reason: String(err),
      });
      continue;
    }

    const passed = Number(data.passed ?? 0);
    const failed = Number(data.failed ?? 0);
    const skipped = Number(data.skipped ?? 0);
    const durationSec = Number(data.durationSec ?? 0);
    const rawStatus = String(data.status ?? 'unknown');
    const details = Array.isArray(data.details) ? data.details : [];

    totalPassed += passed;
    totalFailed += failed;
    totalSkipped += skipped;

    const reasons = [];
    if (rawStatus !== 'pass') reasons.push(`status=${rawStatus}`);
    if (failed > 0) reasons.push(`failed=${failed}`);
    if (passed + failed < expectedMin) reasons.push(`ran ${passed + failed} < min ${expectedMin}`);
    for (const d of details.slice(0, 3)) reasons.push(String(d));

    let verdict = 'PASS';
    if (reasons.length > 0) {
      allOk = false;
      partsFailed++;
      verdict = (failed === 0 && passed + failed < expectedMin) ? 'INCOMPLETE' : 'FAIL';
    }

    rows.push({
      part: name,
      expectedMin,
      passed,
      failed,
      skipped,
      durationSec: Math.round(durationSec * 100) / 100,
      verdict,
      reason: reasons.join('; '),
    });
  }

  return {
    ok: allOk,
    summary: {
      profile: partsOverride && partsOverride.length > 0 ? 'custom' : profile,
      ok: allOk,
      partsRequired: partNames.length,
      partsPassed: rows.filter((r) => r.verdict === 'PASS').length,
      partsMissing,
      partsFailed,
      checksExpectedMin: totalExpected,
      checksPassed: totalPassed,
      checksFailed: totalFailed,
      checksSkipped: totalSkipped,
      rows,
    },
  };
}

export function formatMarkdown(summary) {
  const lines = [
    `## Desktop test-lab summary (${summary.profile}): ${summary.ok ? 'PASS' : 'FAIL'}`,
    '',
    `- Parts: **${summary.partsPassed} / ${summary.partsRequired}** passed (missing: ${summary.partsMissing}, failed: ${summary.partsFailed})`,
    `- Checks: **${summary.checksPassed}** passed, **${summary.checksFailed}** failed, skipped: ${summary.checksSkipped} (required min: **${summary.checksExpectedMin}**)`,
    '',
    '| Part | Min checks | Passed | Failed | Skipped | Time (s) | Verdict | Note |',
    '|---|---:|---:|---:|---:|---:|---|---|',
  ];
  for (const r of summary.rows) {
    lines.push(
      `| \`${r.part}\` | ${r.expectedMin} | ${r.passed} | ${r.failed} | ${r.skipped} | ${r.durationSec.toFixed(1)} | **${r.verdict}** | ${r.reason} |`,
    );
  }
  return `${lines.join('\n')}\n`;
}

function runSelfTest() {
  const manifest = {
    profiles: { p: ['x', 'y'] },
    parts: { x: { expectedMin: 4 }, y: { expectedMin: 2 } },
  };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spider-summary-'));
  try {
    fs.writeFileSync(path.join(tmp, 'x.json'), JSON.stringify({ part: 'x', passed: 4, failed: 0, status: 'pass' }));
    const r1 = evaluate(manifest, 'p', tmp);
    if (r1.ok || r1.summary.partsMissing !== 1 || r1.summary.rows[1].verdict !== 'MISSING') {
      throw new Error(`Expected MISSING failure, got ${JSON.stringify(r1)}`);
    }

    fs.writeFileSync(path.join(tmp, 'y.json'), JSON.stringify({ part: 'y', passed: 1, failed: 0, status: 'pass' }));
    const r2 = evaluate(manifest, 'p', tmp);
    if (r2.ok || r2.summary.rows[1].verdict !== 'INCOMPLETE') {
      throw new Error(`Expected INCOMPLETE failure, got ${JSON.stringify(r2)}`);
    }

    fs.writeFileSync(path.join(tmp, 'y.json'), JSON.stringify({ part: 'y', passed: 2, failed: 1, status: 'fail' }));
    const r3 = evaluate(manifest, 'p', tmp);
    if (r3.ok || r3.summary.rows[1].verdict !== 'FAIL') {
      throw new Error(`Expected FAIL, got ${JSON.stringify(r3)}`);
    }

    fs.writeFileSync(path.join(tmp, 'y.json'), JSON.stringify({ part: 'y', passed: 2, failed: 0, status: 'pass' }));
    const r4 = evaluate(manifest, 'p', tmp);
    if (!r4.ok || r4.summary.checksPassed !== 6) {
      throw new Error(`Expected PASS, got ${JSON.stringify(r4)}`);
    }
    console.log('summary.mjs self-test: PASS (4/4)');
    return 0;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--self-test')) {
    process.exit(runSelfTest());
  }
  const getArg = (flag, fallback = '') => {
    const idx = args.indexOf(flag);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
  };
  const manifestPath = getArg('--manifest', path.join('scripts', 'testlab', 'manifest.json'));
  const profile = getArg('--profile', 'pc');
  const partsRaw = getArg('--parts', '');
  const resultsDir = getArg('--results-dir', path.join('scripts', 'testlab', 'results'));
  const mdOut = getArg('--md-out', '');
  const jsonOut = getArg('--json-out', '');

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const override = partsRaw ? partsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const { ok, summary } = evaluate(manifest, profile, resultsDir, override);
  const md = formatMarkdown(summary);
  process.stdout.write(md);
  if (mdOut) {
    fs.mkdirSync(path.dirname(mdOut), { recursive: true });
    fs.writeFileSync(mdOut, md, 'utf8');
  }
  if (jsonOut) {
    fs.mkdirSync(path.dirname(jsonOut), { recursive: true });
    fs.writeFileSync(jsonOut, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  }
  process.exit(ok ? 0 : 1);
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('summary.mjs')) {
  main();
}
