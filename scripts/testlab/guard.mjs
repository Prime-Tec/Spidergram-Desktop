#!/usr/bin/env node
/**
 * Looks into a finished build (a folder or files) and stops it when it is mixed up:
 *   SPIDER_TESTLAB=1   the build for the test bench: no address of the real Spidergram may be in it
 *   otherwise          an ordinary build: nothing of the test bench may be in it
 * `npm run build:production` calls it on dist, the check workflow on the .exe too.
 *   node scripts/testlab/guard.mjs [--mode lab|plain] <path>...
 *   node scripts/testlab/guard.mjs --self-test
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const REAL = [
  'yandexcloud.net', 'd4e91natrhc78fg4tu0p', 'spidergram.workers.dev', 'Prime-Tec/Spidergram',
  'spidergram-fd327', '1017557151172',
];
const MARK = 'spidergram-testlab-build';
const LAB = [MARK, '127.0.0.1:8099', '10.0.2.2:8099'];

function* filesOf(target) {
  if (!fs.statSync(target).isDirectory()) {
    yield target;
    return;
  }
  for (const name of fs.readdirSync(target)) yield* filesOf(path.join(target, name));
}

/** What is wrong with the build, as lines; none when it is all right. */
export function check(mode, targets) {
  const problems = [];
  let count = 0;
  let marked = false;
  for (const target of targets) {
    for (const file of filesOf(target)) {
      if (file.endsWith('.map')) continue; // the sources themselves, they are not shipped
      count++;
      const data = fs.readFileSync(file);
      const text = data.toString('latin1').toLowerCase();
      const has = (s) => text.includes(s.toLowerCase()) || data.includes(Buffer.from(s, 'utf16le'));
      marked ||= has(MARK);
      for (const s of mode === 'lab' ? REAL : LAB) {
        if (has(s)) problems.push(`${file}: "${s}"`);
      }
    }
  }
  if (!count) problems.push('nothing to look at');
  if (mode === 'lab' && !marked) problems.push(`no "${MARK}": this is not a build for the test bench`);
  return problems;
}

function selfTest() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-'));
  const file = (name, text) => {
    fs.writeFileSync(path.join(dir, name), text);
    return path.join(dir, name);
  };
  const lab = file('lab.js', `x="${MARK}";u="http://127.0.0.1:8099/"`);
  const plain = file('plain.js', 'u="https://functions.yandexcloud.net/d4e91natrhc78fg4tu0p"');
  const wide = file('wide.bin', Buffer.from('github.com/Prime-Tec/Spidergram-Desktop', 'utf16le'));
  const cases = [
    ['lab build as lab', check('lab', [lab]).length === 0],
    ['ordinary build as ordinary', check('plain', [plain]).length === 0],
    ['a real address in the lab build', check('lab', [lab, plain]).length > 0],
    ['a real address in UTF-16', check('lab', [lab, wide]).length > 0],
    ['the bench in an ordinary build', check('plain', [plain, lab]).length > 0],
    ['an ordinary build taken for the lab', check('lab', [plain]).length > 0],
  ];
  fs.rmSync(dir, { recursive: true });
  cases.forEach(([name, ok]) => console.log(ok ? 'ok  ' : 'FAIL', name));
  return cases.every(([, ok]) => ok) ? 0 : 1;
}

const args = process.argv.slice(2);
if (args[0] === '--self-test') process.exit(selfTest());
let mode = process.env.SPIDER_TESTLAB === '1' ? 'lab' : 'plain';
if (args[0] === '--mode') {
  mode = args[1];
  args.splice(0, 2);
}
const problems = check(mode, args);
if (problems.length) {
  console.error(`== guard: this ${mode} build must not be used\n  ${problems.slice(0, 40).join('\n  ')}`);
  process.exit(1);
}
console.log(`== guard: ${mode} build is clean (${args.join(', ')})`);
