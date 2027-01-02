// Starts the built .exe and calls every registered command from its page, without an account.
// Only the real program checks the manifest and the capabilities, tests in Node or Chrome never see a refusal.
// Usage (Windows, clean machine): node tauri/scripts/ipc_smoke.mjs <path to exe>
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const PORT = 9333;
const exe = process.argv[2];
const lib = readFileSync('tauri/src/lib.rs', 'utf8');
const commands = lib.match(/generate_handler!\[([\s\S]*?)\]/)[1]
  .split(',').map((name) => name.trim().split('::').pop()).filter(Boolean);
const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

const app = spawn(exe, [], {
  stdio: 'ignore',
  env: {
    ...process.env,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT} --remote-allow-origins=*`,
  },
});

async function findPage() {
  for (let i = 0; i < 60; i++) {
    if (app.exitCode !== null) throw new Error(`the program has ended, code ${app.exitCode}`);
    try {
      const targets = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      const page = targets.find((t) => t.type === 'page' && !t.url.startsWith('about:') && t.webSocketDebuggerUrl);
      if (page) return page;
    } catch {
      // Not up yet
    }
    await sleep(1000);
  }
  throw new Error('the page has not opened in 60 s');
}

async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('no debugger')); });
  let lastId = 0;
  const waiting = new Map();
  ws.onmessage = ({ data }) => {
    const answer = JSON.parse(data);
    waiting.get(answer.id)?.(answer);
  };
  return (expression) => new Promise((resolve, reject) => {
    const id = ++lastId;
    const timer = setTimeout(() => reject(new Error(`no answer: ${expression.slice(0, 80)}`)), 30000);
    waiting.set(id, (answer) => {
      clearTimeout(timer);
      if (answer.result?.exceptionDetails) reject(new Error(JSON.stringify(answer.result.exceptionDetails)));
      else resolve(answer.result?.result?.value);
    });
    ws.send(JSON.stringify({
      id, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true },
    }));
  });
}

let failed = 0;
const check = (ok, text) => {
  if (!ok) failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${text}`);
};

try {
  const page = await findPage();
  console.log(`page ${page.url}`);
  const evaluate = await connect(page.webSocketDebuggerUrl);
  await sleep(5000);
  const call = async (command, args = {}) => JSON.parse(await evaluate(`
    Promise.resolve().then(() => window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)}, ${JSON.stringify(args)}))
      .then((value) => JSON.stringify({ value: value ?? null }), (err) => JSON.stringify({ error: String(err?.message ?? err) }))
  `));

  // The check itself must be able to see a refusal
  const unknown = await call('spider_no_such_command');
  check(/not allowed|not found/i.test(unknown.error ?? ''), `an unknown command is refused: ${unknown.error}`);

  for (const command of commands) {
    const { error } = await call(command); // without arguments: a complaint about them means the call got through
    check(!/not allowed|not found/i.test(error ?? ''), `${command}${error ? ` (${error.slice(0, 120)})` : ''}`);
  }

  const lock = { ownerUid: '1', instanceId: 'smoke' };
  check((await call('spider_account_lock_acquire', lock)).value === true, 'the account lock is taken');
  check(!(await call('spider_account_lock_release', lock)).error, 'the account lock is released');
  await call('spider_store_save', { slot: 'smoke_a', value: 'text' });
  check((await call('spider_store_load', { slot: 'smoke_a' })).value === 'text', 'a secret is saved and read');
  const list = await call('spider_store_list_prefix', { prefix: 'smoke_' });
  check(list.value?.includes('smoke_a'), `secrets are listed: ${JSON.stringify(list)}`);
  await call('spider_store_remove', { slot: 'smoke_a' });
} catch (err) {
  check(false, String(err));
} finally {
  app.kill();
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
