import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

// Tauri refuses a command that is missing from the app manifest (build.rs) or from the capabilities, and only the
// built .exe checks it: v0.2.0 RC could not take the account lock and stayed a read-only standby window forever.
const read = (path: string) => readFileSync(join(process.cwd(), path), 'utf8');
const sorted = (names: Iterable<string>) => [...new Set(names)].sort();

function registeredCommands(): string[] {
  const body = read('tauri/src/lib.rs').match(/generate_handler!\[([\s\S]*?)\]/)![1];
  return sorted(body.split(',').map((name) => name.trim().split('::').pop()!).filter(Boolean));
}

function manifestCommands(): string[] {
  const body = read('tauri/build.rs').match(/\.commands\(&\[([\s\S]*?)\]\)/)![1];
  return sorted([...body.matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]));
}

function allowedCommands(): string[] {
  const permissions = readdirSync(join(process.cwd(), 'tauri/capabilities'))
    .filter((file) => file.endsWith('.json'))
    .flatMap((file) => JSON.parse(read(`tauri/capabilities/${file}`)).permissions as string[]);
  return sorted(permissions.filter((p) => p.startsWith('allow-')).map((p) => p.slice(6).replaceAll('-', '_')));
}

describe('Tauri commands', () => {
  it('every registered command is in the app manifest and is allowed for the page', () => {
    const registered = registeredCommands();
    expect(registered).toContain('spider_account_lock_acquire');
    expect(manifestCommands()).toEqual(registered);
    expect(allowedCommands()).toEqual(registered);
  });

  it('every command the page calls is registered', () => {
    const bridge = read('src/spidergram/desktop/bridge.ts');
    const called = sorted([...bridge.matchAll(/'(spider_[a-z0-9_]+)'/g)].map((m) => m[1]));
    expect(called.length).toBeGreaterThan(10);
    expect(registeredCommands()).toEqual(expect.arrayContaining(called));
  });
});
