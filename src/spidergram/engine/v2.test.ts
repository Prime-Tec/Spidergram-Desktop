import { zipSync } from 'fflate';
import { describe, expect, it } from 'vitest';

import { utf8Encode } from '../core/bytes';
import { createMemorySecureStore } from '../core/keys';
import {
  circleBucketOf,
  circleJoinStartParam,
  circlePersonOf,
  deriveNoteAboutSecret,
  NOTE_KIND_REACTION,
  openCommonNote,
  openLetterNote,
  packSpiderLook,
  packSpiderNote,
  parseSpiderLook,
  sealCommonNote,
  sealLetterNote,
  SpiderCircleEngine,
  unpackSpiderNote,
  verifySpiderNoteSignature,
} from './circle';
import {
  extractMusicLinkKey,
  extractMusicLinksInText,
  SpiderMusicManager,
  validateOwnMusicOrigin,
} from './music';
import {
  buildThemeCss,
  parseSpiderThemeArchive,
  SpiderThemesManager,
} from './themes';

describe('v2.3 SpiderCircle, SpiderLook & SpiderNotes wire compatibility', () => {
  it('computes person hashes, 2048 buckets, join proof, and round-trips SpiderLook', async () => {
    const store = createMemorySecureStore();
    const circle = new SpiderCircleEngine(store);
    const alice = await circle.ensureIdentity(100001n);
    const person = circlePersonOf(100001n);
    expect(person).toHaveLength(16);
    const bucket = circleBucketOf(person);
    expect(bucket).toBeGreaterThanOrEqual(0);
    expect(bucket).toBeLessThan(2048);

    const param = circleJoinStartParam(alice);
    expect(param.length).toBe(43); // 32-byte SHA-256 base64url without padding

    const packed = packSpiderLook({
      at: 1700000000n,
      status: 5368324170671202286n,
      until: 1700086400,
      nameColor: 4,
      nameIcon: 9876543210n,
      profileColor: 2,
      profileIcon: 0n,
    });
    const parsed = parseSpiderLook(packed);
    expect(parsed).toEqual({
      at: 1700000000n,
      status: 5368324170671202286n,
      until: 1700086400,
      nameColor: 4,
      nameIcon: 9876543210n,
      profileColor: 2,
      profileIcon: 0n,
    });
  });

  it('seals, opens, and verifies Ed25519 signatures for COMMON and LETTER SpiderNotes', async () => {
    const store = createMemorySecureStore();
    const circle = new SpiderCircleEngine(store);
    const alice = await circle.ensureIdentity(200001n);
    const bob = await circle.ensureIdentity(200002n);

    const { tag, key } = deriveNoteAboutSecret(utf8Encode('chat:123:msg:456'));
    const payload = utf8Encode('🔥');
    const packed = packSpiderNote({
      author: alice.uid,
      device: alice.device,
      date: 1700000500,
      content: 99n,
      kind: NOTE_KIND_REACTION,
      data: payload,
    }, tag, alice);

    // 1. COMMON note (for groups/channels)
    const commonSealed = sealCommonNote(tag, key, packed);
    const commonOpened = openCommonNote(tag, key, commonSealed);
    expect(commonOpened).toBeDefined();
    const unpackedCommon = unpackSpiderNote(commonOpened);
    expect(unpackedCommon?.data).toEqual(payload);
    expect(verifySpiderNoteSignature(unpackedCommon!, tag, alice.signingPublic)).toBe(true);
    expect(verifySpiderNoteSignature(unpackedCommon!, tag, bob.signingPublic)).toBe(false);

    // 2. LETTER note (for private chats — sealed to Bob's X25519 key)
    const letterSealed = sealLetterNote([bob.openingPublic], tag, packed);
    const bobOpened = openLetterNote(bob, letterSealed);
    expect(bobOpened).toBeDefined();
    expect(bobOpened!.tag).toEqual(tag);
    const unpackedLetter = unpackSpiderNote(bobOpened!.noteBytes);
    expect(unpackedLetter?.author).toBe(alice.uid);
    expect(verifySpiderNoteSignature(unpackedLetter!, tag, alice.signingPublic)).toBe(true);

    // Unintended recipient (Alice herself here) cannot open Bob-only letter
    expect(openLetterNote(alice, letterSealed)).toBeUndefined();
  });
});

describe('v2.5 SpiderMusic & SpiderThemes (.spidertheme)', () => {
  it('extracts YouTube/Spotify/Yandex Music keys, validates own server origins, and persists playlists', async () => {
    expect(extractMusicLinkKey('https://youtu.be/dQw4w9WgXcQ')).toBe('yt:dQw4w9WgXcQ');
    expect(extractMusicLinkKey('https://music.youtube.com/watch?v=dQw4w9WgXcQ&list=abc')).toBe('yt:dQw4w9WgXcQ');
    expect(extractMusicLinkKey('https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=xyz')).toBe('sp:4cOdK2wGLETKBW3PvgPWqT');
    expect(extractMusicLinkKey('https://music.yandex.ru/album/12345/track/67890')).toBe('ya:67890');
    expect(extractMusicLinksInText('Послушай https://youtu.be/dQw4w9WgXcQ и https://music.yandex.ru/track/555!')).toEqual([
      'yt:dQw4w9WgXcQ',
      'ya:555',
    ]);

    expect(validateOwnMusicOrigin('https://Music.Example.COM/')).toBe('https://music.example.com');
    expect(validateOwnMusicOrigin('http://insecure.example.com')).toBeUndefined();
    expect(validateOwnMusicOrigin('https://host.com:8443')).toBeUndefined();
    expect(validateOwnMusicOrigin('https://host.com/api')).toBeUndefined();

    const store = createMemorySecureStore();
    const music = new SpiderMusicManager(store);
    const pl = await music.createPlaylist(300001n, 'Избранное');
    await music.addTrack(300001n, pl.id, {
      webChatId: '-100123456',
      messageId: 42,
      title: 'Synthwave Track',
      performer: 'Artist',
      linkKey: 'yt:dQw4w9WgXcQ',
    });
    expect(music.findTrackByLinkKey(300001n, 'yt:dQw4w9WgXcQ')?.title).toBe('Synthwave Track');
    expect(await music.setOwnOrigin(300001n, 'https://own.music.example')).toBe(true);
    expect(music.getOwnOrigin(300001n)).toBe('https://own.music.example');
  });

  it('validates and parses .spidertheme ZIP archives and blocks path traversal / dangerous extensions', async () => {
    const manifest = JSON.stringify({
      name: 'Midnight Spider',
      author: 'Dev',
      dark: true,
      app: {
        background: '#111827',
        surface: '#1f2937',
        text: '#f9fafb',
        accent: '#3b82f6',
      },
      background: {
        type: 'gradient',
        colors: ['#0f172a', '#1e293b'],
        angle: 135,
      },
      bubbles: {
        in: { background: '#1e293b' },
        out: { background: '#2563eb' },
      },
    });
    const zipBytes = zipSync({
      'theme.json': utf8Encode(manifest),
    });

    const parsed = parseSpiderThemeArchive(zipBytes, 'midnight.spidertheme');
    expect(parsed.name).toBe('Midnight Spider');
    expect(parsed.dark).toBe(true);
    const css = buildThemeCss(parsed);
    expect(css).toContain('--color-primary: #3b82f6;');
    expect(css).toContain('linear-gradient(135deg, #0f172a, #1e293b)');
    // Security rule: never styles or hides the encryption lock
    expect(css).not.toContain('spider-msg-lock');
    expect(css).not.toContain('spider-lock-btn');

    const store = createMemorySecureStore();
    const mgr = new SpiderThemesManager(store);
    const imported = await mgr.importTheme(zipBytes, 'midnight.spidertheme');
    expect(mgr.getActiveThemeId()).toBe(imported.id);
    expect(mgr.listThemes()).toHaveLength(1);

    // Reject disallowed file extension (.js / .exe)
    const badExtZip = zipSync({
      'theme.json': utf8Encode(manifest),
      'evil.js': utf8Encode('alert(1)'),
    });
    expect(() => parseSpiderThemeArchive(badExtZip)).toThrow();

    // Reject path traversal
    const badPathZip = zipSync({
      'theme.json': utf8Encode(manifest),
      '../escape.png': new Uint8Array([1, 2, 3]),
    });
    expect(() => parseSpiderThemeArchive(badPathZip)).toThrow();
  });
});
