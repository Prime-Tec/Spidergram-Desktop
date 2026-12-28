import { describe, expect, it, vi } from 'vitest';
import type { ApiChat, ApiMessage, ApiPhoto, ApiSticker, ApiUpdate, ApiUser, ApiVideo } from '../../api/types';
import { ApiMediaFormat, ApiMessageEntityTypes } from '../../api/types';
import { toBase64, utf8Encode } from '../core/bytes';
import { looksEncrypted } from '../core/codec';
import { createMemorySecureStore } from '../core/keys';
import {
  extractSpiderStickerEffect,
  packEffectGzip,
  packSpiderStickerContainer,
  unpackTgsIfGzip,
} from '../core/stickers';
import {
  circleBucketOf,
  circlePersonOf,
  computeMessageAbout,
  extractTgWebAppDataFromUrl,
  NOTE_KIND_EFFECT,
  NOTE_KIND_EMOJI,
  NOTE_KIND_REACTION,
  NOTE_KIND_WALLPAPER,
  packEffectNote,
  packEmojiNote,
  packSpiderLook,
  packWallpaperNote,
  SpiderAvatarsManager,
  SpiderCircleEngine,
  unpackEffectNote,
  unpackEmojiNote,
  WALLPAPER_FOR_BOTH,
} from '../engine';
import { packRelayReactions, unpackRelayReactions } from '../core/relayCodec';
import { spidergramRuntime } from './spidergramRuntime';

function encodeDeviceRecord(deviceId: bigint, joinedAt: number, edPub: Uint8Array, xPub: Uint8Array): Uint8Array {
  const buf = new Uint8Array(76);
  const view = new DataView(buf.buffer);
  view.setBigInt64(0, deviceId, false);
  view.setInt32(8, joinedAt, false);
  buf.set(edPub, 12);
  buf.set(xPub, 44);
  return buf;
}

describe('Spidergram Desktop Stage 2: parity with Android spider.35', () => {
  it('SpiderStickers embeds & extracts Premium big animation inside gzip SP header (small & >64KiB)', () => {
    const stickerJson = utf8Encode('{"v":"5.5.2","fr":60,"w":512,"h":512,"layers":[]}');
    const smallEffect = packEffectGzip(utf8Encode('{"v":"5.5.2","big":true,"small":1}'));

    const containerSmall = packSpiderStickerContainer(stickerJson, smallEffect);
    expect(unpackTgsIfGzip(containerSmall)).toEqual(stickerJson);
    const extractedSmall = extractSpiderStickerEffect(containerSmall);
    expect(extractedSmall).toEqual(smallEffect);

    // Also test >64 KiB effect spilling into zero-escaped FCOMMENT
    const bigRaw = new Uint8Array(70_000);
    for (let i = 0; i < bigRaw.length; i++) bigRaw[i] = i & 0xff;
    const containerBig = packSpiderStickerContainer(stickerJson, bigRaw);
    expect(unpackTgsIfGzip(containerBig)).toEqual(stickerJson);
    expect(extractSpiderStickerEffect(containerBig)).toEqual(bigRaw);
  });

  it('SpiderCircle joins via bot proof, publishes Look & Notes, and polls server notes/map/who format', async () => {
    const aliceUid = 1001n;
    const bobUid = 1002n;

    const alice = new SpiderCircleEngine(createMemorySecureStore());
    const bob = new SpiderCircleEngine(createMemorySecureStore());
    await alice.load();
    await bob.load();

    const serverPeople = new Map<string, { devs: Uint8Array; look?: Uint8Array }>();
    const serverNotes: Array<{ s: number; d: string }> = [];
    const bucketMap = new Uint8Array(2048);

    const makeMockServer = (uid: bigint) => async (_url: string, bodyJson: string) => {
      const req = JSON.parse(bodyJson) as Record<string, unknown>;
      if (req.op === 'join' && !req.init) {
        return { status: 200, body: JSON.stringify({ bot: 'spidergram_join_bot' }) };
      }
      if (req.op === 'join' && req.init) {
        const nowSec = Math.floor(Date.now() / 1000);
        const person = circlePersonOf(uid);
        const personHex = Buffer.from(person).toString('hex');
        const devId = BigInt(`0x${req.dev as string}`);
        const ed = Uint8Array.from(Buffer.from(req.ed as string, 'base64'));
        const x = Uint8Array.from(Buffer.from(req.x as string, 'base64'));
        serverPeople.set(personHex, { devs: encodeDeviceRecord(devId, nowSec, ed, x) });
        bucketMap[circleBucketOf(person)] = 1;
        return { status: 200, body: JSON.stringify({ at: nowSec }) };
      }
      if (req.op === 'look') {
        const entry = serverPeople.get(req.h as string);
        if (!entry) return { status: 404, body: '{"error":"device"}' };
        entry.look = Uint8Array.from(Buffer.from(req.d as string, 'base64'));
        return { status: 200, body: '{"ok":true}' };
      }
      if (req.op === 'note') {
        serverNotes.push({ s: serverNotes.length + 1, d: req.d as string });
        return { status: 200, body: JSON.stringify({ seq: serverNotes.length }) };
      }
      if (req.op === 'who') {
        const ids = req.ids as string[];
        const who = ids.map((h) => {
          const e = serverPeople.get(h);
          if (!e) return null;
          return {
            d: toBase64(e.devs),
            l: e.look ? toBase64(e.look) : '',
          };
        });
        return { status: 200, body: JSON.stringify({ who }) };
      }
      if (req.op === 'poll') {
        const cur = Number(req.notes || 0);
        const items = serverNotes.filter((it) => it.s > cur);
        return {
          status: 200,
          body: JSON.stringify({
            map: { v: 1, d: toBase64(bucketMap) },
            notes: {
              last: serverNotes.length,
              upto: serverNotes.length,
              items,
            },
            more: false,
          }),
        };
      }
      return { status: 400, body: '{}' };
    };

    const bobObservedLooks: Array<{ uid: bigint; nameColor?: number; status?: bigint }> = [];

    alice.setTransport({
      httpPost: makeMockServer(aliceUid),
      resolveBotAndGetInitData: async (_bot, startParam) => extractTgWebAppDataFromUrl(
        `https://app.example/#tgWebAppData=${encodeURIComponent(`user=%7B%22id%22%3A1001%7D&start_param=${startParam}`)}&tgWebAppVersion=7`,
      ),
    });
    bob.setTransport({
      httpPost: makeMockServer(bobUid),
      resolveBotAndGetInitData: async (_bot, startParam) => extractTgWebAppDataFromUrl(
        `https://app.example/#tgWebAppData=${encodeURIComponent(`user=%7B%22id%22%3A1002%7D&start_param=${startParam}`)}`,
      ),
      onPeerLookUpdated: (uid, look) => {
        bobObservedLooks.push({ uid, nameColor: look?.nameColor, status: look?.status });
      },
    });

    // Both join through bot proof
    expect(await alice.ensureJoined(aliceUid)).toBe(true);
    expect(await bob.ensureJoined(bobUid)).toBe(true);
    expect(alice.isJoined(aliceUid)).toBe(true);
    expect(bob.isJoined(bobUid)).toBe(true);

    // Alice publishes Look (status + name color)
    expect(await alice.setOwnLook(aliceUid, {
      at: 1766700010n,
      status: 555000111n,
      until: 0,
      nameColor: 3,
      nameIcon: 0n,
      profileColor: 5,
      profileIcon: 0n,
    })).toBe(true);

    // Alice sends a group message note (COMMON): premium reaction + custom emoji + effect
    const groupAboutAlice = computeMessageAbout({
      ownerUid: aliceUid,
      dialogId: -500123n,
      msgId: 42,
      date: 1766700020,
      isOutgoing: true,
      senderUid: aliceUid,
      chatKind: 'supergroup',
      text: 'Привет 😎',
    })!;
    expect(await alice.sendNoteForMessage(
      aliceUid,
      groupAboutAlice,
      NOTE_KIND_REACTION,
      packRelayReactions([{ document: 999888777n }]),
    )).toBe(true);
    expect(await alice.sendNoteForMessage(
      aliceUid,
      groupAboutAlice,
      NOTE_KIND_EMOJI,
      packEmojiNote('Привет 😎', [{ offset: 7, length: 2, documentId: '123456789' }]),
    )).toBe(true);
    expect(await alice.sendNoteForMessage(
      aliceUid,
      groupAboutAlice,
      NOTE_KIND_EFFECT,
      packEffectNote(5104841245755180586n),
    )).toBe(true);

    // Alice sends a private DM LETTER note (sealed via X25519 to Bob!)
    const dmAboutAlice = computeMessageAbout({
      ownerUid: aliceUid,
      dialogId: bobUid,
      msgId: 77,
      date: 1766700030,
      isOutgoing: true,
      senderUid: aliceUid,
      chatKind: 'private',
      text: 'Личные обои',
    })!;
    expect(await alice.sendNoteForMessage(
      aliceUid,
      dmAboutAlice,
      NOTE_KIND_WALLPAPER,
      packWallpaperNote(true),
    )).toBe(true);

    // Bob discovers Alice via poll + map + who and receives ALL notes!
    bob.meetUser(aliceUid);
    bob.startPolling(bobUid, true);
    bob.stopPolling();
    const gotCount = await bob.pollNotesOnce();
    expect(gotCount).toBe(4);
    expect(bobObservedLooks.some((x) => x.uid === aliceUid && x.nameColor === 3 && x.status === 555000111n)).toBe(true);

    // Bob checks group message notes
    const groupAboutBob = computeMessageAbout({
      ownerUid: bobUid,
      dialogId: -500123n,
      msgId: 42,
      date: 1766700020,
      isOutgoing: false,
      senderUid: aliceUid,
      chatKind: 'supergroup',
      text: 'Привет 😎',
    })!;
    const bobGroupNotes = bob.getNotesForMessage(groupAboutBob);
    expect(bobGroupNotes.length).toBe(3);
    const rxNote = bobGroupNotes.find((n) => n.kind === NOTE_KIND_REACTION)!;
    expect(unpackRelayReactions(rxNote.data)).toEqual([{ document: 999888777n }]);
    const emNote = bobGroupNotes.find((n) => n.kind === NOTE_KIND_EMOJI)!;
    expect(unpackEmojiNote('Привет 😎', emNote.data, emNote.date)?.emojis).toEqual([
      { offset: 7, length: 2, documentId: '123456789' },
    ]);
    const effNote = bobGroupNotes.find((n) => n.kind === NOTE_KIND_EFFECT)!;
    expect(unpackEffectNote(effNote.data)).toBe(5104841245755180586n);

    // Bob opens private DM LETTER note!
    const dmAboutBob = computeMessageAbout({
      ownerUid: bobUid,
      dialogId: aliceUid,
      msgId: 91, // DM message IDs differ between peers, SpiderNotes matches by date/content!
      date: 1766700030,
      isOutgoing: false,
      senderUid: aliceUid,
      chatKind: 'private',
      text: 'Личные обои',
    })!;
    const bobDmNotes = bob.getNotesForMessage(dmAboutBob);
    expect(bobDmNotes.length).toBe(1);
    expect(bobDmNotes[0].kind).toBe(NOTE_KIND_WALLPAPER);
    expect(bobDmNotes[0].data[0]).toBe(WALLPAPER_FOR_BOTH);
  });

  it('encrypts & decrypts Premium stickers (with big animation ?size=f), GIFs, and Music/Audio in encrypted chats', async () => {
    const ownerUid = 880001n;
    const encChat: ApiChat = {
      id: '-1000000088101',
      title: 'Encrypted Media Chat',
      type: 'chatTypeSuperGroup',
    } as ApiChat;

    await spidergramRuntime.ensureLoaded();
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateCurrentUser',
      currentUser: { id: ownerUid.toString(), isPremium: false } as ApiUser,
      currentUserFullInfo: {},
    });
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: 'connectionStateReady',
    });
    await spidergramRuntime.v2.ensureAccountLoaded(ownerUid);
    await spidergramRuntime.auto.ensureIdentity(ownerUid);
    await spidergramRuntime.keyStore.generate(ownerUid, -88101n);

    const stickerJson = utf8Encode('{"v":"5.5.2","nm":"main"}');
    const effectJson = utf8Encode('{"v":"5.5.2","nm":"big_effect"}');
    const mainTgs = packSpiderStickerContainer(stickerJson);
    const effectTgs = packEffectGzip(effectJson);
    const gifBytes = utf8Encode('FAKE_MP4_GIF_DATA');
    const audioBytes = utf8Encode('FAKE_MP3_AUDIO_DATA');

    const storedBlobs = new Map<string, Blob>();
    const origCreateObjectURL = URL.createObjectURL;
    let blobSeq = 1;
    URL.createObjectURL = ((b: Blob) => {
      const u = `blob:mock_${blobSeq++}`;
      storedBlobs.set(u, b);
      return u;
    }) as typeof URL.createObjectURL;

    spidergramRuntime.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      if (fn === 'downloadMedia') {
        const p = args[0] as { url: string };
        if (p.url === 'sticker501') return { dataBlob: new Blob([mainTgs]) };
        if (p.url === 'sticker501?size=f') return { dataBlob: new Blob([effectTgs]) };
        if (p.url === 'document601') return { dataBlob: new Blob([gifBytes]) };
        if (p.url === 'document701') return { dataBlob: new Blob([audioBytes]) };
        if (storedBlobs.has(p.url)) return { dataBlob: storedBlobs.get(p.url) };
      }
      return undefined;
    }) as never);

    try {
      // 1) Premium sticker with big animation
      const sticker: ApiSticker = {
        mediaType: 'sticker',
        id: '501',
        stickerSetInfo: { isMissing: true },
        emoji: '🔥',
        isLottie: true,
        hasEffect: true,
        width: 512,
        height: 512,
      };
      const preSticker = await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: encChat,
        sticker,
      }] as never);
      expect(preSticker.handled).toBe(false);
      const stickerArgs = (preSticker as { handled: false; args: Array<{ text: string; attachment: { blobUrl: string }; sticker?: unknown }> }).args[0];
      expect(stickerArgs.sticker).toBeUndefined();
      expect(looksEncrypted(stickerArgs.text)).toBe(true);
      const cipherStickerBlob = storedBlobs.get(stickerArgs.attachment.blobUrl)!;
      storedBlobs.set('document9001', cipherStickerBlob);

      // Receive & decrypt the Premium sticker
      const incomingSticker: ApiMessage = {
        id: 9001,
        chatId: encChat.id,
        date: 1766700100,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: {
          text: { text: stickerArgs.text },
          document: { id: '9001', fileName: 'spidergram', size: cipherStickerBlob.size, mimeType: 'application/octet-stream' },
        },
      } as ApiMessage;
      expect(spidergramRuntime.decryptApiMessageInPlace(incomingSticker)).toBe(true);
      expect(incomingSticker.content.sticker?.isLottie).toBe(true);
      expect(incomingSticker.content.sticker?.hasEffect).toBe(true);

      // Download main sticker via Web A StickerView URL (`document<id>` and `?size=m`) AND big effect (`sticker<id>?size=f`)
      const mainRes = await spidergramRuntime.beforeCallApi('downloadMedia', [{
        url: `document${incomingSticker.content.sticker!.id}`,
        mediaFormat: ApiMediaFormat.BlobUrl,
      }] as never);
      expect(mainRes.handled).toBe(true);
      const mainBlob = ((mainRes as { response: { dataBlob: Blob } }).response).dataBlob;
      expect(unpackTgsIfGzip(new Uint8Array(await mainBlob.arrayBuffer()))).toEqual(stickerJson);

      const previewRes = await spidergramRuntime.beforeCallApi('downloadMedia', [{
        url: `document${incomingSticker.content.sticker!.id}?size=m`,
        mediaFormat: ApiMediaFormat.BlobUrl,
      }] as never);
      expect(previewRes.handled).toBe(true);

      const effRes = await spidergramRuntime.beforeCallApi('downloadMedia', [{
        url: `sticker${incomingSticker.content.sticker!.id}?size=f`,
        mediaFormat: ApiMediaFormat.BlobUrl,
      }] as never);
      expect(effRes.handled).toBe(true);
      const effBlob = ((effRes as { response: { dataBlob: Blob } }).response).dataBlob;
      expect(unpackTgsIfGzip(new Uint8Array(await effBlob.arrayBuffer()))).toEqual(effectJson);

      // 2) GIF in encrypted chat
      const gif: ApiVideo = {
        mediaType: 'video',
        id: '601',
        fileName: 'funny.mp4',
        size: gifBytes.length,
        mimeType: 'video/mp4',
        duration: 3,
        width: 320,
        height: 240,
        isGif: true,
      };
      const preGif = await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: encChat,
        gif,
      }] as never);
      expect(preGif.handled).toBe(false);
      const gifArgs = (preGif as { handled: false; args: Array<{ text: string; attachment: { blobUrl: string }; gif?: unknown }> }).args[0];
      expect(gifArgs.gif).toBeUndefined();
      expect(looksEncrypted(gifArgs.text)).toBe(true);

      // 3) Music/Audio in encrypted chat
      const preAudio = await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: encChat,
        audio: {
          mediaType: 'audio',
          id: '701',
          fileName: 'track.mp3',
          size: audioBytes.length,
          mimeType: 'audio/mpeg',
          duration: 180,
          title: 'Song',
          performer: 'Artist',
        },
      }] as never);
      expect(preAudio.handled).toBe(false);
      const audioArgs = (preAudio as { handled: false; args: Array<{ text: string; attachment: { blobUrl: string }; audio?: unknown }> }).args[0];
      expect(audioArgs.audio).toBeUndefined();
      expect(looksEncrypted(audioArgs.text)).toBe(true);
    } finally {
      URL.createObjectURL = origCreateObjectURL;
    }
  });

  it('SpiderAvatarsManager fetches video profile photos rate-limited and notifies subscribers', async () => {
    const avatars = new SpiderAvatarsManager();
    const fetched: string[] = [];
    const notified = vi.fn();
    const unsub = avatars.subscribe(notified);

    const videoPhoto: ApiPhoto = {
      mediaType: 'photo',
      id: 'photo_vid_1',
      isVideo: true,
      sizes: [],
      videoSizes: [],
    };
    avatars.setFetcher(async (u) => {
      fetched.push(u.id);
      return videoPhoto;
    });

    const user: ApiUser = {
      id: '4242',
      accessHash: '999',
      hasVideoAvatar: true,
      avatarPhotoId: 'photo_vid_1',
      isPremium: false,
    } as ApiUser;

    expect(avatars.getOrRequest(user)).toBeUndefined();
    await new Promise((r) => setTimeout(r, 180));
    expect(fetched).toEqual(['4242']);
    expect(notified).toHaveBeenCalled();
    expect(avatars.getOrRequest(user)?.isVideo).toBe(true);

    unsub();
    avatars.clear();
  });
});
