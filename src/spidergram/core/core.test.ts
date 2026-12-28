import { describe, expect, it } from 'vitest';

import {
  aeadOpen,
  aeadSeal,
  BOARD_POLL,
  bundleCode,
  bundleFullCode,
  bundleHash,
  bundleKey,
  CAPS_NO_COPY,
  CAPS_PACK,
  completeSpiderEntities,
  computeBoardId,
  computePartLocalId,
  computeTrust,
  CONTEXT_MESSAGE,
  createAnnounce,
  createKeysMessages,
  createMemorySecureStore,
  createVouch,
  decryptFileBytes,
  deriveAeadKey,
  deriveKeyId,
  deriveRelayBox,
  deriveRelayDeviceName,
  deriveRelayItemKey,
  deriveRelayKey,
  deviceKey,
  encryptFileBytes,
  encryptedFileLength,
  exportSpiderKey,
  generateIdentity,
  hideRelayItem,
  hkdfSha256,
  isValidControl,
  LETTER_VOTE,
  LIVE_NO_TELEGRAM,
  MEDIA_KIND_CONTACT,
  MEDIA_KIND_DOCUMENT,
  MEDIA_KIND_GEO,
  MEDIA_KIND_PHOTO,
  openEnvelope,
  openEnvelopeAny,
  openRelayLive,
  packBoardLetter,
  packBody,
  packFileBytes,
  packMediaDescriptor,
  packRelayReactions,
  paddedFileLength,
  parseAnnounce,
  parseBoardLetter,
  parseEnvelope,
  parseExportedSpiderKey,
  parseKeys,
  parseRelayItem,
  parseVouch,
  POLL_FLAG_PUBLIC,
  randomBytes,
  RELAY_FLAG_RELAY_ONLY,
  RELAY_TYPE_MESSAGE,
  sealEnvelope,
  sealRelayItem,
  sealRelayLive,
  SpiderCapsStore,
  SpiderKeyStore,
  spiderPack,
  spiderUnpack,
  unhideRelayItem,
  unpackBody,
  unpackMediaDescriptor,
  unpackRelayReactions,
  unwrapBytes,
  utf8Decode,
  utf8Encode,
  VERDICT_APPROVE,
  VERDICT_REJECT,
  verifyRelayItem,
  wireChatId,
  wireIdHex,
} from './index';

describe('Spidergram desktop core', () => {
  it('round-trips AES-256-GCM-SIV and rejects tampering', () => {
    const secret = randomBytes(32);
    const key = deriveAeadKey(secret);
    const nonce = randomBytes(12);
    const pt = utf8Encode('Привет, Spidergram Desktop!');
    const aad = utf8Encode('aad-context');
    const ct = aeadSeal(key, nonce, pt, aad);
    expect(aeadOpen(key, nonce, ct, aad)).toEqual(pt);

    const bad = ct.slice();
    bad[0] ^= 1;
    expect(() => aeadOpen(key, nonce, bad, aad)).toThrow();
  });

  it('computes symmetric private chat wireChatId', () => {
    const a = wireChatId(1001n, 2002n);
    const b = wireChatId(2002n, 1001n);
    expect(a).toBe(b);
    expect(a > 0n).toBe(true);
    expect(wireChatId(1001n, -1004365131683n)).toBe(-1004365131683n);
  });

  it('round-trips SpiderPack compression', () => {
    const msg = utf8Encode('Привет. Слушай, как дела? Я уже еду, буду через минут десять.');
    const packed = spiderPack(msg);
    expect(packed).toBeDefined();
    expect(packed!.length).toBeLessThan(msg.length);
    expect(spiderUnpack(packed!, 48 * 1024)).toEqual(msg);
  });

  it('seals and opens envelopes across plain, deflate, SpiderPack, and media modes', () => {
    const secret = randomBytes(32);
    const aeadKey = deriveAeadKey(secret);
    const keyId = deriveKeyId(secret);
    const chatId = -1004365131683n;
    const senderId = 424242n;

    for (const [text, media, pack] of [
      ['Привет!', false, false],
      ['Повторение '.repeat(40), false, false],
      ['Привет. Слушай, есть одна идея, хочу узнать твоё мнение.', false, true],
      ['Media caption body', true, false],
    ] as const) {
      const body = utf8Encode(text);
      const wire = sealEnvelope(aeadKey, keyId, CONTEXT_MESSAGE, chatId, senderId, body, media, pack);
      const env = parseEnvelope(wire);
      expect(env).toBeDefined();
      expect(env!.keyId).toBe(keyId);
      const opened = openEnvelopeAny(env!, aeadKey, CONTEXT_MESSAGE, chatId, senderId);
      expect(opened.media).toBe(media);
      expect(utf8Decode(opened.body.subarray(0, body.length))).toBe(text);
      expect(opened.body.subarray(body.length).every((b) => b === 0)).toBe(true);
      if (media) {
        expect(() => openEnvelope(env!, aeadKey, CONTEXT_MESSAGE, chatId, senderId)).toThrow();
      }
    }
  });

  it('performs hybrid X25519 + ML-KEM-768 key exchange (ANNOUNCE, VOUCH, KEYS)', () => {
    const alice = generateIdentity(1001n);
    const bob = generateIdentity(2002n);
    const chatId = -100999888n;
    const groupSecret = randomBytes(32);
    const keyId = deriveKeyId(groupSecret);

    const annWire = createAnnounce(alice, chatId, 1735000000n);
    expect(isValidControl(annWire)).toBe(true);
    const ann = parseAnnounce(unwrapBytes(annWire));
    expect(ann).toBeDefined();
    expect(ann!.bundle.userId).toBe(1001n);
    expect(bundleCode(ann!.bundle)).toBe(bundleCode(alice.bundle));
    expect(bundleFullCode(ann!.bundle)).toBe(bundleFullCode(alice.bundle));

    const vouchWire = createVouch(alice, chatId, bob.bundle, VERDICT_APPROVE, 1735000010n);
    const vouch = parseVouch(unwrapBytes(vouchWire));
    expect(vouch).toBeDefined();
    expect(vouch!.targetHash).toEqual(bundleHash(bob.bundle));

    const keysWires = createKeysMessages(alice, chatId, 1735000020n, groupSecret, keyId, [bob.bundle]);
    expect(keysWires.length).toBe(1);
    const parsedForBob = parseKeys(unwrapBytes(keysWires[0]), bob);
    expect(parsedForBob).toBeDefined();
    expect(parsedForBob!.secretForMe).toEqual(groupSecret);

    const charlie = generateIdentity(3003n);
    const parsedForCharlie = parseKeys(unwrapBytes(keysWires[0]), charlie);
    expect(parsedForCharlie).toBeDefined();
    expect(parsedForCharlie!.secretForMe).toBeUndefined();
  });

  it('enforces SpiderTrust seniority, cascade revocation, DM TOFU, and group admin rules', () => {
    const alice = generateIdentity(1n);
    const bob = generateIdentity(2n);
    const mallory = generateIdentity(3n);
    const helper = generateIdentity(4n);
    const chatId = -100555n;

    const pinned = new Map([
      [bundleKey(alice.bundle), alice.bundle],
      [bundleKey(bob.bundle), bob.bundle],
      [bundleKey(mallory.bundle), mallory.bundle],
      [bundleKey(helper.bundle), helper.bundle],
    ]);

    const vAliceBob = parseVouch(unwrapBytes(createVouch(alice, chatId, bob.bundle, VERDICT_APPROVE, 100n)))!;
    const vAliceMallory = parseVouch(unwrapBytes(createVouch(alice, chatId, mallory.bundle, VERDICT_APPROVE, 200n)))!;
    const vMalloryHelper = parseVouch(unwrapBytes(createVouch(mallory, chatId, helper.bundle, VERDICT_APPROVE, 250n)))!;
    const vMalloryRejBob = parseVouch(unwrapBytes(createVouch(mallory, chatId, bob.bundle, VERDICT_REJECT, 300n)))!;
    const vBobRejMallory = parseVouch(unwrapBytes(createVouch(bob, chatId, mallory.bundle, VERDICT_REJECT, 310n)))!;

    // Bob is senior to Mallory (100 < 200) and is a group admin -> Bob's rejection wins, Helper cascades out
    const res = computeTrust({
      self: bundleKey(alice.bundle),
      pinned,
      vouches: [vAliceBob, vAliceMallory, vMalloryHelper, vMalloryRejBob, vBobRejMallory],
      autoTrust: false,
      groupAdmins: new Set([1n, 2n]),
    });

    expect(res.trusted.has(bundleKey(alice.bundle))).toBe(true);
    expect(res.trusted.has(bundleKey(bob.bundle))).toBe(true);
    expect(res.rejected.has(bundleKey(mallory.bundle))).toBe(true);
    expect(res.trusted.has(bundleKey(helper.bundle))).toBe(false);

    // DM autoTrust (TOFU)
    const dmRes = computeTrust({
      self: bundleKey(alice.bundle),
      pinned,
      vouches: [],
      autoTrust: true,
      chatMembers: [bundleKey(alice.bundle), bundleKey(bob.bundle)],
    });
    expect(dmRes.trusted.has(bundleKey(bob.bundle))).toBe(true);
  });

  it('encrypts/decrypts multi-chunk and compressed SpiderFile payloads', () => {
    const key = randomBytes(32);
    const data = new Uint8Array(70_000);
    for (let i = 0; i < data.length; i++) data[i] = (i * 17 + 3) & 0xff;
    const cipher = encryptFileBytes(data, key);
    expect(BigInt(cipher.length)).toBe(encryptedFileLength(BigInt(data.length)));
    expect(BigInt(paddedFileLength(BigInt(data.length))) >= BigInt(data.length)).toBe(true);
    expect(decryptFileBytes(cipher, key, data.length)).toEqual(data);

    // Tamper check
    const bad = cipher.slice();
    bad[100] ^= 0xff;
    expect(() => decryptFileBytes(bad, key, data.length)).toThrow();

    // Zlib-compressed file
    const textFile = utf8Encode('Compressible Spidergram file content 1234567890\n'.repeat(150));
    const packed = packFileBytes(textFile);
    expect(packed).toBeDefined();
    const packedCipher = encryptFileBytes(packed!, key);
    expect(decryptFileBytes(packedCipher, key, packed!.length, textFile.length)).toEqual(textFile);
  });

  it('round-trips SpiderRelayCodec v2, v3 hidden, live, and reactions', () => {
    const alice = generateIdentity(1001n);
    const secret = randomBytes(32);
    const relayKey = deriveRelayKey(secret);
    const itemKey = deriveRelayItemKey(secret);
    expect(deriveRelayBox(relayKey).length).toBe(32);
    expect(deriveRelayDeviceName(alice.bundle.deviceId, relayKey).length).toBe(16);

    const envelope = randomBytes(64);
    const v2 = sealRelayItem({
      type: RELAY_TYPE_MESSAGE,
      flags: RELAY_FLAG_RELAY_ONLY,
      userId: alice.bundle.userId,
      deviceId: alice.bundle.deviceId,
      date: 1735000000n,
      topicId: 5n,
      replyTo: 123,
      replyWire: randomBytes(16),
      objectId: randomBytes(16),
      objectSize: 99999n,
      envelope,
    }, relayKey, alice.ed25519Private);

    const v3 = hideRelayItem(v2, relayKey, itemKey);
    const openedV2 = unhideRelayItem(v3, relayKey, itemKey);
    expect(openedV2).toEqual(v2);
    expect(verifyRelayItem(openedV2, relayKey, alice.bundle.ed25519)).toBe(true);
    const parsed = parseRelayItem(openedV2);
    expect(parsed).toBeDefined();
    expect(parsed!.topicId).toBe(5n);
    expect(parsed!.objectSize).toBe(99999n);
    expect(parsed!.envelope).toEqual(envelope);

    const liveRaw = sealRelayLive({
      userId: alice.bundle.userId,
      deviceId: alice.bundle.deviceId,
      flags: LIVE_NO_TELEGRAM,
      action: 1,
      topicId: 5n,
    }, relayKey, itemKey);
    const live = openRelayLive(liveRaw, relayKey, itemKey);
    expect(live).toBeDefined();
    expect(live!.action).toBe(1);

    const reacts = packRelayReactions([
      { emoji: '🔥', document: 0n, told: true },
      { document: 123456789012345n },
    ]);
    const unpackedReacts = unpackRelayReactions(reacts);
    expect(unpackedReacts).toEqual([
      { emoji: '🔥', document: 0n, told: true },
      { document: 123456789012345n },
    ]);
    expect(wireIdHex('🔒test')).toHaveLength(32);
  });

  it('round-trips Body, SpiderExtras (all formats), MediaDescriptor, and BoardLetter', () => {
    const partId = randomBytes(16);
    const boardPoll = {
      nonce: 42n,
      flags: POLL_FLAG_PUBLIC,
      question: { text: 'Опрос?', entities: [] },
      options: [
        { option: utf8Encode('0'), text: { text: 'Да', entities: [] } },
        { option: utf8Encode('1'), text: { text: 'Нет', entities: [] } },
      ],
      correct: [],
      solution: '',
      solutionEntities: [],
      closePeriod: 0,
      closeDate: 0,
      total: 0,
      caption: '',
      captionEntities: [],
    };
    const packedBody = packBody(
      'Привет мир',
      [{ type: 'bold', offset: 0, length: 6 }],
      { type: 'time', sender: 1001n, date: 1735000000 },
      {
        quote: { text: 'цитата', entities: [], offset: 2 },
        forward: {
          fromId: 777n, fromName: 'Иван', date: 1734999000, channelPost: 0, postAuthor: '',
          target: -1001n, savedPeer: 0n, savedId: 0,
        },
        noCopy: { on: true, changed: 1735000100 },
        effect: 5104841245755180586n,
        poll: boardPoll,
      },
    );
    const unpacked = unpackBody(packedBody);
    expect(unpacked.text).toBe('Привет мир');
    expect(unpacked.entities).toEqual([{ type: 'bold', offset: 0, length: 6 }]);
    expect(unpacked.extras.quote?.text).toBe('цитата');
    expect(unpacked.extras.noCopy).toEqual({ on: true, changed: 1735000100 });
    expect(unpacked.extras.effect).toBe(5104841245755180586n);
    expect(unpacked.extras.poll?.question.text).toBe('Опрос?');

    const fileKey = randomBytes(32);
    const plainSize = 1000n;
    const descBytes = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey,
      plainSize,
      cipherSize: encryptedFileLength(plainSize),
      realSize: -1n,
      w: 0,
      h: 0,
      sizeType: 'y',
      mime: 'application/octet-stream',
      attributes: [{ type: 'filename', fileName: 'archive.zip' }],
      lat: 0,
      lon: 0,
      accuracy: 0,
      title: '',
      address: '',
      provider: '',
      venueId: '',
      venueType: '',
      phone: '',
      firstName: '',
      lastName: '',
      vcard: '',
      userId: 0n,
      caption: 'часть 1',
      entities: [],
      extras: {},
      part: {
        id: partId, index: 0, count: 3, offset: 0n, total: 3000n,
      },
    });
    const desc = unpackMediaDescriptor(descBytes);
    expect(desc).toBeDefined();
    expect(desc!.part?.count).toBe(3);
    expect(computePartLocalId(1001n, -100555n, 2002n, partId)).toMatch(/^1001_[0-9a-f]{32}$/);

    // Photo, Geo, Contact descriptors
    const photoBytes = packMediaDescriptor({
      ...desc!,
      kind: MEDIA_KIND_PHOTO,
      w: 800,
      h: 600,
      sizeType: 'y',
      part: undefined,
      extras: {},
    });
    expect(unpackMediaDescriptor(photoBytes)?.w).toBe(800);

    const geoBytes = packMediaDescriptor({
      ...desc!,
      kind: MEDIA_KIND_GEO,
      fileKey: undefined,
      lat: 56.4846,
      lon: 84.9476,
      accuracy: 10,
      part: undefined,
      extras: {},
    });
    expect(unpackMediaDescriptor(geoBytes)?.lat).toBeCloseTo(56.4846);

    const contactBytes = packMediaDescriptor({
      ...desc!,
      kind: MEDIA_KIND_CONTACT,
      fileKey: undefined,
      phone: '+79001234567',
      firstName: 'Тест',
      lastName: '',
      vcard: '',
      userId: 555n,
      part: undefined,
      extras: {},
    });
    expect(unpackMediaDescriptor(contactBytes)?.phone).toBe('+79001234567');

    // Board letter
    const bid = computeBoardId(-100555n, 1001n, BOARD_POLL, utf8Encode('poll'));
    const letterRaw = packBoardLetter({
      op: LETTER_VOTE,
      board: bid,
      options: [utf8Encode('0')],
      done: [],
      undone: [],
      items: [],
      removed: [],
    });
    const parsedLetter = parseBoardLetter(letterRaw);
    expect(parsedLetter?.board).toBe(bid);
    expect(parsedLetter?.options.length).toBe(1);
  });

  it('completes URL, @mention, and #hashtag entities and manages keys + caps', async () => {
    const ents = completeSpiderEntities('Пиши @spider_user на https://example.com #тест', []);
    expect(ents.map((e) => e.type)).toEqual(['mention', 'url', 'hashtag']);

    const store = new SpiderKeyStore(createMemorySecureStore(), () => 1735000000n);
    await store.load();
    const k1 = await store.generate(1001n, -100555n);
    const exported = exportSpiderKey(k1);
    expect(exported.startsWith('spidergram1:')).toBe(true);
    expect(parseExportedSpiderKey(exported)).toEqual(k1.secret);

    const caps = new SpiderCapsStore(createMemorySecureStore(), () => 1735000000n);
    await caps.load();
    const other = deviceKey(2002n, 99n);
    expect(caps.canPack(1001n, -100555n, [other])).toBe(false);
    await caps.note(2002n, 99n, 3, 1001n);
    expect(caps.canPack(1001n, -100555n, [other])).toBe(true);
    expect(caps.everybodyHas([other], CAPS_PACK)).toBe(true);
    expect(caps.everybodyHas([other], CAPS_NO_COPY)).toBe(true);
    expect(hkdfSha256(k1.secret, undefined, utf8Encode('test'), 16).length).toBe(16);
  });
});
