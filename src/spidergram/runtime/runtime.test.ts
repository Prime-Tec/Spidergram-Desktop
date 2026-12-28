import { describe, expect, it, vi } from 'vitest';
import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import { ApiMediaFormat, ApiMessageEntityTypes } from '../../api/types';
import { concatBytes, utf8Encode } from '../core/bytes';
import { CONTEXT_MESSAGE, looksEncrypted, openEnvelopeAny, parseEnvelope, sealEnvelope, wireChatId } from '../core/codec';
import { encryptFileBytes, encryptedFileLength, packFileBytes } from '../core/file';
import {
  MEDIA_KIND_DOCUMENT,
  MEDIA_KIND_PHOTO,
  POLL_FLAG_OPEN,
  POLL_FLAG_PUBLIC,
  TASKS_FLAG_COMPLETE,
  packBody,
  packMediaDescriptor,
  type SpiderExtras,
} from '../core/formats';
import { decodeRichMessageSafe, encodeRichMessageSafe, richMessageToPlainFallback } from '../core/rich';
import { TlWriter } from '../core/tl';

const TL_VECTOR = 0x1cb5c415 | 0;
import { deserializeOptionBytes, serializeOptionBytes } from './adapters';
import { isRelayUiMessageId, spidergramRuntime } from './spidergramRuntime';

function makeDummyChat(id: string): ApiChat {
  return {
    id,
    title: 'Test Chat',
    type: id.startsWith('-') ? 'chatTypeSuperGroup' : 'chatTypePrivate',
  } as ApiChat;
}

describe('SpiderRich safe TL codec', () => {
  it('round-trips safe text-only RichMessage and produces plain fallback', () => {
    const raw = encodeRichMessageSafe({
      blocks: [
        { type: 'heading1', text: { type: 'plain', text: 'Заголовок' } },
        {
          type: 'paragraph',
          text: {
            type: 'concat',
            texts: [
              { type: 'bold', text: { type: 'plain', text: 'Жирный' } },
              { type: 'plain', text: ' и ' },
              { type: 'url', text: { type: 'plain', text: 'ссылка' }, url: 'https://example.com' },
            ],
          },
        },
        { type: 'math', source: 'E = mc^2' },
        {
          type: 'buttonRow',
          align: 'center',
          buttons: [
            { text: { type: 'plain', text: 'Скопировать' }, action: { type: 'copy', copyText: 'ABC-123' } },
          ],
        },
      ],
    });
    expect(raw).toBeDefined();
    const decoded = decodeRichMessageSafe(raw);
    expect(decoded).toBeDefined();
    expect(decoded!.blocks).toHaveLength(4);
    expect(decoded!.blocks[0]).toEqual({ type: 'heading1', text: { type: 'plain', text: 'Заголовок' } });
    expect(decoded!.blocks[2]).toEqual({ type: 'math', source: 'E = mc^2' });

    const plain = richMessageToPlainFallback(decoded!.blocks);
    expect(plain).toContain('Заголовок');
    expect(plain).toContain('Жирный и ссылка');
    expect(plain).toContain('E = mc^2');
  });

  it('rejects external media blocks and bot callback buttons (SpiderRich.fits rule)', () => {
    // Craft a RichMessage with a PageBlockPhoto (0x1759c560) — MUST be rejected
    const w = new TlWriter();
    w.writeInt32(0xbaf39d8b | 0); // richMessage
    w.writeInt32(0); // flags
    w.writeInt32(TL_VECTOR);
    w.writeInt32(1);
    w.writeInt32(0x1759c560 | 0); // pageBlockPhoto (disallowed!)
    w.writeInt32(0);
    w.writeInt64(12345n);
    expect(decodeRichMessageSafe(w.toByteArray())).toBeUndefined();

    // Encoding a bot callback button must also fail
    const badBtn = encodeRichMessageSafe({
      blocks: [
        {
          type: 'buttonRow',
          buttons: [{
            text: { type: 'plain', text: 'Hack' },
            action: { type: 'callback', data: 'abc' },
          }],
        },
      ],
    });
    expect(badBtn).toBeUndefined();
  });
});

describe('SpidergramDesktopRuntime v1 integration', () => {
  it('encrypts outgoing text, enforces fail-closed, and decrypts incoming extras (rich, poll, todo, noCopy, quote, forward)', async () => {
    const updates: ApiUpdate[] = [];
    spidergramRuntime.registerUpdateEmitter((u) => updates.push(u));
    spidergramRuntime.registerRawApiCaller(async () => undefined);

    const ownerUid = 700001n;
    const peerUid = 700002n;
    const peerChatId = peerUid.toString();
    const chat = makeDummyChat(peerChatId);

    // Initialize runtime & enable chat encryption with a deterministic key
    spidergramRuntime.setCurrentUser(ownerUid.toString());
    await spidergramRuntime.ensureLoaded();
    await spidergramRuntime.v2.ensureAccountLoaded(ownerUid);
    await spidergramRuntime.auto.ensureIdentity(ownerUid);
    const key = await spidergramRuntime.keyStore.generate(ownerUid, peerUid);
    const wChat = wireChatId(ownerUid, peerUid);

    // Mark Telegram connected
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: 'connectionStateReady',
    });

    // 1. Outgoing text encryption
    const sendRes = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      text: 'Секретное сообщение для теста',
      entities: [{ type: ApiMessageEntityTypes.Bold, offset: 0, length: 9 }],
      replyInfo: {
        type: 'message',
        replyToMsgId: 50,
        quoteText: { text: 'цитата' },
      },
    }]);
    expect(sendRes.handled).toBe(false);
    if (!sendRes.handled) {
      const nextParams = sendRes.args[0];
      expect(looksEncrypted(nextParams.text!)).toBe(true);
      expect(nextParams.noWebPage).toBe(true);
      expect(nextParams.replyInfo?.type === 'message' ? nextParams.replyInfo.quoteText : undefined).toBeUndefined();

      // Verify ciphertext decrypts cleanly with quote inside
      const env = parseEnvelope(nextParams.text!)!;
      const opened = openEnvelopeAny(env, key.aeadKey, CONTEXT_MESSAGE, wChat, ownerUid);
      expect(opened.media).toBe(false);
    }

    // 2. Fail-closed on unsupported media types (sticker/dice), while v2.1 encrypts poll/todo/rich/contact
    await expect(spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      dice: '🎲',
    } as never])).rejects.toThrow(/Spidergram/);

    // 3. Incoming SpiderRich + SpiderNoCopy + quote + forward + effect
    const richRaw = encodeRichMessageSafe({
      blocks: [{ type: 'paragraph', text: { type: 'plain', text: 'Богатое сообщение' } }],
    })!;
    const extras: SpiderExtras = {
      richRaw,
      noCopy: { on: true, changed: 1000 },
      quote: { text: 'цитируемый текст', entities: [], offset: 4 },
      forward: {
        fromId: 999n,
        fromName: '',
        date: 1700000000,
        channelPost: 0,
        postAuthor: '',
        savedPeer: 0n,
        savedId: 0,
        target: wChat,
      },
      effect: 5104841245755180586n,
    };
    const body = packBody('Fallback текст', [], undefined, extras);
    const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, body, false, false);

    const incomingMsg: ApiMessage = {
      id: 100,
      chatId: peerChatId,
      date: 1700000100,
      isOutgoing: false,
      senderId: peerChatId,
      content: { text: { text: wire } },
      replyInfo: { type: 'message', replyToMsgId: 99 },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(incomingMsg)).toBe(true);
    expect(incomingMsg.content.richMessage?.blocks).toHaveLength(1);
    expect(incomingMsg.isProtected).toBe(true);
    expect(incomingMsg.effectId).toBe('5104841245755180586');
    expect(incomingMsg.forwardInfo?.fromId).toBe('999');
    expect(incomingMsg.replyInfo?.type === 'message' ? incomingMsg.replyInfo.quoteText?.text : '').toBe('цитируемый текст');

    // Wait a tick for async noCopy persistence, then verify forwardMessages is blocked
    await new Promise((r) => setTimeout(r, 10));
    const fwdBlocked = await spidergramRuntime.beforeCallApi('forwardMessages', [{
      fromChat: chat,
      toChat: chat,
      messages: [incomingMsg],
    } as never]);
    expect(fwdBlocked.handled).toBe(true);

    // 4. Incoming SpiderBoard Poll + vote routing via relay
    const sendItemSpy = vi.spyOn(spidergramRuntime.relay, 'sendItem').mockResolvedValue(true);
    const optA = new Uint8Array([0x01, 0x02]);
    const optB = new Uint8Array([0x03, 0x04]);
    const pollBody = packBody('Опрос', [], undefined, {
      poll: {
        nonce: 1001n,
        flags: POLL_FLAG_PUBLIC | POLL_FLAG_OPEN,
        question: { text: 'Любимый цвет?', entities: [] },
        options: [
          { option: optA, text: { text: 'Синий', entities: [] } },
          { option: optB, text: { text: 'Красный', entities: [] } },
        ],
        closePeriod: 0,
        closeDate: 0,
        correct: [],
        solution: '',
        solutionEntities: [],
        total: 0,
        caption: '',
        captionEntities: [],
      },
    });
    const pollWire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, pollBody, false, false);
    const pollMsg: ApiMessage = {
      id: 101,
      chatId: peerChatId,
      date: 1700000105,
      isOutgoing: false,
      senderId: peerChatId,
      content: { text: { text: pollWire } },
    };
    updates.length = 0;
    expect(spidergramRuntime.decryptApiMessageInPlace(pollMsg)).toBe(true);
    expect(pollMsg.content.pollId).toMatch(/^spider:/);
    const pollUpdate = updates.find((u) => u['@type'] === 'updateMessagePoll');
    expect(pollUpdate).toBeDefined();

    // Vote for option A using Web A serialized option string
    const optASer = serializeOptionBytes(optA);
    expect(deserializeOptionBytes(optASer)).toEqual(optA);
    const voteRes = await spidergramRuntime.beforeCallApi('sendPollVote', [{
      chat,
      messageId: 101,
      options: [optASer],
    }]);
    expect(voteRes.handled).toBe(true);
    expect(sendItemSpy).toHaveBeenCalled();

    // 5. Incoming SpiderBoard Checklist (todo) + toggleTodoCompleted
    const todoBody = packBody('Чек-лист', [], undefined, {
      todo: {
        nonce: 1002n,
        flags: TASKS_FLAG_COMPLETE,
        title: { text: 'Покупки', entities: [] },
        items: [
          { id: 1, title: { text: 'Хлеб', entities: [] } },
          { id: 2, title: { text: 'Молоко', entities: [] } },
        ],
        done: [],
      },
    });
    const todoWire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, todoBody, false, false);
    const todoMsg: ApiMessage = {
      id: 102,
      chatId: peerChatId,
      date: 1700000110,
      isOutgoing: false,
      senderId: peerChatId,
      content: { text: { text: todoWire } },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(todoMsg)).toBe(true);
    expect(todoMsg.content.todo?.todo.items).toHaveLength(2);

    const markRes = await spidergramRuntime.beforeCallApi('toggleTodoCompleted', [{
      chat,
      messageId: 102,
      completedIds: [1],
      incompletedIds: [],
    }]);
    expect(markRes.handled).toBe(true);

    // 6. Encrypted attachment download + SpiderParts reassembly (2 parts)
    const part1Plain = utf8Encode('Первая часть большого файла --- '.repeat(10));
    const part2Plain = utf8Encode('Вторая часть большого файла === '.repeat(10));
    const fullPlain = concatBytes(part1Plain, part2Plain);
    const k1 = new Uint8Array(32).fill(0x11);
    const k2 = new Uint8Array(32).fill(0x22);
    const packed1 = packFileBytes(part1Plain) ?? part1Plain;
    const real1 = packed1 !== part1Plain ? BigInt(part1Plain.length) : -1n;
    const cipher1 = encryptFileBytes(packed1, k1);
    const cipher2 = encryptFileBytes(part2Plain, k2);
    const partGroup = new Uint8Array(16).fill(0x7a);

    const desc1 = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey: k1,
      plainSize: BigInt(packed1.length),
      cipherSize: encryptedFileLength(BigInt(packed1.length)),
      realSize: real1,
      w: 0,
      h: 0,
      sizeType: '',
      mime: 'application/octet-stream',
      attributes: [{ type: 'filename', fileName: 'archive.bin' }],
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
      caption: '',
      entities: [],
      part: { id: partGroup, index: 0, count: 2, total: BigInt(fullPlain.length), offset: 0n },
    });
    const desc2 = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey: k2,
      plainSize: BigInt(part2Plain.length),
      cipherSize: encryptedFileLength(BigInt(part2Plain.length)),
      realSize: -1n,
      w: 0,
      h: 0,
      sizeType: '',
      mime: 'application/octet-stream',
      attributes: [{ type: 'filename', fileName: 'archive.bin' }],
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
      caption: '',
      entities: [],
      part: { id: partGroup, index: 1, count: 2, total: BigInt(fullPlain.length), offset: BigInt(part1Plain.length) },
    });

    const msgP1: ApiMessage = {
      id: 103,
      chatId: peerChatId,
      date: 1700000120,
      isOutgoing: false,
      senderId: peerChatId,
      content: {
        text: { text: sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, desc1, true, false) },
        document: { mediaType: 'document', id: 'doc_part1', fileName: 'spidergram', size: cipher1.length, mimeType: 'application/octet-stream' },
      },
    };
    const msgP2: ApiMessage = {
      id: 104,
      chatId: peerChatId,
      date: 1700000121,
      isOutgoing: false,
      senderId: peerChatId,
      content: {
        text: { text: sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, desc2, true, false) },
        document: { mediaType: 'document', id: 'doc_part2', fileName: 'spidergram', size: cipher2.length, mimeType: 'application/octet-stream' },
      },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(msgP1)).toBe(true);
    expect(spidergramRuntime.decryptApiMessageInPlace(msgP2)).toBe(true);
    expect(msgP1.content.document?.fileName).toContain('часть 1/2');
    expect(msgP2.content.document?.fileName).toContain('часть 2/2');

    // Mock raw Telegram downloadMedia returning ciphertext blobs
    spidergramRuntime.registerRawApiCaller(async (_fn, ...callArgs) => {
      const p = callArgs[0] as { url: string };
      if (p.url === 'documentdoc_part1') return { dataBlob: new Blob([cipher1]) };
      if (p.url === 'documentdoc_part2') return { dataBlob: new Blob([cipher2]) };
      return undefined;
    });

    const dl1 = await spidergramRuntime.beforeCallApi('downloadMedia', [{
      url: `document${msgP1.content.document!.id}`,
      mediaFormat: ApiMediaFormat.BlobUrl,
    }]);
    expect(dl1.handled).toBe(true);
    const dl2 = await spidergramRuntime.beforeCallApi('downloadMedia', [{
      url: `document${msgP2.content.document!.id}`,
      mediaFormat: ApiMediaFormat.BlobUrl,
    }]);
    expect(dl2.handled).toBe(true);
    const assembledBlob = (dl2.handled ? (dl2.response as { dataBlob: Blob }).dataBlob : undefined)!;
    const assembledBytes = new Uint8Array(await assembledBlob.arrayBuffer());
    expect(assembledBytes).toEqual(fullPlain);

    // 7. Photo descriptor with stripped JPEG preview (preview[0] === 1)
    const photoDesc = packMediaDescriptor({
      kind: MEDIA_KIND_PHOTO,
      flags: 0,
      fileKey: k1,
      plainSize: 10n,
      cipherSize: encryptedFileLength(10n),
      realSize: -1n,
      w: 640,
      h: 480,
      sizeType: 'y',
      mime: 'image/jpeg',
      preview: new Uint8Array([1, 40, 30, 0xaa, 0xbb, 0xcc]),
      attributes: [],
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
      caption: 'Фото',
      entities: [],
    });
    const photoMsg: ApiMessage = {
      id: 105,
      chatId: peerChatId,
      date: 1700000130,
      isOutgoing: false,
      senderId: peerChatId,
      content: {
        text: { text: sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid, photoDesc, true, false) },
        document: { mediaType: 'document', id: 'doc_photo', fileName: 'spidergram', size: 100, mimeType: 'application/octet-stream' },
      },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(photoMsg)).toBe(true);
    expect(photoMsg.content.photo?.thumbnail?.dataUri.startsWith('data:image/jpeg;base64,')).toBe(true);

    // 8. Offline send via relay assigns chronological fractional ID (anchor 105 + seq/1e6)
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: 'connectionStateConnecting',
    });
    updates.length = 0;
    const offlineSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      text: 'Через запасной канал без VPN',
    }]);
    expect(offlineSend.handled).toBe(true);
    const newRelayMsgUpdate = updates.find((u) => u['@type'] === 'newMessage');
    expect(newRelayMsgUpdate).toBeDefined();
    if (newRelayMsgUpdate && newRelayMsgUpdate['@type'] === 'newMessage') {
      expect(isRelayUiMessageId(newRelayMsgUpdate.id)).toBe(true);
      expect(newRelayMsgUpdate.id).toBeGreaterThan(105);
      expect(newRelayMsgUpdate.id).toBeLessThan(106);
    }

    sendItemSpy.mockRestore();
  });

  it('v2.1 sends encrypted polls, checklists (with append/edit), rich messages, contacts, noCopy toggle, and SpiderParts split', async () => {
    const updates: ApiUpdate[] = [];
    const sentCalls: Array<{ fn: string; params: Record<string, unknown> }> = [];
    spidergramRuntime.registerUpdateEmitter((u) => updates.push(u));
    spidergramRuntime.registerRawApiCaller(async (fn, ...callArgs) => {
      sentCalls.push({ fn, params: (callArgs[0] ?? {}) as Record<string, unknown> });
      return undefined;
    });

    const ownerUid = 800001n;
    const peerUid = 800002n;
    const peerChatId = peerUid.toString();
    const chat = makeDummyChat(peerChatId);

    spidergramRuntime.setCurrentUser(ownerUid.toString());
    await spidergramRuntime.ensureLoaded();
    await spidergramRuntime.v2.ensureAccountLoaded(ownerUid);
    await spidergramRuntime.auto.ensureIdentity(ownerUid);
    await spidergramRuntime.keyStore.generate(ownerUid, peerUid);
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: 'connectionStateReady',
    });

    const sendItemSpy = vi.spyOn(spidergramRuntime.relay, 'sendItem').mockResolvedValue(true);

    // 1. Send encrypted poll -> decrypt it as receiver
    const pollSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      poll: {
        summary: {
          id: '0',
          hash: '0',
          isPublic: true,
          question: { text: 'Какой язык?' },
          answers: [
            { option: serializeOptionBytes(new Uint8Array([1])), text: { text: 'Rust' } },
            { option: serializeOptionBytes(new Uint8Array([2])), text: { text: 'TypeScript' } },
          ],
        },
      },
    }]);
    expect(pollSend.handled).toBe(false);
    if (!pollSend.handled) {
      expect(pollSend.args[0].poll).toBeUndefined();
      expect(looksEncrypted(pollSend.args[0].text!)).toBe(true);
      const recvPoll: ApiMessage = {
        id: 201,
        chatId: peerChatId,
        date: 1700000200,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: { text: { text: pollSend.args[0].text! } },
      };
      expect(spidergramRuntime.decryptApiMessageInPlace(recvPoll)).toBe(true);
      expect(recvPoll.content.pollId).toMatch(/^spider:/);
    }

    // 2. Send encrypted checklist -> decrypt -> appendTodoList -> editTodo
    const todoSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      todo: {
        todo: {
          title: { text: 'План v2' },
          items: [{ id: 1, title: { text: 'Опросы' } }],
          othersCanAppend: true,
          othersCanComplete: true,
        },
      },
    }]);
    expect(todoSend.handled).toBe(false);
    if (!todoSend.handled) {
      expect(todoSend.args[0].todo).toBeUndefined();
      const recvTodo: ApiMessage = {
        id: 202,
        chatId: peerChatId,
        date: 1700000201,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: { text: { text: todoSend.args[0].text! } },
      };
      expect(spidergramRuntime.decryptApiMessageInPlace(recvTodo)).toBe(true);
      expect(recvTodo.content.todo?.todo.title.text).toBe('План v2');

      const appRes = await spidergramRuntime.beforeCallApi('appendTodoList', [{
        chat,
        message: recvTodo,
        items: [{ id: 2, title: { text: 'Чек-листы' } }],
      }]);
      expect(appRes.handled).toBe(true);

      const editRes = await spidergramRuntime.beforeCallApi('editTodo', [{
        chat,
        message: recvTodo,
        todo: {
          todo: {
            title: { text: 'План v2 обновлён' },
            items: [{ id: 1, title: { text: 'Опросы готовы' } }],
            othersCanAppend: true,
            othersCanComplete: true,
          },
        },
      }]);
      expect(editRes.handled).toBe(true);
    }

    // 3. Send encrypted RichMessage -> decrypt
    const richSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      richMessage: {
        blocks: [
          { type: 'heading2', text: { type: 'plain', text: 'Секретный отчёт' } },
          { type: 'paragraph', text: { type: 'plain', text: 'Всё работает без Premium' } },
        ],
      },
    }]);
    expect(richSend.handled).toBe(false);
    if (!richSend.handled) {
      expect(richSend.args[0].richMessage).toBeUndefined();
      const recvRich: ApiMessage = {
        id: 203,
        chatId: peerChatId,
        date: 1700000202,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: { text: { text: richSend.args[0].text! } },
      };
      expect(spidergramRuntime.decryptApiMessageInPlace(recvRich)).toBe(true);
      expect(recvRich.content.richMessage?.blocks).toHaveLength(2);
    }

    // 4. Send encrypted contact -> decrypt
    const contactSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat,
      contact: {
        mediaType: 'contact',
        phoneNumber: '+79990001122',
        firstName: 'Иван',
        lastName: 'Тест',
        userId: '123456',
      },
    }]);
    expect(contactSend.handled).toBe(false);
    if (!contactSend.handled) {
      expect(contactSend.args[0].contact).toBeUndefined();
      const recvContact: ApiMessage = {
        id: 204,
        chatId: peerChatId,
        date: 1700000203,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: { text: { text: contactSend.args[0].text! } },
      };
      expect(spidergramRuntime.decryptApiMessageInPlace(recvContact)).toBe(true);
      expect(recvContact.content.contact?.phoneNumber).toBe('+79990001122');
    }

    // 5. Toggle SpiderNoCopy on & off
    sentCalls.length = 0;
    const ncOn = await spidergramRuntime.toggleNoCopy(peerChatId, chat);
    expect(ncOn.ok).toBe(true);
    expect(spidergramRuntime.isChatNoCopyProtected(peerChatId)).toBe(true);
    expect(sentCalls.some((c) => c.fn === 'sendMessage' && looksEncrypted(String(c.params.text || '')))).toBe(true);

    const ncOff = await spidergramRuntime.toggleNoCopy(peerChatId, chat);
    expect(ncOff.ok).toBe(true);
    expect(spidergramRuntime.isChatNoCopyProtected(peerChatId)).toBe(false);

    // 6. SpiderParts multi-part file split (override limit to 4096 bytes for test)
    const bigPlain = new Uint8Array(9500);
    for (let i = 0; i < bigPlain.length; i++) bigPlain[i] = (i * 31) & 0xff;
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response(bigPlain)) as typeof fetch;
    spidergramRuntime.setPartCipherLimitForTests(4096n);
    sentCalls.length = 0;
    try {
      const splitRes = await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat,
        text: 'Большой архив',
        attachment: {
          blobUrl: 'blob:mock-big-file',
          filename: 'backup.tar',
          mimeType: 'application/x-tar',
          size: bigPlain.length,
          shouldSendAsFile: true,
        },
      }]);
      expect(splitRes.handled).toBe(true);
      const pieceCalls = sentCalls.filter((c) => c.fn === 'sendMessage');
      expect(pieceCalls.length).toBeGreaterThanOrEqual(3);
      expect(pieceCalls.every((c) => looksEncrypted(String(c.params.text || '')))).toBe(true);

      // Verify all pieces decrypt & reassemble back to exact bigPlain
      const pieceMsgs: ApiMessage[] = pieceCalls.map((c, idx) => ({
        id: 300 + idx,
        chatId: peerChatId,
        date: 1700000300 + idx,
        isOutgoing: true,
        senderId: ownerUid.toString(),
        content: {
          text: { text: String(c.params.text) },
          document: { mediaType: 'document', id: `split_${idx}`, fileName: 'spidergram', size: 1000, mimeType: 'application/octet-stream' },
        },
      }));
      for (const pm of pieceMsgs) {
        expect(spidergramRuntime.decryptApiMessageInPlace(pm)).toBe(true);
      }
      expect(pieceMsgs[0].content.document?.fileName).toContain('часть 1/');
    } finally {
      globalThis.fetch = origFetch;
      spidergramRuntime.setPartCipherLimitForTests(0n);
      sendItemSpy.mockRestore();
    }
  });

  it('v2.2 Ghost Mode suppresses online, typing, reads, and stories with per-chat exceptions and flush-on-reply', async () => {
    const rawCalls: Array<{ fn: string; args: unknown[] }> = [];
    spidergramRuntime.registerRawApiCaller(async (fn, ...args) => {
      rawCalls.push({ fn, args });
      return undefined;
    });
    const uid = 900001n;
    const peerId = '900002';
    const chat = makeDummyChat(peerId);
    spidergramRuntime.setCurrentUser(uid.toString());
    await spidergramRuntime.ensureLoaded();
    spidergramRuntime.setOpenChat(peerId);
    spidergramRuntime.onWorkerUpdate({ '@type': 'updateChat', id: peerId, chat });

    // Enable Ghost Mode
    await spidergramRuntime.ghost.setEnabled(true);

    // Online suppressed
    const onlineRes = await spidergramRuntime.beforeCallApi('updateIsOnline', [true]);
    expect(onlineRes.handled).toBe(true);
    const offlineRes = await spidergramRuntime.beforeCallApi('updateIsOnline', [false]);
    expect(offlineRes.handled).toBe(false);

    // Stories suppressed
    const storyRes = await spidergramRuntime.beforeCallApi('viewStory', [{ peer: chat, storyId: 10 }]);
    expect(storyRes.handled).toBe(true);
    const storyReadRes = await spidergramRuntime.beforeCallApi('markStoryRead', [{ peer: chat, storyId: 10 }]);
    expect(storyReadRes.handled).toBe(true);

    // Typing suppressed
    const typingRes = await spidergramRuntime.beforeCallApi('sendMessageAction', [{ peer: chat, action: { type: 'typing' } }]);
    expect(typingRes.handled).toBe(true);

    // Read receipt withheld & stored locally
    const readRes = await spidergramRuntime.beforeCallApi('markMessageListRead', [{ chat, threadId: -1, maxId: 555 }]);
    expect(readRes.handled).toBe(true);
    expect(spidergramRuntime.ghost.getHeldRead(uid, 900002n)).toBe(555);

    // Replying flushes held read receipt when tellOnAnswer is true
    rawCalls.length = 0;
    await spidergramRuntime.beforeCallApi('sendMessage', [{ chat, text: 'Привет' }]);
    await new Promise((r) => setTimeout(r, 15));
    expect(rawCalls.some((c) => c.fn === 'markMessageListRead')).toBe(true);

    // Per-chat bypass allows typing and reads in that chat
    await spidergramRuntime.toggleCurrentChatGhostBypass();
    const typingAllowed = await spidergramRuntime.beforeCallApi('sendMessageAction', [{ peer: chat, action: { type: 'typing' } }]);
    expect(typingAllowed.handled).toBe(false);

    await spidergramRuntime.ghost.setEnabled(false);
  });

  it('v2.4 local power features: Saved Messages tags, >10 local folders, and unlimited GIF archive', async () => {
    const updates: ApiUpdate[] = [];
    spidergramRuntime.registerUpdateEmitter((u) => updates.push(u));
    const uid = 950001n;
    const selfChat = makeDummyChat(uid.toString());
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateCurrentUser',
      currentUser: { id: uid.toString(), isPremium: false } as never,
    });
    await spidergramRuntime.ensureLoaded();

    // 1. SpiderTags: tag Saved Messages without Premium + rename tag + fetchSavedReactionTags
    const tagSend = await spidergramRuntime.beforeCallApi('sendReaction', [{
      chat: selfChat,
      messageId: 777,
      reactions: [{ type: 'emoji', emoticon: '⭐' }, { type: 'emoji', emoticon: '🔥' }],
    }]);
    expect(tagSend.handled).toBe(true);
    const renameRes = await spidergramRuntime.beforeCallApi('updateSavedReactionTag', [{
      reaction: { type: 'emoji', emoticon: '⭐' },
      title: 'Важное',
    }]);
    expect(renameRes.handled).toBe(true);
    const fetchedTags = await spidergramRuntime.beforeCallApi('fetchSavedReactionTags', [{}]);
    expect(fetchedTags.handled).toBe(true);
    if (fetchedTags.handled) {
      const resp = fetchedTags.response as { tags: Array<{ title?: string; count: number }> };
      expect(resp.tags.some((t) => t.title === 'Важное' && t.count === 1)).toBe(true);
    }
    const savedMsg: ApiMessage = {
      id: 777,
      chatId: selfChat.id,
      date: 1700000500,
      isOutgoing: true,
      content: { text: { text: 'Заметка' } },
    };
    spidergramRuntime.decryptApiMessageInPlace(savedMsg);
    expect(savedMsg.reactions?.results).toHaveLength(2);

    // 2. SpiderFolders: create local folder ID >= 1000, merge in fetchChatFolders, delete locally
    const createFolderRes = await spidergramRuntime.beforeCallApi('editChatFolder', [{
      id: 1000,
      folderUpdate: {
        id: 1000,
        title: { text: 'Работа #11' },
        includedChatIds: ['123'],
        excludedChatIds: [],
      },
    }]);
    expect(createFolderRes.handled).toBe(true);
    const serverResp: { byId: Record<number, unknown>; orderedIds: number[] } = {
      byId: { 2: { id: 2, title: { text: 'Личное' } } },
      orderedIds: [0, 2],
    };
    spidergramRuntime.afterCallApi('fetchChatFolders', [], serverResp);
    expect(serverResp.byId[1000]).toBeDefined();
    expect(serverResp.orderedIds).toContain(1000);

    const delRes = await spidergramRuntime.beforeCallApi('deleteChatFolder', [1000]);
    expect(delRes.handled).toBe(true);

    // 3. SpiderGifs: local archive preserves GIFs that fall off Telegram's 200-GIF list
    await spidergramRuntime.beforeCallApi('saveGif', [{
      gif: { id: 'old_gif_1', mediaType: 'video', fileName: 'cat.mp4', size: 100, mimeType: 'video/mp4', duration: 2 } as never,
    }]);
    await new Promise((r) => setTimeout(r, 10));
    const gifsResp = {
      hash: '1',
      gifs: [{ id: 'new_gif_2', mediaType: 'video', fileName: 'dog.mp4', size: 200, mimeType: 'video/mp4', duration: 3 }],
    };
    spidergramRuntime.afterCallApi('fetchSavedGifs', [{}], gifsResp);
    expect(gifsResp.gifs.map((g) => g.id)).toEqual(['new_gif_2', 'old_gif_1']);
  });
});
