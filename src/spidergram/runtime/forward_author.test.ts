/**
 * End-to-end runtime checks for forwarded message author resolution, forward-link privacy,
 * missing-name fallback, media/album/sticker forwarding over Telegram and backup channel,
 * and cross-platform forward header parity.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type {
  ApiChat, ApiMessage, ApiPeer, ApiUser, ApiUserFullInfo,
} from '../../api/types';
import {
  CONTEXT_MESSAGE, looksEncrypted, openEnvelopeAny, parseEnvelope, sealEnvelope, wireChatId,
} from '../core/codec';
import { createAnnounce } from '../core/control';
import {
  MEDIA_KIND_DOCUMENT, MEDIA_KIND_PHOTO, packBody, packMediaDescriptor,
  type SpiderExtras, type SpiderForward, unpackBody, unpackMediaDescriptor,
} from '../core/formats';
import { encryptFileBytes, encryptedFileLength } from '../core/file';
import { exportSpiderKey } from '../core/keys';
import { randomBytes } from '../core/crypto';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { spiderDialogIdToWebChatId } from '../engine/peerId';
import type { RelayHttpClient } from '../engine/relay';
import { createMemoryAccountLockProvider } from '../v2';
import { Mailbox, now } from './laterTestWorld';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

function makeMemoryStore() {
  const files = new Map<string, string>();
  return {
    load: (slot: string) => Promise.resolve(files.get(slot)),
    save: (slot: string, value: string) => {
      files.set(slot, value);
      return Promise.resolve();
    },
    remove: (slot: string) => {
      files.delete(slot);
      return Promise.resolve();
    },
    listPrefix: (prefix: string) => Promise.resolve(Array.from(files.keys()).filter((k) => k.startsWith(prefix))),
  };
}

function makeRelayHttpWithBlobs(mailbox: Mailbox): {
  http: RelayHttpClient;
  objects: Map<string, Uint8Array>;
} {
  const objects = new Map<string, Uint8Array>();
  const http: RelayHttpClient = {
    post: (url, body) => mailbox.http.post(url, body),
    putBytes: async (url, bytes) => {
      const parsed = new URL(url);
      const key = `${parsed.searchParams.get('o')}:${parsed.searchParams.get('n')}`;
      objects.set(key, bytes.slice());
      return 200;
    },
    getBytes: async (url) => {
      const parsed = new URL(url);
      const key = `${parsed.searchParams.get('o')}:${parsed.searchParams.get('n')}`;
      return objects.get(key) ?? new Uint8Array(0);
    },
  };
  return { http, objects };
}

/** Replicates Web A's selectForwardedSender + Message.tsx renderSenderName title logic. */
function renderDesktopForwardLine(
  msg: ApiMessage,
  knownPeers: { users: Record<string, ApiUser>; chats: Record<string, ApiChat> },
): string | undefined {
  const fwd = msg.forwardInfo;
  if (!fwd) return undefined;

  let originSender: ApiPeer | undefined;
  if (fwd.isChannelPost && fwd.fromChatId) {
    originSender = knownPeers.chats[fwd.fromChatId];
  } else if (fwd.hiddenUserName) {
    originSender = undefined;
  } else if (fwd.fromId) {
    originSender = knownPeers.users[fwd.fromId] || knownPeers.chats[fwd.fromId];
  } else if (fwd.savedFromPeerId) {
    originSender = knownPeers.users[fwd.savedFromPeerId] || knownPeers.chats[fwd.savedFromPeerId];
  }

  if (originSender) {
    if ('title' in originSender) return originSender.title;
    const full = `${originSender.firstName || ''} ${originSender.lastName || ''}`.trim();
    return full || (originSender.phoneNumber ? `+${originSender.phoneNumber}` : undefined);
  }
  return fwd.hiddenUserName;
}

/** Replicates Android SpiderExtras.header(Forward) display title logic. */
function renderAndroidForwardLine(
  fwd: SpiderForward,
  knownPeers: { users: Record<string, string>; chats: Record<string, string> },
): string | undefined {
  if (fwd.fromId === 0n && !fwd.fromName) return undefined;
  if (fwd.fromId > 0n && knownPeers.users[fwd.fromId.toString()]) {
    return knownPeers.users[fwd.fromId.toString()];
  }
  if (fwd.fromId < 0n && knownPeers.chats[fwd.fromId.toString()]) {
    return knownPeers.chats[fwd.fromId.toString()];
  }
  return fwd.fromName || 'Автор скрыт';
}

interface CapturedSend {
  chatId: string;
  text?: string;
  groupedId?: string;
  shouldGroupMessages?: boolean;
  attachment?: { blobUrl: string; filename: string };
}

describe('Forwarded message author, privacy, media types, backup channel, and parity', () => {
  const ALICE = 960_001n;
  const BOB = 960_002n;
  const CAROL = 960_003n;
  const PRIVATE_USER = 960_004n;
  const UNKNOWN_PRIVACY_USER = 960_005n;
  const CHANNEL_DIALOG = -960_100n;
  const SUPERGROUP_DIALOG = -960_200n;
  const BASIC_GROUP_DIALOG = -960_300n;

  const aliceUser: ApiUser = {
    id: ALICE.toString(),
    isMin: false,
    isSelf: true,
    type: 'userTypeRegular',
    firstName: 'Алиса',
    lastName: 'Смирнова',
    phoneNumber: '',
  };
  const bobUser: ApiUser = {
    id: BOB.toString(),
    isMin: false,
    type: 'userTypeRegular',
    firstName: 'Борис',
    lastName: 'Орлов',
    phoneNumber: '',
  };
  const carolUser: ApiUser = {
    id: CAROL.toString(),
    isMin: false,
    type: 'userTypeRegular',
    firstName: 'Карина',
    lastName: 'Волкова',
    phoneNumber: '',
    accessHash: '333',
  };
  const privateUser: ApiUser = {
    id: PRIVATE_USER.toString(),
    isMin: false,
    type: 'userTypeRegular',
    firstName: 'Дмитрий',
    lastName: 'Закрытый',
    phoneNumber: '',
    accessHash: '444',
  };
  const unknownPrivacyUser: ApiUser = {
    id: UNKNOWN_PRIVACY_USER.toString(),
    isMin: false,
    type: 'userTypeRegular',
    firstName: 'Олег',
    lastName: 'Соколов',
    phoneNumber: '',
    accessHash: '555',
  };

  const aliceChat: ApiChat = {
    id: ALICE.toString(),
    accessHash: '111',
    title: 'Алиса Смирнова',
    type: 'chatTypePrivate',
  } as ApiChat;
  const bobChat: ApiChat = {
    id: BOB.toString(),
    accessHash: '222',
    title: 'Борис Орлов',
    type: 'chatTypePrivate',
  } as ApiChat;
  const carolChat: ApiChat = {
    id: CAROL.toString(),
    accessHash: '333',
    title: 'Карина Волкова',
    type: 'chatTypePrivate',
  } as ApiChat;
  const privateUserChat: ApiChat = {
    id: PRIVATE_USER.toString(),
    accessHash: '444',
    title: 'Дмитрий Закрытый',
    type: 'chatTypePrivate',
  } as ApiChat;
  const unknownPrivacyChat: ApiChat = {
    id: UNKNOWN_PRIVACY_USER.toString(),
    accessHash: '555',
    title: 'Олег Соколов',
    type: 'chatTypePrivate',
  } as ApiChat;
  const channelChat: ApiChat = {
    id: spiderDialogIdToWebChatId(CHANNEL_DIALOG, true),
    accessHash: '666',
    title: 'Новости дня',
    type: 'chatTypeChannel',
  } as ApiChat;
  const supergroupChat: ApiChat = {
    id: spiderDialogIdToWebChatId(SUPERGROUP_DIALOG, true),
    accessHash: '777',
    title: 'Рабочая группа',
    type: 'chatTypeSuperGroup',
  } as ApiChat;
  const basicGroupChat: ApiChat = {
    id: BASIC_GROUP_DIALOG.toString(),
    title: 'Домашний чат',
    type: 'chatTypeBasicGroup',
  } as ApiChat;

  let mailbox: Mailbox;
  let relayObjects: Map<string, Uint8Array>;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let aliceSent: CapturedSend[];
  let bobRelayMessages: ApiMessage[];
  let rawMediaByUrl: Map<string, Uint8Array>;
  let fetchFullUserHandler: (id: string) => Promise<{ user?: ApiUser; fullInfo?: ApiUserFullInfo } | undefined>;

  async function extractWireForward(wire: string, expectedMedia = false): Promise<{
    extras: SpiderExtras;
    text?: string;
    caption?: string;
    isMedia: boolean;
  }> {
    const key = alice.keyStore.currentForSending(ALICE, BOB)!;
    const wChat = wireChatId(ALICE, BOB);
    const env = parseEnvelope(wire)!;
    expect(env).toBeDefined();
    const opened = openEnvelopeAny(env, key.aeadKey, CONTEXT_MESSAGE, wChat, ALICE);
    expect(opened.media).toBe(expectedMedia);
    if (opened.media) {
      const desc = unpackMediaDescriptor(opened.body)!;
      return { extras: desc.extras, caption: desc.caption, isMedia: true };
    }
    const body = unpackBody(opened.body);
    return { extras: body.extras, text: body.text, isMedia: false };
  }

  async function deliverWireToBob(
    wire: string,
    id: number,
    attachment?: { blobUrl: string },
    groupedId?: string,
  ): Promise<ApiMessage> {
    let docId: string | undefined;
    let cipherLen = 0;
    if (attachment) {
      const cipherBytes = new Uint8Array(await (await fetch(attachment.blobUrl)).arrayBuffer());
      cipherLen = cipherBytes.length;
      docId = `99${id}`;
      rawMediaByUrl.set(`document${docId}`, cipherBytes);
    }
    const msg: ApiMessage = {
      id,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      groupedId,
      content: {
        text: { text: wire },
        ...(docId ? {
          document: {
            mediaType: 'document',
            id: docId,
            fileName: 'spidergram',
            size: cipherLen,
            mimeType: 'application/octet-stream',
          },
        } : {}),
      },
    };
    await bob.decryptApiMessageAsync(msg);
    return msg;
  }

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    const relayWithBlobs = makeRelayHttpWithBlobs(mailbox);
    relayObjects = relayWithBlobs.objects;
    aliceSent = [];
    bobRelayMessages = [];
    rawMediaByUrl = new Map();
    fetchFullUserHandler = async () => undefined;

    const makeRt = async (uid: bigint, user: ApiUser, onSend?: (s: CapturedSend) => void, onRelayMsg?: (m: ApiMessage) => void) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeMemoryStore(),
        archiveBackend: new MemoryWalArchiveBackend(),
        relayHttpClient: relayWithBlobs.http,
      });
      rt.registerUpdateEmitter((u) => {
        if (onRelayMsg && u['@type'] === 'newMessage' && u.message) {
          onRelayMsg(u.message as ApiMessage);
        }
      });
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as {
            chat?: ApiChat;
            text?: string;
            groupedId?: string;
            shouldGroupMessages?: boolean;
            attachment?: { blobUrl: string; filename: string };
          };
          if (onSend && p?.chat) {
            onSend({
              chatId: p.chat.id,
              text: p.text,
              groupedId: p.groupedId,
              shouldGroupMessages: p.shouldGroupMessages,
              attachment: p.attachment,
            });
          }
          return { id: 500 + aliceSent.length };
        }
        if (fn === 'downloadMedia') {
          const p = args[0] as { url?: string };
          const bytes = p?.url ? rawMediaByUrl.get(p.url) : undefined;
          if (!bytes) return undefined;
          return {
            dataBlob: new Blob([bytes.slice().buffer], { type: 'application/octet-stream' }),
            mimeType: 'application/octet-stream',
          };
        }
        if (fn === 'fetchFullUser') {
          const p = args[0] as { id?: string };
          if (p?.id) return fetchFullUserHandler(p.id);
        }
        return undefined;
      }) as never);

      rt.onWorkerUpdate({
        '@type': 'updateCurrentUser',
        currentUser: user,
        currentUserFullInfo: { commonChatsCount: 0 },
      });
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      await rt.auto.ensureIdentity(uid);
      rt.v2.noteServerTime(now());
      return rt;
    };

    alice = await makeRt(ALICE, aliceUser, (s) => aliceSent.push(s));
    bob = await makeRt(BOB, bobUser, undefined, (m) => bobRelayMessages.push(m));

    // Pin peer Ed25519 device identities (as in real ANNOUNCE exchange), then install shared v1 key
    const aliceIdentity = await alice.auto.ensureIdentity(ALICE);
    const bobIdentity = await bob.auto.ensureIdentity(BOB);
    const wChat = wireChatId(ALICE, BOB);
    await bob.auto.onControlMessage(BOB, ALICE, ALICE, createAnnounce(aliceIdentity, wChat, BigInt(now())), BigInt(now()));
    await alice.auto.onControlMessage(ALICE, BOB, BOB, createAnnounce(bobIdentity, wChat, BigInt(now())), BigInt(now()));
    const sharedKey = await alice.keyStore.generate(ALICE, BOB);
    await bob.keyStore.importKey(BOB, ALICE, exportSpiderKey(sharedKey));
    aliceSent.length = 0;
    alice.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
    bob.onWorkerUpdate({ '@type': 'updateChat', id: aliceChat.id, chat: aliceChat });
    // Alice knows the peers she forwards from; Bob intentionally does NOT know them initially
    alice.onWorkerUpdate({
      '@type': 'updateEntities',
      users: {
        [carolUser.id]: carolUser,
        [privateUser.id]: privateUser,
        [unknownPrivacyUser.id]: unknownPrivacyUser,
      },
      chats: {
        [channelChat.id]: channelChat,
        [supergroupChat.id]: supergroupChat,
        [basicGroupChat.id]: basicGroupChat,
      },
    });
    // Mark Carol as known-open and privateUser as known-private on Alice
    alice.onWorkerUpdate({
      '@type': 'updateUser',
      id: carolUser.id,
      user: carolUser,
      fullInfo: { commonChatsCount: 2 },
    });
    alice.onWorkerUpdate({
      '@type': 'updateUser',
      id: privateUser.id,
      user: privateUser,
      fullInfo: { commonChatsCount: 1, privateForwardName: 'Дима (скрытая ссылка)' },
    });
  });

  afterEach(async () => {
    alice.relay.stop();
    bob.relay.stop();
    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('includes author name when forwarding from a person, channel, group, hidden author, self, and already-forwarded message', async () => {
    // 1. Open person (Carol) from DM -> carries both fromId and fromName
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: carolChat,
      toChat: bobChat,
      messages: [{
        id: 10,
        chatId: carolChat.id,
        isOutgoing: false,
        date: 1700000100,
        content: { text: { text: 'Привет от Карины' } },
      } as ApiMessage],
    }] as never);
    expect(aliceSent).toHaveLength(1);
    const carolWire = aliceSent[0].text!;
    const carolDec = await extractWireForward(carolWire);
    expect(carolDec.extras.forward?.fromId).toBe(CAROL);
    expect(carolDec.extras.forward?.fromName).toBe('Карина Волкова');

    // Bob does not know Carol -> still sees her name instead of empty or missing message
    const bobCarolUnknown = await deliverWireToBob(carolWire, 101);
    expect(bobCarolUnknown.content.text?.text).toBe('Привет от Карины');
    expect(renderDesktopForwardLine(bobCarolUnknown, { users: {}, chats: {} })).toBe('Карина Волкова');

    // 2. Channel post (senderId undefined, chatTypeChannel) -> -channelId, channelPost, and channel title
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: channelChat,
      toChat: bobChat,
      messages: [{
        id: 42,
        chatId: channelChat.id,
        isOutgoing: false,
        date: 1700000200,
        content: { text: { text: 'Пост из канала' } },
      } as ApiMessage],
    }] as never);
    const chanDec = await extractWireForward(aliceSent[0].text!);
    expect(chanDec.extras.forward?.fromId).toBe(CHANNEL_DIALOG);
    expect(chanDec.extras.forward?.fromName).toBe('Новости дня');
    expect(chanDec.extras.forward?.channelPost).toBe(42);

    // Bob does not know the channel -> shows channel title
    const bobChanUnknown = await deliverWireToBob(aliceSent[0].text!, 102);
    expect(renderDesktopForwardLine(bobChanUnknown, { users: {}, chats: {} })).toBe('Новости дня');

    // Once Bob knows the channel -> links to Web A channel ID (-100...) and renders title
    bob.onWorkerUpdate({ '@type': 'updateChat', id: channelChat.id, chat: channelChat });
    const bobChanKnown = await deliverWireToBob(aliceSent[0].text!, 103);
    expect(bobChanKnown.forwardInfo?.fromId).toBe(channelChat.id);
    expect(bobChanKnown.forwardInfo?.fromChatId).toBe(channelChat.id);
    expect(bobChanKnown.forwardInfo?.isChannelPost).toBe(true);
    expect(bobChanKnown.forwardInfo?.channelPostId).toBe(42);
    expect(bobChanKnown.forwardInfo?.hiddenUserName).toBeUndefined();
    expect(renderDesktopForwardLine(bobChanKnown, { users: {}, chats: { [channelChat.id]: channelChat } })).toBe('Новости дня');

    // 3. Anonymous group post (supergroup & basic group) -> negative dialogId and group title
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: supergroupChat,
      toChat: bobChat,
      messages: [{
        id: 50,
        chatId: supergroupChat.id,
        senderId: supergroupChat.id,
        isOutgoing: false,
        date: 1700000300,
        content: { text: { text: 'От имени супергруппы' } },
      } as ApiMessage],
    }] as never);
    const sgDec = await extractWireForward(aliceSent[0].text!);
    expect(sgDec.extras.forward?.fromId).toBe(SUPERGROUP_DIALOG);
    expect(sgDec.extras.forward?.fromName).toBe('Рабочая группа');
    expect(sgDec.extras.forward?.channelPost).toBe(0);

    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: basicGroupChat,
      toChat: bobChat,
      messages: [{
        id: 51,
        chatId: basicGroupChat.id,
        isOutgoing: false,
        date: 1700000301,
        content: { text: { text: 'От имени обычной группы' } },
      } as ApiMessage],
    }] as never);
    const bgDec = await extractWireForward(aliceSent[0].text!);
    expect(bgDec.extras.forward?.fromId).toBe(BASIC_GROUP_DIALOG);
    expect(bgDec.extras.forward?.fromName).toBe('Домашний чат');

    // 4. Third-party hidden author -> keeps hidden name and NEVER substitutes the chat peer's ID
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: carolChat,
      toChat: bobChat,
      messages: [{
        id: 60,
        chatId: carolChat.id,
        isOutgoing: false,
        date: 1700000400,
        forwardInfo: {
          date: 1700000350,
          isChannelPost: false,
          hiddenUserName: 'Тайный Автор',
        },
        content: { text: { text: 'Чужое скрытое сообщение' } },
      } as ApiMessage],
    }] as never);
    const hiddenDec = await extractWireForward(aliceSent[0].text!);
    expect(hiddenDec.extras.forward?.fromId).toBe(0n);
    expect(hiddenDec.extras.forward?.fromName).toBe('Тайный Автор');
    const bobHidden = await deliverWireToBob(aliceSent[0].text!, 104);
    expect(bobHidden.forwardInfo?.fromId).toBeUndefined();
    expect(bobHidden.forwardInfo?.hiddenUserName).toBe('Тайный Автор');

    // 5. Own message (from DM and from Saved Messages) -> carries own ID and own name
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: carolChat,
      toChat: bobChat,
      messages: [{
        id: 70,
        chatId: carolChat.id,
        isOutgoing: true,
        date: 1700000500,
        content: { text: { text: 'Моё собственное сообщение' } },
      } as ApiMessage],
    }] as never);
    const selfDec = await extractWireForward(aliceSent[0].text!);
    expect(selfDec.extras.forward?.fromId).toBe(ALICE);
    expect(selfDec.extras.forward?.fromName).toBe('Алиса Смирнова');

    // 6. Already-forwarded message from an open person and from a channel -> preserves original author & name
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: supergroupChat,
      toChat: bobChat,
      messages: [
        {
          id: 80,
          chatId: supergroupChat.id,
          senderId: UNKNOWN_PRIVACY_USER.toString(),
          isOutgoing: false,
          date: 1700000600,
          forwardInfo: {
            date: 1700000550,
            isChannelPost: false,
            fromId: CAROL.toString(),
            fromChatId: CAROL.toString(),
            fromMessageId: 999, // Saved message id must NOT be mistaken for a channel post!
          },
          content: { text: { text: 'Уже пересланное от Карины' } },
        } as ApiMessage,
        {
          id: 81,
          chatId: supergroupChat.id,
          senderId: CAROL.toString(),
          isOutgoing: false,
          date: 1700000605,
          forwardInfo: {
            date: 1700000560,
            isChannelPost: true,
            channelPostId: 77,
            fromId: channelChat.id,
            fromChatId: channelChat.id,
            postAuthorTitle: 'Редакция',
          },
          content: { text: { text: 'Уже пересланное из канала' } },
        } as ApiMessage,
      ],
    }] as never);
    const reFwdUser = await extractWireForward(aliceSent[0].text!);
    expect(reFwdUser.extras.forward?.fromId).toBe(CAROL);
    expect(reFwdUser.extras.forward?.fromName).toBe('Карина Волкова');
    expect(reFwdUser.extras.forward?.channelPost).toBe(0);
    expect(reFwdUser.extras.forward?.date).toBe(1700000550);

    const reFwdChan = await extractWireForward(aliceSent[1].text!);
    expect(reFwdChan.extras.forward?.fromId).toBe(CHANNEL_DIALOG);
    expect(reFwdChan.extras.forward?.fromName).toBe('Новости дня');
    expect(reFwdChan.extras.forward?.channelPost).toBe(77);
    expect(reFwdChan.extras.forward?.postAuthor).toBe('Редакция');

    // 7. noAuthors hides both ID and name
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: carolChat,
      toChat: bobChat,
      noAuthors: true,
      messages: [{
        id: 82,
        chatId: carolChat.id,
        isOutgoing: false,
        date: 1700000610,
        content: { text: { text: 'Без автора' } },
      } as ApiMessage],
    }] as never);
    const noAuthorDec = await extractWireForward(aliceSent[0].text!);
    expect(noAuthorDec.extras.forward?.fromId).toBe(0n);
    expect(noAuthorDec.extras.forward?.fromName).toBe('');
    const bobNoAuthor = await deliverWireToBob(aliceSent[0].text!, 105);
    expect(bobNoAuthor.forwardInfo).toBeUndefined();
  });

  it('omits user ID when forward link is restricted or privacy status is unknown, and resolves via fetchFullUser when online', async () => {
    // 1. Known privateForwardName from cached UserFullInfo -> name only, NO user ID
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: privateUserChat,
      toChat: bobChat,
      messages: [{
        id: 201,
        chatId: privateUserChat.id,
        isOutgoing: false,
        date: 1700001000,
        content: { text: { text: 'От автора с закрытой ссылкой' } },
      } as ApiMessage],
    }] as never);
    const privDec = await extractWireForward(aliceSent[0].text!);
    expect(privDec.extras.forward?.fromId).toBe(0n);
    expect(privDec.extras.forward?.fromName).toBe('Дима (скрытая ссылка)');
    const bobPriv = await deliverWireToBob(aliceSent[0].text!, 210);
    expect(bobPriv.forwardInfo?.fromId).toBeUndefined();
    expect(bobPriv.forwardInfo?.hiddenUserName).toBe('Дима (скрытая ссылка)');

    // 2. Unknown fullInfo & fetchFullUser returns nothing -> MUST omit user ID and still send display name!
    aliceSent.length = 0;
    // Partial updateUserFullInfo (without commonChatsCount) must NOT mark user as open!
    alice.onWorkerUpdate({
      '@type': 'updateUserFullInfo',
      id: unknownPrivacyUser.id,
      fullInfo: { isBlocked: false },
    });
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: unknownPrivacyChat,
      toChat: bobChat,
      messages: [{
        id: 202,
        chatId: unknownPrivacyChat.id,
        isOutgoing: false,
        date: 1700001001,
        content: { text: { text: 'Неизвестный статус ссылки' } },
      } as ApiMessage],
    }] as never);
    const unknownDec = await extractWireForward(aliceSent[0].text!);
    expect(unknownDec.extras.forward?.fromId).toBe(0n);
    expect(unknownDec.extras.forward?.fromName).toBe('Олег Соколов');

    // 3. privateForwardName passed via ForwardMessagesParams overrides even when fullInfo cache was absent
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: unknownPrivacyChat,
      toChat: bobChat,
      privateForwardName: 'Олег (из параметров)',
      messages: [{
        id: 203,
        chatId: unknownPrivacyChat.id,
        isOutgoing: false,
        date: 1700001002,
        content: { text: { text: 'Через параметр' } },
      } as ApiMessage],
    }] as never);
    const paramDec = await extractWireForward(aliceSent[0].text!);
    expect(paramDec.extras.forward?.fromId).toBe(0n);
    expect(paramDec.extras.forward?.fromName).toBe('Олег (из параметров)');

    // 4. Online fetchFullUser discovers a restricted forward link for a group member -> omits ID
    aliceSent.length = 0;
    const fetchedUser: ApiUser = {
      id: '960006',
      isMin: false,
      type: 'userTypeRegular',
      firstName: 'Мария',
      lastName: 'Тайная',
      phoneNumber: '',
      accessHash: '666',
    };
    alice.onWorkerUpdate({ '@type': 'updateUser', id: fetchedUser.id, user: fetchedUser });
    fetchFullUserHandler = async (id) => (
      id === fetchedUser.id
        ? { user: fetchedUser, fullInfo: { commonChatsCount: 1, privateForwardName: 'Мария (закрыто)' } }
        : undefined
    );
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: supergroupChat,
      toChat: bobChat,
      messages: [{
        id: 204,
        chatId: supergroupChat.id,
        senderId: fetchedUser.id,
        isOutgoing: false,
        date: 1700001003,
        content: { text: { text: 'Сообщение из группы от Марии' } },
      } as ApiMessage],
    }] as never);
    const mariaDec = await extractWireForward(aliceSent[0].text!);
    expect(mariaDec.extras.forward?.fromId).toBe(0n);
    expect(mariaDec.extras.forward?.fromName).toBe('Мария (закрыто)');

    // 5. Online fetchFullUser confirms an open forward link for a group member -> includes ID and name
    aliceSent.length = 0;
    const openGroupMember: ApiUser = {
      id: '960007',
      isMin: false,
      type: 'userTypeRegular',
      firstName: 'Павел',
      lastName: 'Открытый',
      phoneNumber: '',
      accessHash: '777',
    };
    alice.onWorkerUpdate({ '@type': 'updateUser', id: openGroupMember.id, user: openGroupMember });
    fetchFullUserHandler = async (id) => (
      id === openGroupMember.id
        ? { user: openGroupMember, fullInfo: { commonChatsCount: 3 } }
        : undefined
    );
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: supergroupChat,
      toChat: bobChat,
      messages: [{
        id: 205,
        chatId: supergroupChat.id,
        senderId: openGroupMember.id,
        isOutgoing: false,
        date: 1700001004,
        content: { text: { text: 'Сообщение из группы от Павла' } },
      } as ApiMessage],
    }] as never);
    const pavelDec = await extractWireForward(aliceSent[0].text!);
    expect(pavelDec.extras.forward?.fromId).toBe(960007n);
    expect(pavelDec.extras.forward?.fromName).toBe('Павел Открытый');

    // 6. Cold-start peerLookup fallback (e.g. restored from IndexedDB cache before worker updates)
    aliceSent.length = 0;
    const cachedUser: ApiUser = {
      id: '960008',
      isMin: false,
      type: 'userTypeRegular',
      firstName: 'Елена',
      lastName: 'Кэш',
      phoneNumber: '',
    };
    const cachedChat: ApiChat = {
      id: cachedUser.id,
      title: 'Елена Кэш',
      type: 'chatTypePrivate',
    } as ApiChat;
    alice.registerPeerLookup({
      getUser: (id) => (id === cachedUser.id ? cachedUser : undefined),
      getUserFullInfo: (id) => (id === cachedUser.id ? { commonChatsCount: 1, privateForwardName: 'Лена (кэш)' } : undefined),
      getChat: (id) => (id === cachedChat.id ? cachedChat : undefined),
    });
    try {
      await alice.beforeCallApi('forwardMessages', [{
        fromChat: cachedChat,
        toChat: bobChat,
        messages: [{
          id: 206,
          chatId: cachedChat.id,
          isOutgoing: false,
          date: 1700001005,
          content: { text: { text: 'Из кэша при старте' } },
        } as ApiMessage],
      }] as never);
      const cachedDec = await extractWireForward(aliceSent[0].text!);
      expect(cachedDec.extras.forward?.fromId).toBe(0n);
      expect(cachedDec.extras.forward?.fromName).toBe('Лена (кэш)');
    } finally {
      alice.registerPeerLookup(undefined);
    }
  });

  it('shows "Автор скрыт" and never drops messages when incoming forward has no name and unknown peer', async () => {
    const key = alice.keyStore.currentForSending(ALICE, BOB)!;
    const wChat = wireChatId(ALICE, BOB);

    // 1. Unknown user ID with empty fromName (as sent by older builds)
    const userNoNameBody = packBody('Старое пересланное без имени', [], undefined, {
      forward: {
        fromId: 888_777n,
        fromName: '',
        date: 1700002000,
        channelPost: 0,
        postAuthor: '',
        target: wChat,
        savedPeer: 0n,
        savedId: 0,
      },
    });
    const wireUser = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, ALICE, userNoNameBody, false, false);
    const bobMsgUser = await deliverWireToBob(wireUser, 301);
    expect(bobMsgUser.content.text?.text).toBe('Старое пересланное без имени');
    expect(bobMsgUser.forwardInfo?.hiddenUserName).toBe('Автор скрыт');
    expect(bobMsgUser.forwardInfo?.fromChatId).toBeUndefined();
    expect(renderDesktopForwardLine(bobMsgUser, { users: {}, chats: {} })).toBe('Автор скрыт');

    // 2. Unknown channel ID with empty fromName
    const chanNoNameBody = packBody('Пост канала без названия', [], undefined, {
      forward: {
        fromId: -777_888n,
        fromName: '',
        date: 1700002005,
        channelPost: 19,
        postAuthor: '',
        target: wChat,
        savedPeer: 0n,
        savedId: 0,
      },
    });
    const wireChan = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, ALICE, chanNoNameBody, false, false);
    const bobMsgChan = await deliverWireToBob(wireChan, 302);
    expect(bobMsgChan.content.text?.text).toBe('Пост канала без названия');
    expect(bobMsgChan.forwardInfo?.hiddenUserName).toBe('Автор скрыт');
    expect(bobMsgChan.forwardInfo?.fromChatId).toBeUndefined();
    expect(renderDesktopForwardLine(bobMsgChan, { users: {}, chats: {} })).toBe('Автор скрыт');
  });

  it('preserves author and privacy for text, file, album, and sticker over both Telegram and backup channel', async () => {
    const fileBytes = new TextEncoder().encode('Содержимое документа');
    const photo1Bytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4]);
    const photo2Bytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 5, 6, 7, 8]);
    const webpStickerBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x10, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]);

    rawMediaByUrl.set('document701', fileBytes);
    rawMediaByUrl.set('photo702', photo1Bytes);
    rawMediaByUrl.set('photo703', photo2Bytes);
    rawMediaByUrl.set('sticker704', webpStickerBytes);

    const sampleMessages = (fromChat: ApiChat): ApiMessage[] => [
      {
        id: 700,
        chatId: fromChat.id,
        isOutgoing: false,
        date: 1700003000,
        content: { text: { text: 'Текст для пересылки' } },
      } as ApiMessage,
      {
        id: 701,
        chatId: fromChat.id,
        isOutgoing: false,
        date: 1700003001,
        content: {
          document: {
            mediaType: 'document',
            id: '701',
            fileName: 'notes.txt',
            size: fileBytes.length,
            mimeType: 'text/plain',
          },
          text: { text: 'Подпись файла' },
        },
      } as ApiMessage,
      {
        id: 702,
        chatId: fromChat.id,
        isOutgoing: false,
        date: 1700003002,
        groupedId: '555001',
        isInAlbum: true,
        content: {
          photo: {
            mediaType: 'photo',
            id: '702',
            sizes: [{ type: 'y', width: 640, height: 480 }],
          },
          text: { text: 'Альбом фото 1' },
        },
      } as ApiMessage,
      {
        id: 703,
        chatId: fromChat.id,
        isOutgoing: false,
        date: 1700003002,
        groupedId: '555001',
        isInAlbum: true,
        content: {
          photo: {
            mediaType: 'photo',
            id: '703',
            sizes: [{ type: 'y', width: 800, height: 600 }],
          },
        },
      } as ApiMessage,
      {
        id: 704,
        chatId: fromChat.id,
        isOutgoing: false,
        date: 1700003003,
        content: {
          sticker: {
            mediaType: 'sticker',
            id: '704',
            stickerSetInfo: { isMissing: true },
            emoji: '😀',
            isLottie: false,
            isVideo: false,
            width: 512,
            height: 512,
          },
        },
      } as ApiMessage,
    ];

    // --- Part A: over Telegram (online) ---
    aliceSent.length = 0;
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: carolChat,
      toChat: bobChat,
      messages: sampleMessages(carolChat),
    }] as never);

    expect(aliceSent).toHaveLength(5);
    const [tgText, tgFile, tgAlb1, tgAlb2, tgSticker] = aliceSent;
    expect(looksEncrypted(tgText.text!)).toBe(true);
    expect(tgAlb1.groupedId).toBeDefined();
    expect(tgAlb2.groupedId).toBe(tgAlb1.groupedId);

    const bobTgText = await deliverWireToBob(tgText.text!, 401);
    const bobTgFile = await deliverWireToBob(tgFile.text!, 402, tgFile.attachment);
    const bobTgAlb1 = await deliverWireToBob(tgAlb1.text!, 403, tgAlb1.attachment, tgAlb1.groupedId);
    const bobTgAlb2 = await deliverWireToBob(tgAlb2.text!, 404, tgAlb2.attachment, tgAlb2.groupedId);
    const bobTgSticker = await deliverWireToBob(tgSticker.text!, 405, tgSticker.attachment);

    for (const m of [bobTgText, bobTgFile, bobTgAlb1, bobTgAlb2, bobTgSticker]) {
      expect(renderDesktopForwardLine(m, { users: {}, chats: {} })).toBe('Карина Волкова');
    }
    expect(bobTgFile.content.document?.fileName).toBe('notes.txt');
    expect(bobTgAlb1.content.photo).toBeDefined();
    expect(bobTgAlb2.content.photo).toBeDefined();
    expect(bobTgAlb1.groupedId).toBe(bobTgAlb2.groupedId);
    expect(bobTgSticker.content.sticker?.emoji).toBe('😀');

    // --- Part B: over Backup Channel (Telegram offline!) ---
    alice.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    aliceSent.length = 0;
    bobRelayMessages.length = 0;
    mailbox.boxes.clear();
    relayObjects.clear();

    // Forward from privateUserChat while Telegram is down: all 5 items must go via backup channel,
    // carry restricted author name without ID, keep album groupId and sticker format!
    await alice.beforeCallApi('forwardMessages', [{
      fromChat: privateUserChat,
      toChat: bobChat,
      messages: sampleMessages(privateUserChat),
    }] as never);

    // Offline forward MUST NOT call Telegram sendMessage!
    expect(aliceSent).toHaveLength(0);
    // 4 media items (file + 2 album photos + sticker) must be uploaded to relay object storage
    expect(relayObjects.size).toBe(4);

    // Bob polls the backup channel and receives all 5 forwarded messages
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bobRelayMessages).toHaveLength(5);

    const rText = bobRelayMessages.find((m) => m.content.text?.text === 'Текст для пересылки');
    const rFile = bobRelayMessages.find((m) => m.content.document?.fileName === 'notes.txt');
    const rPhotos = bobRelayMessages.filter((m) => Boolean(m.content.photo));
    const rSticker = bobRelayMessages.find((m) => m.content.sticker?.emoji === '😀');

    expect(rText).toBeDefined();
    expect(rFile).toBeDefined();
    expect(rPhotos).toHaveLength(2);
    expect(rSticker).toBeDefined();

    // Album items must share one non-empty groupedId restored from extras.groupId!
    expect(rPhotos[0].groupedId).toBeDefined();
    expect(rPhotos[1].groupedId).toBe(rPhotos[0].groupedId);
    expect(rPhotos[0].isInAlbum).toBe(true);
    expect(rPhotos[1].isInAlbum).toBe(true);

    // Every single item must carry the restricted author's name with NO user ID!
    for (const m of [rText!, rFile!, rPhotos[0], rPhotos[1], rSticker!]) {
      expect(m.forwardInfo?.fromId).toBeUndefined();
      expect(m.forwardInfo?.hiddenUserName).toBe('Дима (скрытая ссылка)');
      expect(renderDesktopForwardLine(m, { users: {}, chats: {} })).toBe('Дима (скрытая ссылка)');
    }

    // Verify forwarded document downloaded via backup channel decrypts to exact original bytes
    const dlRelayFile = await bob.beforeCallApi('downloadMedia', [{
      url: `document${rFile!.content.document!.id}`,
      mediaFormat: 2,
    }] as never);
    expect(dlRelayFile.handled).toBe(true);
    const dlResp = (dlRelayFile as { handled: true; response?: { dataBlob?: string | Blob } }).response;
    expect(dlResp?.dataBlob).toBeDefined();
    const decryptedRelayText = dlResp!.dataBlob instanceof Blob
      ? await dlResp!.dataBlob.text()
      : await (await fetch(dlResp!.dataBlob!)).text();
    expect(decryptedRelayText).toBe('Содержимое документа');
  });

  it('produces identical "Forwarded from" lines for Android -> Desktop and Desktop -> Android in every scenario', async () => {
    const key = alice.keyStore.currentForSending(ALICE, BOB)!;
    const wChat = wireChatId(ALICE, BOB);

    // Register Carol and channel on a third peer check table representing Android/Desktop views
    const knownUsersDesktop: Record<string, ApiUser> = { [carolUser.id]: carolUser };
    const knownChatsDesktop: Record<string, ApiChat> = {
      [channelChat.id]: channelChat,
      [supergroupChat.id]: supergroupChat,
    };
    const knownUsersAndroid: Record<string, string> = { [carolUser.id]: 'Карина Волкова' };
    const knownChatsAndroid: Record<string, string> = {
      [CHANNEL_DIALOG.toString()]: 'Новости дня',
      [SUPERGROUP_DIALOG.toString()]: 'Рабочая группа',
    };

    // --- Direction 1: Android -> Desktop (simulated real Android SpiderExtras.Forward payloads) ---
    const androidPayloads: Array<{
      label: string;
      fwd: SpiderForward;
      bobKnows: boolean;
      expected: string;
    }> = [
      {
        label: 'open person (receiver knows)',
        fwd: { fromId: CAROL, fromName: 'Карина Волкова', date: 1700004001, channelPost: 0, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: true,
        expected: 'Карина Волкова',
      },
      {
        label: 'open person (receiver does not know)',
        fwd: { fromId: 960_991n, fromName: 'Незнакомец Антон', date: 1700004002, channelPost: 0, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: false,
        expected: 'Незнакомец Антон',
      },
      {
        label: 'restricted link (fromId=0)',
        fwd: { fromId: 0n, fromName: 'Дима (скрытая ссылка)', date: 1700004003, channelPost: 0, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: false,
        expected: 'Дима (скрытая ссылка)',
      },
      {
        label: 'channel post (receiver knows)',
        fwd: { fromId: CHANNEL_DIALOG, fromName: 'Новости дня', date: 1700004004, channelPost: 12, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: true,
        expected: 'Новости дня',
      },
      {
        label: 'channel post (receiver does not know)',
        fwd: { fromId: -960_992n, fromName: 'Чужой Канал', date: 1700004005, channelPost: 13, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: false,
        expected: 'Чужой Канал',
      },
      {
        label: 'supergroup (receiver knows)',
        fwd: { fromId: SUPERGROUP_DIALOG, fromName: 'Рабочая группа', date: 1700004006, channelPost: 0, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: true,
        expected: 'Рабочая группа',
      },
      {
        label: 'no name at all (unknown author)',
        fwd: { fromId: 960_993n, fromName: '', date: 1700004007, channelPost: 0, postAuthor: '', target: wChat, savedPeer: 0n, savedId: 0 },
        bobKnows: false,
        expected: 'Автор скрыт',
      },
    ];

    bob.onWorkerUpdate({
      '@type': 'updateEntities',
      users: knownUsersDesktop,
      chats: knownChatsDesktop,
    });

    let msgId = 800;
    for (const tc of androidPayloads) {
      const body = packBody(`Android -> Desktop: ${tc.label}`, [], undefined, { forward: tc.fwd });
      const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, ALICE, body, false, false);
      const bobMsg = await deliverWireToBob(wire, msgId++);
      const desktopLine = renderDesktopForwardLine(bobMsg, {
        users: tc.bobKnows ? knownUsersDesktop : {},
        chats: tc.bobKnows ? knownChatsDesktop : {},
      });
      const androidLine = renderAndroidForwardLine(tc.fwd, {
        users: tc.bobKnows ? knownUsersAndroid : {},
        chats: tc.bobKnows ? knownChatsAndroid : {},
      });
      expect(desktopLine, tc.label).toBe(tc.expected);
      expect(androidLine, tc.label).toBe(tc.expected);
      expect(desktopLine, tc.label).toBe(androidLine);
    }

    // --- Direction 2: Desktop -> Android (real interceptForwardMessages -> wire -> Android & Desktop views) ---
    const desktopCases: Array<{
      label: string;
      fromChat: ApiChat;
      msg: ApiMessage;
      expected: string;
    }> = [
      {
        label: 'open person',
        fromChat: carolChat,
        msg: { id: 901, chatId: carolChat.id, isOutgoing: false, date: 1700005001, content: { text: { text: 'c1' } } } as ApiMessage,
        expected: 'Карина Волкова',
      },
      {
        label: 'restricted link',
        fromChat: privateUserChat,
        msg: { id: 902, chatId: privateUserChat.id, isOutgoing: false, date: 1700005002, content: { text: { text: 'c2' } } } as ApiMessage,
        expected: 'Дима (скрытая ссылка)',
      },
      {
        label: 'channel',
        fromChat: channelChat,
        msg: { id: 903, chatId: channelChat.id, isOutgoing: false, date: 1700005003, content: { text: { text: 'c3' } } } as ApiMessage,
        expected: 'Новости дня',
      },
      {
        label: 'supergroup',
        fromChat: supergroupChat,
        msg: { id: 904, chatId: supergroupChat.id, senderId: supergroupChat.id, isOutgoing: false, date: 1700005004, content: { text: { text: 'c4' } } } as ApiMessage,
        expected: 'Рабочая группа',
      },
      {
        label: 'hidden author',
        fromChat: carolChat,
        msg: {
          id: 905, chatId: carolChat.id, isOutgoing: false, date: 1700005005,
          forwardInfo: { date: 1700005000, isChannelPost: false, hiddenUserName: 'Инкогнито' },
          content: { text: { text: 'c5' } },
        } as ApiMessage,
        expected: 'Инкогнито',
      },
      {
        label: 'own message',
        fromChat: carolChat,
        msg: { id: 906, chatId: carolChat.id, isOutgoing: true, date: 1700005006, content: { text: { text: 'c6' } } } as ApiMessage,
        expected: 'Алиса Смирнова',
      },
    ];

    for (const tc of desktopCases) {
      aliceSent.length = 0;
      await alice.beforeCallApi('forwardMessages', [{
        fromChat: tc.fromChat,
        toChat: bobChat,
        messages: [tc.msg],
      }] as never);
      const wire = aliceSent[0].text!;
      const dec = await extractWireForward(wire);
      const fwd = dec.extras.forward!;
      // Android receiver who does NOT know the author at all
      const androidUnknownLine = renderAndroidForwardLine(fwd, { users: {}, chats: {} });
      // Android receiver who DOES know Carol/channel/supergroup
      const androidKnownLine = renderAndroidForwardLine(fwd, {
        users: { ...knownUsersAndroid, [ALICE.toString()]: 'Алиса Смирнова' },
        chats: knownChatsAndroid,
      });
      // Desktop receiver (both unknown & known)
      const bobMsg = await deliverWireToBob(wire, msgId++);
      const desktopKnownLine = renderDesktopForwardLine(bobMsg, {
        users: { ...knownUsersDesktop, [aliceUser.id]: aliceUser },
        chats: knownChatsDesktop,
      });

      expect(androidUnknownLine, `Android unknown (${tc.label})`).toBe(tc.expected);
      expect(androidKnownLine, `Android known (${tc.label})`).toBe(tc.expected);
      expect(desktopKnownLine, `Desktop (${tc.label})`).toBe(tc.expected);
    }

    // Also verify encrypted media descriptor preserves forward header cleanly
    const plainBytes = new Uint8Array([1, 2, 3, 4]);
    const fk = randomBytes(32);
    const encBytes = encryptFileBytes(plainBytes, fk);
    const descBytes = packMediaDescriptor({
      kind: MEDIA_KIND_PHOTO,
      flags: 0,
      fileKey: fk,
      plainSize: BigInt(plainBytes.length),
      cipherSize: encryptedFileLength(BigInt(plainBytes.length)),
      realSize: -1n,
      w: 10,
      h: 10,
      sizeType: 'y',
      mime: 'image/jpeg',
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
      caption: 'Фото с Android без имени',
      entities: [],
      extras: {
        forward: {
          fromId: 960_999n,
          fromName: '',
          date: 1700006000,
          channelPost: 0,
          postAuthor: '',
          target: wChat,
          savedPeer: 0n,
          savedId: 0,
        },
      },
    });
    const mediaWire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, ALICE, descBytes, true, false);
    const blobUrl = URL.createObjectURL(new Blob([encBytes]));
    try {
      const bobMediaNoName = await deliverWireToBob(mediaWire, msgId++, { blobUrl });
      expect(bobMediaNoName.content.photo).toBeDefined();
      expect(bobMediaNoName.forwardInfo?.hiddenUserName).toBe('Автор скрыт');
      expect(MEDIA_KIND_DOCUMENT).toBe(2);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  });

  it('preserves author name, restricted privacy, and albums on v2 encrypted chats over Telegram and backup channel', async () => {
    const v2Mailbox = new Mailbox();
    const v2Relay = makeRelayHttpWithBlobs(v2Mailbox);
    const v2Sent: CapturedSend[] = [];
    const v2BobRelayMsgs: ApiMessage[] = [];
    const v2Media = new Map<string, Uint8Array>();

    const makeV2Rt = async (uid: bigint, user: ApiUser, onSend?: (s: CapturedSend) => void, onRelay?: (m: ApiMessage) => void) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeMemoryStore(),
        archiveBackend: new MemoryWalArchiveBackend(),
        relayHttpClient: v2Relay.http,
      });
      rt.registerUpdateEmitter((u) => {
        if (onRelay && u['@type'] === 'newMessage' && u.message) {
          onRelay(u.message as ApiMessage);
        }
      });
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as {
            chat?: ApiChat; text?: string; groupedId?: string; shouldGroupMessages?: boolean;
            attachment?: { blobUrl: string; filename: string };
          };
          if (onSend && p?.chat) {
            onSend({ chatId: p.chat.id, text: p.text, groupedId: p.groupedId, shouldGroupMessages: p.shouldGroupMessages, attachment: p.attachment });
          }
          return { id: 1000 + v2Sent.length };
        }
        if (fn === 'downloadMedia') {
          const p = args[0] as { url?: string };
          const bytes = p?.url ? v2Media.get(p.url) : undefined;
          if (!bytes) return undefined;
          return { dataBlob: new Blob([bytes.slice().buffer], { type: 'application/octet-stream' }), mimeType: 'application/octet-stream' };
        }
        return undefined;
      }) as never);
      rt.onWorkerUpdate({ '@type': 'updateCurrentUser', currentUser: user, currentUserFullInfo: { commonChatsCount: 0 } });
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      await rt.auto.ensureIdentity(uid);
      rt.v2.noteServerTime(now());
      return rt;
    };

    const a2 = await makeV2Rt(ALICE, aliceUser, (s) => v2Sent.push(s));
    const b2 = await makeV2Rt(BOB, bobUser, undefined, (m) => v2BobRelayMsgs.push(m));
    try {
      a2.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
      b2.onWorkerUpdate({ '@type': 'updateChat', id: aliceChat.id, chat: aliceChat });
      await a2.v2.initFreshV2Chat(ALICE, BOB, false);
      await b2.v2.initFreshV2Chat(BOB, ALICE, false);
      const aAnn = await a2.v2.sendAnnounceV2(ALICE, BOB, true);
      const bAnn = await b2.v2.sendAnnounceV2(BOB, ALICE, true);
      await a2.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
      await b2.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
      for (const s of v2Sent.filter((x) => x.text && x.text !== aAnn)) {
        await b2.v2.onControlV2(BOB, ALICE, ALICE, s.text!, now(), false);
      }
      expect(b2.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
      await b2.relay.pollDialogForKeys(BOB, ALICE);
      v2BobRelayMsgs.length = 0;

      // Seed Carol (open) and PrivateUser (restricted) on Alice
      a2.onWorkerUpdate({
        '@type': 'updateEntities',
        users: { [carolUser.id]: carolUser, [privateUser.id]: privateUser },
      });
      a2.onWorkerUpdate({
        '@type': 'updateUser', id: carolUser.id, user: carolUser, fullInfo: { commonChatsCount: 1 },
      });
      a2.onWorkerUpdate({
        '@type': 'updateUser', id: privateUser.id, user: privateUser,
        fullInfo: { commonChatsCount: 1, privateForwardName: 'Дима v2' },
      });

      // Forward text over Telegram on v2 from Carol
      v2Sent.length = 0;
      await a2.beforeCallApi('forwardMessages', [{
        fromChat: carolChat,
        toChat: bobChat,
        messages: [{ id: 1, chatId: carolChat.id, isOutgoing: false, date: 1700007001, content: { text: { text: 'v2 текст' } } } as ApiMessage],
      }] as never);
      expect(v2Sent).toHaveLength(1);
      const bobV2Msg: ApiMessage = {
        id: 1101, chatId: aliceChat.id, senderId: ALICE.toString(), isOutgoing: false, date: now(),
        content: { text: { text: v2Sent[0].text! } },
      };
      await b2.decryptApiMessageAsync(bobV2Msg);
      expect(bobV2Msg.content.text?.text).toBe('v2 текст');
      expect(renderDesktopForwardLine(bobV2Msg, { users: {}, chats: {} })).toBe('Карина Волкова');

      // Forward restricted-link file offline over backup channel on v2
      a2.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
      v2Sent.length = 0;
      v2BobRelayMsgs.length = 0;
      v2Media.set('document770', new TextEncoder().encode('v2 doc body'));
      await a2.beforeCallApi('forwardMessages', [{
        fromChat: privateUserChat,
        toChat: bobChat,
        messages: [{
          id: 2,
          chatId: privateUserChat.id,
          isOutgoing: false,
          date: 1700007002,
          content: {
            document: { mediaType: 'document', id: '770', fileName: 'v2.txt', size: 11, mimeType: 'text/plain' },
          },
        } as ApiMessage],
      }] as never);
      expect(v2Sent).toHaveLength(0);
      await b2.relay.pollDialogForKeys(BOB, ALICE);
      expect(v2BobRelayMsgs).toHaveLength(1);
      expect(v2BobRelayMsgs[0].content.document?.fileName).toBe('v2.txt');
      expect(v2BobRelayMsgs[0].forwardInfo?.fromId).toBeUndefined();
      expect(v2BobRelayMsgs[0].forwardInfo?.hiddenUserName).toBe('Дима v2');
    } finally {
      a2.relay.stop();
      b2.relay.stop();
      await a2.v2.shutdownAll();
      await b2.v2.shutdownAll();
    }
  });
});
