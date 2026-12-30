/**
 * Full-chat Android <-> Desktop cross-platform driver beside the Android emulator (`SpiderE2ELab.java`).
 * Shares one mailbox server (`e2e/server.py`) and one simulated Telegram relay board (`test_add`/`test_from`).
 * Runs only when `SPIDER_CROSS_CHAT_URL` is set, leaving `cross.test.ts` (scheduled messages) untouched.
 */
import {
  beforeAll, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage } from '../../api/types';
import { CONTEXT_FORWARD, looksEncrypted } from '../core/codec';
import {
  chatWith, type Copy, Mailbox, now, Phone, Telegram,
} from './laterTestWorld';

const ENV = (globalThis as {
  process?: { env: Record<string, string | undefined> };
}).process?.env;
const URL = ENV?.SPIDER_CROSS_CHAT_URL;
const NAME = ENV?.SPIDER_CROSS_CHAT_NAME ?? 'pc_chat';

const board = {
  async ask(request: Record<string, unknown>): Promise<any> {
    const res = await fetch(URL!, { method: 'POST', body: JSON.stringify(request) });
    return res.json();
  },
  add: (name: string, value: unknown) => board.ask({ op: 'test_add', name, value }),
  from: async (name: string, after: number): Promise<any[]> => (
    (await board.ask({ op: 'test_from', name, after })).values
  ),
};

class SharedChatTelegram extends Telegram {
  private sending = Promise.resolve();
  private taken = 0;
  readonly delayedForPeer: Array<{ peer: bigint; from: string; text: string }> = [];
  delayOutgoing = false;

  protected override send(copy: Copy) {
    const { peer, owner, text } = copy;
    if (this.delayOutgoing) {
      this.delayedForPeer.push({ peer, from: owner.toString(), text });
    } else {
      this.sending = this.sending.then(() => board.add(`lab_tg ${peer}`, { from: owner.toString(), text }));
    }
    return super.send(copy);
  }

  async flushDelayed() {
    for (const item of this.delayedForPeer.splice(0)) {
      await board.add(`lab_tg ${item.peer}`, { from: item.from, text: item.text });
    }
  }

  async pull(phone: Phone) {
    await this.sending;
    if (!phone.isOnline) return;
    for (const item of await board.from(`lab_tg ${phone.uid}`, this.taken)) {
      this.taken++;
      const chatId = item.chatId ? String(item.chatId) : String(item.from);
      const id = Number(item.id || 0) || (10000 + this.taken);
      const msg: ApiMessage = {
        id,
        chatId,
        senderId: String(item.from),
        isOutgoing: String(item.from) === phone.uid.toString(),
        date: now(),
        content: { text: { text: String(item.text) } },
      };
      phone.receive({ '@type': 'newMessage', chatId, id, message: msg });
    }
  }
}

describe.skipIf(!URL)('Android <-> Desktop full chat beside emulator', () => {
  beforeAll(() => {
    vi.stubGlobal('self', globalThis);
  });

  it('executes Android-driven cross-platform chat checks', async () => {
    const telegram = new SharedChatTelegram();
    const mailbox = new Mailbox(URL);
    let phone: Phone | undefined;
    let plainChat: ApiChat | undefined;

    const act = async (req: Record<string, any>): Promise<unknown> => {
      switch (req.what) {
        case 'open': {
          const me = BigInt(req.me);
          const other = BigInt(req.other);
          phone = new Phone(me, chatWith(other), telegram, mailbox);
          plainChat = chatWith(BigInt(req.plain || req.me));
          await phone.open();
          phone.win.onWorkerUpdate({ '@type': 'updateChat', id: plainChat.id, chat: plainChat });
          await phone.win.auto.enableChat(me, other, false);
          await phone.win.v2.initFreshV2Chat(me, other, false);
          await phone.win.v2.sendAnnounceV2(me, other, false);
          return undefined;
        }
        case 'online':
          phone!.setOnline(Boolean(req.isOnline));
          return undefined;
        case 'delay_tg':
          telegram.delayOutgoing = Boolean(req.delay);
          if (!telegram.delayOutgoing) await telegram.flushDelayed();
          return undefined;
        case 'key':
          return phone!.win.v2.rotateEpoch(phone!.uid, BigInt(phone!.peer.id), true);
        case 'send': {
          const pre = await phone!.win.beforeCallApi('sendMessage', [{
            chat: phone!.peer,
            text: String(req.text),
          }] as never);
          if (!pre.handled) {
            const outParams = (pre.args as Array<{ text: string }>)[0];
            if (!looksEncrypted(outParams.text)) throw new Error('plaintext sent from desktop');
            telegram.call(phone!, 'sendMessage', outParams);
            await phone!.win.afterCallApi('sendMessage', pre.args, undefined);
            pre.afterSend?.(undefined);
          }
          return undefined;
        }
        case 'edit_last': {
          const target = Array.from(phone!.chat.values()).filter((m) => m.isOutgoing).pop();
          if (!target) throw new Error('no outgoing message to edit');
          const pre = await phone!.win.beforeCallApi('editMessage', [{
            chat: phone!.peer,
            message: target,
            text: String(req.text),
          }] as never);
          if (!pre.handled) {
            const outParams = (pre.args as Array<{ text: string }>)[0];
            if (!looksEncrypted(outParams.text)) throw new Error('plaintext edit from desktop');
            await board.add(`lab_tg ${phone!.peer.id}`, {
              from: phone!.uid.toString(),
              text: outParams.text,
              editOf: target.id,
            });
          }
          return undefined;
        }
        case 'forward_to_plain': {
          const target = Array.from(phone!.chat.values()).find((m) => m.content.text?.text === String(req.match));
          if (!target) throw new Error(`message not found for forward: ${req.match}`);
          let forwardedWire = '';
          const prevRaw = phone!.win.registerRawApiCaller;
          void prevRaw;
          // Use runtime forwardMessages -> captures sealed CONTEXT_FORWARD wire via Telegram board
          await phone!.win.beforeCallApi('forwardMessages', [{
            fromChat: phone!.peer,
            toChat: plainChat!,
            messages: [target],
          }] as never);
          const lastAsked = telegram.asked[telegram.asked.length - 1];
          forwardedWire = String(lastAsked?.params?.text || '');
          return { wire: forwardedWire, encrypted: looksEncrypted(forwardedWire), ctx: CONTEXT_FORWARD };
        }
        case 'open_forwarded': {
          const msg: ApiMessage = {
            id: 99001,
            chatId: plainChat!.id,
            senderId: String(req.from),
            isOutgoing: false,
            date: now(),
            content: { text: { text: String(req.wire) } },
          };
          await phone!.win.decryptApiMessagesBatch([msg]);
          const text = msg.content.text?.text || '';
          return { opened: !looksEncrypted(text) && text.length > 0, text };
        }
        case 'poll':
          await phone!.win.relay.pollDialogForKeys(phone!.uid, BigInt(phone!.peer.id));
          await telegram.pull(phone!);
          return undefined;
        case 'look':
          return {
            hasKey: phone!.win.v2.hasSendableV2EpochSync(phone!.uid, BigInt(phone!.peer.id)),
            texts: phone!.texts(),
            count: phone!.chat.size,
          };
        default:
          throw new Error(`unknown lab cross command: ${req.what}`);
      }
    };

    await board.add(`${NAME} has done`, 'ready');
    let done = 0;
    for (let isOver = false; !isOver;) {
      if (phone) {
        phone.win.v2.noteServerTime(now());
        await telegram.pull(phone);
        await phone.win.relay.pollDialogForKeys(phone.uid, BigInt(phone.peer.id));
      }
      for (const req of await board.from(`${NAME} shall do`, done)) {
        done++;
        isOver = req.what === 'close';
        const answer = isOver ? {} : await act(req).then(
          (value) => ({ value }),
          (err) => ({ error: String(err) }),
        );
        await board.add(`${NAME} has done`, answer);
      }
      await new Promise((resolve) => {
        setTimeout(resolve, 400);
      });
    }
    await phone?.kill();
    expect(done).toBeGreaterThan(1);
  }, 45 * 60 * 1000);
});
