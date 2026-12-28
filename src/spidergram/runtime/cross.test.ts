/**
 * This app beside the app for Android, over one mailbox server and one made-up Telegram. The app for Android leads: it
 * says what to do here and asks what is on the screen here. Runs only where its emulator does (`SPIDER_CROSS_URL`).
 */
import {
  beforeAll, describe, expect, it, vi,
} from 'vitest';

import {
  chatWith, type Copy, Mailbox, now, Phone, Telegram,
} from './laterTestWorld';

const ENV = (globalThis as {
  process?: { env: Record<string, string | undefined> };
}).process?.env;
const URL = ENV?.SPIDER_CROSS_URL;
const NAME = ENV?.SPIDER_CROSS_NAME ?? 'pc';

/** Lists on the server that both apps add to and read. */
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

class SharedTelegram extends Telegram {
  private sending = Promise.resolve();
  private taken = 0;

  protected override send(copy: Copy) {
    const { peer, owner, text } = copy;
    this.sending = this.sending.then(() => board.add(`telegram ${peer}`, { from: owner.toString(), text }));
    return super.send(copy);
  }

  /** What has come for this person. */
  async pull(phone: Phone) {
    await this.sending;
    if (!phone.isOnline) return;
    for (const { from, text } of await board.from(`telegram ${phone.uid}`, this.taken)) {
      this.taken++;
      super.send({
        id: 0, owner: BigInt(from), peer: phone.uid, date: now(), text,
      });
    }
  }
}

describe.skipIf(!URL)('beside the app for Android', () => {
  beforeAll(() => {
    vi.stubGlobal('self', globalThis);
  });

  it('does what it is told', async () => {
    const telegram = new SharedTelegram();
    telegram.isHoldingBack = true;
    const mailbox = new Mailbox(URL);
    let phone: Phone | undefined;

    const act = async ({ what, text, at, me, other, isOnline }: any): Promise<unknown> => {
      switch (what) {
        case 'open': {
          phone = new Phone(BigInt(me), chatWith(BigInt(other)), telegram, mailbox);
          await phone.open();
          await phone.win.auto.enableChat(phone.uid, BigInt(other), false);
          await phone.win.v2.initFreshV2Chat(phone.uid, BigInt(other), false);
          await phone.win.v2.sendAnnounceV2(phone.uid, BigInt(other), false);
          return undefined;
        }
        case 'key':
          return phone!.win.v2.rotateEpoch(phone!.uid, BigInt(phone!.peer.id), true);
        case 'online':
          phone!.setOnline(isOnline);
          return undefined;
        case 'schedule':
          return phone!.schedule(text, at);
        case 'edit':
          return phone!.edit(text);
        case 'cancel':
          return phone!.cancel();
        case 'telegram sends': {
          telegram.isHoldingBack = false;
          telegram.scheduled.forEach((copy) => {
            copy.date = 0;
          });
          telegram.tick();
          telegram.isHoldingBack = true;
          return undefined;
        }
        case 'look':
          return {
            hasKey: phone!.win.v2.hasSendableV2EpochSync(phone!.uid, BigInt(phone!.peer.id)),
            texts: phone!.texts(),
            list: phone!.listTexts(),
            marks: Array.from(phone!.list.keys()).map((id) => phone!.win.getLaterMark(phone!.peer.id, id)),
            inTelegram: telegram.scheduled.length,
          };
        default:
          throw new Error(`unknown: ${what}`);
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
      for (const request of await board.from(`${NAME} shall do`, done)) {
        done++;
        isOver = request.what === 'close';
        const answer = isOver ? {} : await act(request).then(
          (value) => ({ value }),
          (err) => ({ error: String(err) }),
        );
        await board.add(`${NAME} has done`, answer);
      }
      await new Promise((resolve) => {
        setTimeout(resolve, 500);
      });
    }
    await phone?.kill();
    expect(done).toBeGreaterThan(1);
  }, 4 * 3_600_000);
});
