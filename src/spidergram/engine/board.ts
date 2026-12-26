/**
 * SpiderBoard state manager: aggregates encrypted polls, checklists (TodoList),
 * and their live updates (votes, task completions, added options, close) received
 * over the backup channel (RELAY_TYPE_BOARD) or inside message SpiderExtras.
 * Compatible with Android SpiderBoard.java / SpiderBoards.java (808ec7f3).
 */
import { bytesEqual, toHex } from '../core/bytes';
import {
  BOARD_LIST, BOARD_POLL, computeBoardId, LETTER_ADD_OPTION, LETTER_APPEND, LETTER_CLOSE,
  LETTER_DROP_OPTION, LETTER_EDITION, LETTER_MARKS, LETTER_VOTE, packSpiderPoll, packSpiderTasks,
  parseBoardLetter, POLL_FLAG_CLOSED, POLL_FLAG_MULTIPLE, POLL_FLAG_OPEN, POLL_FLAG_PUBLIC,
  POLL_FLAG_QUIZ, type SpiderBoardLetter, type SpiderPoll, type SpiderPollOption,
  type SpiderTaskItem, type SpiderTasks,
} from '../core/formats';

export interface BoardPollView {
  boardId: bigint;
  poll: SpiderPoll;
  closed: boolean;
  options: SpiderPollOption[];
  counts: Map<string, number>; // option hex -> voter count
  voters: Map<string, bigint[]>; // option hex -> voter uids (if public)
  myVotes: string[]; // option hexes chosen by current user
  totalVoters: number;
}

export interface BoardTasksView {
  boardId: bigint;
  tasks: SpiderTasks;
  items: SpiderTaskItem[];
  completedBy: Map<number, { by: bigint; date: number }>;
}

interface BoardRecord {
  ownerUid: bigint;
  dialogId: bigint;
  boardId: bigint;
  kind: number; // BOARD_POLL | BOARD_LIST | 0
  author: bigint;
  date: number;
  poll?: SpiderPoll;
  tasks?: SpiderTasks;
  closed: boolean;
  // Poll state: uid -> { options: Uint8Array[], date: number }
  votes: Map<bigint, { options: Uint8Array[]; date: number }>;
  addedOptions: Map<string, SpiderPollOption>;
  droppedOptions: Set<string>;
  // Tasks state
  marks: Map<number, { done: boolean; by: bigint; date: number }>;
  appended: Map<number, SpiderTaskItem>;
  removed: Set<number>;
}

export class SpiderBoardsManager {
  private readonly boards = new Map<string, BoardRecord>();

  private key(ownerUid: bigint, boardId: bigint): string {
    return `${ownerUid}:${boardId}`;
  }

  private getOrCreate(ownerUid: bigint, dialogId: bigint, boardId: bigint): BoardRecord {
    const k = this.key(ownerUid, boardId);
    let rec = this.boards.get(k);
    if (!rec) {
      rec = {
        ownerUid,
        dialogId,
        boardId,
        kind: 0,
        author: 0n,
        date: 0,
        closed: false,
        votes: new Map(),
        addedOptions: new Map(),
        droppedOptions: new Set(),
        marks: new Map(),
        appended: new Map(),
        removed: new Set(),
      };
      this.boards.set(k, rec);
    }
    return rec;
  }

  registerPoll(ownerUid: bigint, dialogId: bigint, wireChat: bigint, author: bigint, date: number, poll: SpiderPoll): bigint {
    const boardId = computeBoardId(wireChat, author, BOARD_POLL, packSpiderPoll(poll));
    const rec = this.getOrCreate(ownerUid, dialogId, boardId);
    rec.kind = BOARD_POLL;
    rec.author = author;
    rec.date = date;
    rec.poll = poll;
    if ((poll.flags & POLL_FLAG_CLOSED) !== 0) {
      rec.closed = true;
    }
    return boardId;
  }

  registerTasks(ownerUid: bigint, dialogId: bigint, wireChat: bigint, author: bigint, date: number, tasks: SpiderTasks): bigint {
    const boardId = computeBoardId(wireChat, author, BOARD_LIST, packSpiderTasks(tasks));
    const rec = this.getOrCreate(ownerUid, dialogId, boardId);
    rec.kind = BOARD_LIST;
    rec.author = author;
    rec.date = date;
    rec.tasks = tasks;
    for (const d of tasks.done) {
      const prev = rec.marks.get(d.id);
      if (!prev || d.date >= prev.date) {
        rec.marks.set(d.id, { done: true, by: d.by, date: d.date });
      }
    }
    return boardId;
  }

  applyLetterEnvelope(ownerUid: bigint, dialogId: bigint, senderUid: bigint, date: number, envelope: Uint8Array): bigint | undefined {
    const letter = parseBoardLetter(envelope);
    if (!letter) return undefined;
    this.applyLetter(ownerUid, dialogId, senderUid, date, letter);
    return letter.board;
  }

  applyLetter(ownerUid: bigint, dialogId: bigint, senderUid: bigint, date: number, l: SpiderBoardLetter): void {
    const rec = this.getOrCreate(ownerUid, dialogId, l.board);
    if (l.op === LETTER_VOTE) {
      const prev = rec.votes.get(senderUid);
      if (!prev || date >= prev.date) {
        rec.votes.set(senderUid, { options: l.options, date });
      }
    } else if (l.op === LETTER_CLOSE) {
      if (rec.author === 0n || senderUid === rec.author) {
        rec.closed = true;
      }
    } else if (l.op === LETTER_ADD_OPTION && l.options.length === 1 && l.text) {
      const hex = toHex(l.options[0]);
      if (!rec.addedOptions.has(hex)) {
        rec.addedOptions.set(hex, {
          option: l.options[0],
          text: l.text,
          by: senderUid,
          date,
        });
      }
    } else if (l.op === LETTER_DROP_OPTION && l.options.length === 1) {
      rec.droppedOptions.add(toHex(l.options[0]));
    } else if (l.op === LETTER_MARKS) {
      for (const id of l.done) {
        const prev = rec.marks.get(id);
        if (!prev || date >= prev.date) {
          rec.marks.set(id, { done: true, by: senderUid, date });
        }
      }
      for (const id of l.undone) {
        const prev = rec.marks.get(id);
        if (!prev || date >= prev.date) {
          rec.marks.set(id, { done: false, by: senderUid, date });
        }
      }
    } else if (l.op === LETTER_APPEND) {
      for (const item of l.items) {
        if (!rec.appended.has(item.id)) {
          rec.appended.set(item.id, item);
        }
      }
    } else if (l.op === LETTER_EDITION && l.tasks) {
      if (rec.author === 0n || senderUid === rec.author) {
        rec.tasks = l.tasks;
        for (const id of l.removed) rec.removed.add(id);
      }
    }
  }

  getPollView(ownerUid: bigint, boardId: bigint, nowSec = Math.floor(Date.now() / 1000)): BoardPollView | undefined {
    const rec = this.boards.get(this.key(ownerUid, boardId));
    if (!rec || rec.kind !== BOARD_POLL || !rec.poll) return undefined;
    const poll = rec.poll;
    const closeAt = poll.closeDate > 0 ? poll.closeDate : (poll.closePeriod > 0 && rec.date > 0 ? rec.date + poll.closePeriod : 0);
    const closed = rec.closed || (closeAt > 0 && nowSec >= closeAt);

    const options: SpiderPollOption[] = [...poll.options];
    if ((poll.flags & POLL_FLAG_OPEN) !== 0) {
      for (const [hex, opt] of rec.addedOptions.entries()) {
        if (!rec.droppedOptions.has(hex) && !options.some((o) => bytesEqual(o.option, opt.option))) {
          options.push(opt);
        }
      }
    }

    const counts = new Map<string, number>();
    const voters = new Map<string, bigint[]>();
    const myVotes: string[] = [];
    let totalVoters = 0;

    if (poll.counts && poll.counts.length === poll.options.length && rec.votes.size === 0) {
      poll.options.forEach((o, i) => counts.set(toHex(o.option), poll.counts![i]));
      totalVoters = poll.total;
    } else {
      const allowMulti = (poll.flags & POLL_FLAG_MULTIPLE) !== 0;
      const isPublic = (poll.flags & POLL_FLAG_PUBLIC) !== 0;
      const validSet = new Set(options.map((o) => toHex(o.option)));
      for (const [uid, v] of rec.votes.entries()) {
        const chosen = v.options.map((o) => toHex(o)).filter((h) => validSet.has(h));
        const limited = allowMulti ? chosen : chosen.slice(0, 1);
        if (limited.length === 0) continue;
        totalVoters++;
        for (const h of limited) {
          counts.set(h, (counts.get(h) ?? 0) + 1);
          if (isPublic) {
            const arr = voters.get(h) ?? [];
            arr.push(uid);
            voters.set(h, arr);
          }
          if (uid === ownerUid) myVotes.push(h);
        }
      }
    }

    return {
      boardId,
      poll,
      closed,
      options,
      counts,
      voters,
      myVotes,
      totalVoters,
    };
  }

  getTasksView(ownerUid: bigint, boardId: bigint): BoardTasksView | undefined {
    const rec = this.boards.get(this.key(ownerUid, boardId));
    if (!rec || rec.kind !== BOARD_LIST || !rec.tasks) return undefined;
    const seenIds = new Set<number>();
    const items: SpiderTaskItem[] = [];
    for (const item of rec.tasks.items) {
      if (!rec.removed.has(item.id) && !seenIds.has(item.id)) {
        seenIds.add(item.id);
        items.push(item);
      }
    }
    for (const item of rec.appended.values()) {
      if (!rec.removed.has(item.id) && !seenIds.has(item.id)) {
        seenIds.add(item.id);
        items.push(item);
      }
    }
    const completedBy = new Map<number, { by: bigint; date: number }>();
    for (const [id, m] of rec.marks.entries()) {
      if (m.done) completedBy.set(id, { by: m.by, date: m.date });
    }
    return {
      boardId,
      tasks: rec.tasks,
      items,
      completedBy,
    };
  }

  isQuiz(poll: SpiderPoll): boolean {
    return (poll.flags & POLL_FLAG_QUIZ) !== 0;
  }
}
