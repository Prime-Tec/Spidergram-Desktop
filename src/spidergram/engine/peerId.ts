/**
 * Conversion between Web A (telegram-tt) Bot-API-style chatId strings
 * and Android Spidergram (DrKLO DialogIdOf) signed 64-bit dialogIds.
 *
 * Web A:
 *   user:    "12345"
 *   chat:    "-67890"
 *   channel: "-1001234567890"  (= -(channelId + 10^12))
 *
 * Android Spidergram (DialogIdOf.peer):
 *   user:    12345n
 *   chat:    -67890n
 *   channel: -1234567890n      (= -channelId, WITHOUT 10^12 offset!)
 */

export const CHANNEL_ID_BASE = 10n ** 12n;

export function webChatIdToSpiderDialogId(chatId: string): bigint {
  const n = BigInt(chatId);
  if (n < -CHANNEL_ID_BASE) {
    // Channel / supergroup / forum: strip CHANNEL_ID_BASE offset
    return -(-n - CHANNEL_ID_BASE);
  }
  return n;
}

export function isWebChannelChatId(chatId: string): boolean {
  try {
    return BigInt(chatId) < -CHANNEL_ID_BASE;
  } catch {
    return false;
  }
}

export function spiderDialogIdToWebChatId(dialogId: bigint, isChannel: boolean): string {
  if (dialogId < 0n && isChannel) {
    return (-((-dialogId) + CHANNEL_ID_BASE)).toString();
  }
  return dialogId.toString();
}

export function isSupportedSpiderDialog(ownerUid: bigint, dialogId: bigint): boolean {
  if (dialogId < 0n) {
    return true;
  }
  // Private chat with another user (not Saved Messages)
  return dialogId > 0n && dialogId !== ownerUid;
}
