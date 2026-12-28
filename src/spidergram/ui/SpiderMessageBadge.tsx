import { memo, useEffect, useState } from '../../lib/teact/teact';

import { spidergramRuntime } from '../runtime/spidergramRuntime';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  messageId: number;
  isScheduled?: boolean;
};

/**
 * Per-message encryption indicator and Release B trust badges.
 * Word-for-word parity with Android SpiderStrings.java & SpidergramUi.java:
 *  - Trusted lock is NEVER shown on legacy-v1 downgrade ("старый формат"),
 *    unverified author ("автор не подтверждён"), or unsigned admin history transfer.
 *  - Unsent outgoing messages show lock strictly according to B4 send-time intent.
 */
const SpiderMessageBadge = ({ chatId, messageId, isScheduled }: OwnProps) => {
  const [laterMark, setLaterMark] = useState<string | undefined>();

  useEffect(() => {
    if (!isScheduled) return undefined;
    const update = () => setLaterMark(spidergramRuntime.getLaterMark(chatId, messageId));
    update();
    return spidergramRuntime.subscribeUi(update);
  }, [chatId, messageId, isScheduled]);

  const meta = spidergramRuntime.getMessageMeta(chatId, messageId, isScheduled);
  if (!meta || (!meta.encrypted && !meta.pendingSendEncrypted)) {
    return undefined;
  }

  const showTrustedLock = !meta.legacyFormat
    && !meta.authorUnverified
    && meta.trustedLock !== false;

  const lockTitle = meta.isControl
    ? (meta.controlLabel || 'Служебное сообщение Spidergram')
    : meta.pendingSendEncrypted
      ? 'Отправляется зашифрованным (Spidergram)'
      : meta.relayOnly
        ? 'Зашифровано Spidergram (доставлено через запасной канал без VPN)'
        : 'Зашифровано сквозным шифрованием Spidergram';

  return (
    <span className="spider-msg-indicators">
      {isScheduled && laterMark && (
        <span className="spider-msg-pill is-admin" title="Сервер Spidergram отправит это сообщение в срок">
          {laterMark}
        </span>
      )}
      {meta.authorUnverified && (
        <span className="spider-msg-pill is-warn" title="Подпись автора не подтверждена">
          ⚠ автор не подтверждён
        </span>
      )}
      {meta.legacyFormat && (
        <span className="spider-msg-pill is-legacy" title="Сообщение в старом формате без усиленной защиты">
          старый формат
        </span>
      )}
      {meta.adminTransferred && (
        <span className="spider-msg-pill is-admin" title="История чата передана администратором">
          передано админом
        </span>
      )}
      {showTrustedLock && (
        <span className="spider-msg-lock" title={lockTitle}>
          {meta.relayOnly ? (
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.3">
              <rect x="4" y="11" width="16" height="10" rx="2" />
              <path d="M8 11V7a4 4 0 0 1 8 0v4" />
            </svg>
          ) : (
            <svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor">
              <path d="M18 10h-1V7a5 5 0 0 0-10 0v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2zm-8-3a2 2 0 1 1 4 0v3h-4V7z" />
            </svg>
          )}
        </span>
      )}
    </span>
  );
};

export default memo(SpiderMessageBadge);
