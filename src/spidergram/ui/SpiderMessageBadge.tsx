import { memo } from '../../lib/teact/teact';

import { spidergramRuntime } from '../runtime/spidergramRuntime';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  messageId: number;
};

const SpiderMessageBadge = ({ chatId, messageId }: OwnProps) => {
  const meta = spidergramRuntime.getMessageMeta(chatId, messageId);
  if (!meta || !meta.encrypted) {
    return undefined;
  }

  const title = meta.isControl
    ? (meta.controlLabel || 'Служебное сообщение Spidergram')
    : meta.relayOnly
      ? 'Зашифровано Spidergram (доставлено через запасной канал без VPN)'
      : 'Зашифровано сквозным шифрованием Spidergram';

  // Filled lock for Telegram E2E; outlined lock for backup-channel-only messages (matches Android)
  return (
    <span className="spider-msg-lock" title={title}>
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
  );
};

export default memo(SpiderMessageBadge);
