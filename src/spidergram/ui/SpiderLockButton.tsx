import { memo, useEffect, useState } from '../../lib/teact/teact';

import type { ApiPeer } from '../../api/types';

import { type SpiderChatUiState, spidergramRuntime } from '../runtime/spidergramRuntime';

import Portal from '../../components/ui/Portal';
import SpiderEncryptionModal from './SpiderEncryptionModal';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  threadId?: number | string;
  peer?: ApiPeer;
};

const SpiderLockButton = ({ chatId, threadId, peer }: OwnProps) => {
  const [state, setState] = useState<SpiderChatUiState>(() => spidergramRuntime.getChatUiState(chatId, threadId));
  const [isModalOpen, setIsModalOpen] = useState(false);

  useEffect(() => {
    spidergramRuntime.setOpenChat(chatId, threadId);
    setState(spidergramRuntime.getChatUiState(chatId, threadId));
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getChatUiState(chatId, threadId));
    });
  }, [chatId, threadId]);

  if (!state.supported) {
    return undefined;
  }

  const handleClick = (e: React.MouseEvent) => {
    e.preventDefault();
    const eff = spidergramRuntime.getSecurityEffective(chatId);
    if (
      state.isStandbyWindow || !state.hasKey || state.pendingCount > 0 || e.shiftKey
      || (state.isSendingEncrypted && eff.alwaysEncrypt)
    ) {
      setIsModalOpen(true);
    } else {
      void spidergramRuntime.toggleChatEncryption(chatId, threadId, peer);
    }
  };

  const handleContextMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    setIsModalOpen(true);
  };

  const title = state.isSendingEncrypted
    ? (state.isV2
      ? 'Усиленная защита включена (ПКМ — Защита чата)'
      : 'Шифрование включено (ПКМ — Защита чата)')
    : state.waitsForKey
      ? 'Ожидание ключа шифрования… (ПКМ — Защита чата)'
      : state.hasKey
        ? 'Шифрование на паузе (ПКМ — Защита чата)'
        : 'Защита чата';

  const btnClass = [
    'spider-lock-btn',
    state.isSendingEncrypted ? 'is-encrypted' : '',
    state.isNoCopyProtected ? 'is-nocopy' : '',
  ].filter(Boolean).join(' ');

  return (
    <span className="spider-lock-wrap">
      <button
        type="button"
        className={btnClass}
        title={title}
        aria-label={title}
        onClick={handleClick}
        onContextMenu={handleContextMenu}
      >
        {state.isSendingEncrypted ? (
          <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
            <path d="M18 10h-1V7a5 5 0 0 0-10 0v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2zm-8-3a2 2 0 1 1 4 0v3h-4V7z" />
          </svg>
        ) : (
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <rect x="4" y="11" width="16" height="10" rx="2" />
            <path d="M8 11V7a4 4 0 0 1 7.6-1.7" />
          </svg>
        )}
        {state.pendingCount > 0 && (
          <span className="spider-lock-pending-dot">{state.pendingCount}</span>
        )}
      </button>

      {isModalOpen && (
        <Portal>
          <SpiderEncryptionModal
            chatId={chatId}
            threadId={threadId}
            peer={peer}
            onClose={() => setIsModalOpen(false)}
          />
        </Portal>
      )}
    </span>
  );
};

export default memo(SpiderLockButton);
