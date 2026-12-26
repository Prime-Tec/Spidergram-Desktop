import { memo, useEffect, useState } from '../../lib/teact/teact';

import {
  GHOST_ONLINE,
  GHOST_READ,
  GHOST_STORIES,
  GHOST_TYPING,
  type GhostUiState,
} from '../engine/ghost';
import { spidergramRuntime } from '../runtime/spidergramRuntime';

import './spidergram.css';

const SpiderGhostButton = () => {
  const [state, setState] = useState<GhostUiState>(() => spidergramRuntime.getGhostUiState());
  const [isModalOpen, setIsModalOpen] = useState(false);

  useEffect(() => {
    setState(spidergramRuntime.getGhostUiState());
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getGhostUiState());
    });
  }, []);

  const handleClick = (e: React.MouseEvent) => {
    e.preventDefault();
    if (e.shiftKey) {
      setIsModalOpen(true);
      return;
    }
    void spidergramRuntime.toggleGhostMode();
  };

  const handleContextMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    setIsModalOpen(true);
  };

  const openChatId = spidergramRuntime.getOpenWebChatId();
  const title = state.enabled
    ? 'Режим призрака включён (клик — выкл, ПКМ — настройки)'
    : 'Режим призрака выключен (клик — вкл, ПКМ — настройки)';

  return (
    <span className="spider-lock-wrap">
      <button
        type="button"
        className={`spider-lock-btn${state.enabled ? ' is-encrypted' : ''}`}
        title={title}
        aria-label={title}
        onClick={handleClick}
        onContextMenu={handleContextMenu}
      >
        <svg width="20" height="20" viewBox="0 0 24 24" fill={state.enabled ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.9">
          <path d="M12 2a7 7 0 0 0-7 7v11l2.5-2 2.25 2L12 18l2.25 2 2.25-2L19 20V9a7 7 0 0 0-7-7z" />
          <circle cx="9.5" cy="10" r="1.1" fill={state.enabled ? '#fff' : 'currentColor'} stroke="none" />
          <circle cx="14.5" cy="10" r="1.1" fill={state.enabled ? '#fff' : 'currentColor'} stroke="none" />
        </svg>
      </button>

      {isModalOpen && (
        <div className="spider-modal-backdrop" onClick={() => setIsModalOpen(false)}>
          <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
            <div className="spider-modal-header">
              <h3 className="spider-modal-title">👻 Режим призрака Spidergram</h3>
              <button type="button" className="spider-modal-close" onClick={() => setIsModalOpen(false)} aria-label="Закрыть">×</button>
            </div>

            <div className="spider-row">
              <div>
                <strong>{state.enabled ? 'Призрак активен' : 'Призрак выключен'}</strong>
                <div className="spider-hint">
                  Скрывает прочтения, онлайн, статус набора и просмотры историй.
                </div>
              </div>
              <button
                type="button"
                className="spider-btn"
                onClick={() => void spidergramRuntime.toggleGhostMode()}
              >
                {state.enabled ? 'Выключить' : 'Включить'}
              </button>
            </div>

            <div className="spider-section">
              <div className="spider-section-title">Что скрывать</div>
              <label className="spider-row" style="cursor:pointer;">
                <span>Не отправлять отметки о прочтении</span>
                <input
                  type="checkbox"
                  checked={(state.parts & GHOST_READ) !== 0}
                  onChange={(e) => void spidergramRuntime.setGhostPart(GHOST_READ, (e.target as HTMLInputElement).checked)}
                />
              </label>
              <label className="spider-row" style="cursor:pointer;">
                <span>Не показывать статус «в сети»</span>
                <input
                  type="checkbox"
                  checked={(state.parts & GHOST_ONLINE) !== 0}
                  onChange={(e) => void spidergramRuntime.setGhostPart(GHOST_ONLINE, (e.target as HTMLInputElement).checked)}
                />
              </label>
              <label className="spider-row" style="cursor:pointer;">
                <span>Скрывать «печатает...» и запись</span>
                <input
                  type="checkbox"
                  checked={(state.parts & GHOST_TYPING) !== 0}
                  onChange={(e) => void spidergramRuntime.setGhostPart(GHOST_TYPING, (e.target as HTMLInputElement).checked)}
                />
              </label>
              <label className="spider-row" style="cursor:pointer;">
                <span>Скрывать просмотр историй</span>
                <input
                  type="checkbox"
                  checked={(state.parts & GHOST_STORIES) !== 0}
                  onChange={(e) => void spidergramRuntime.setGhostPart(GHOST_STORIES, (e.target as HTMLInputElement).checked)}
                />
              </label>
              <label className="spider-row" style="cursor:pointer;">
                <span>Отправлять прочтение при ответе в чат</span>
                <input
                  type="checkbox"
                  checked={state.tellOnAnswer}
                  onChange={(e) => void spidergramRuntime.setGhostTellOnAnswer((e.target as HTMLInputElement).checked)}
                />
              </label>
            </div>

            {openChatId && (
              <div className="spider-section">
                <div className="spider-section-title">Текущий открытый чат</div>
                <div className="spider-row">
                  <span className="spider-hint">
                    {state.isCurrentChatOpen
                      ? 'Этот чат в исключениях (призрак для него выключен).'
                      : 'Режим призрака действует в этом чате.'}
                  </span>
                  <button
                    type="button"
                    className="spider-btn secondary"
                    onClick={() => void spidergramRuntime.toggleCurrentChatGhostBypass()}
                  >
                    {state.isCurrentChatOpen ? 'Вернуть призрака' : 'Исключить чат'}
                  </button>
                </div>
              </div>
            )}

            {state.heldReadCount > 0 && (
              <div className="spider-hint">
                Отложенных прочтений: {state.heldReadCount}.
              </div>
            )}
          </div>
        </div>
      )}
    </span>
  );
};

export default memo(SpiderGhostButton);
