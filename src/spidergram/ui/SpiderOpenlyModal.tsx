import { memo, useEffect, useState } from '../../lib/teact/teact';

import { spidergramRuntime, type SpiderOpenlyPromptRequest } from '../runtime/spidergramRuntime';

import './spidergram.css';

const SpiderOpenlyModal = () => {
  const [prompt, setPrompt] = useState<SpiderOpenlyPromptRequest | undefined>(() => spidergramRuntime.getOpenlyPrompt());

  useEffect(() => {
    const unregister = spidergramRuntime.registerOpenlyUiMount();
    setPrompt(spidergramRuntime.getOpenlyPrompt());
    const unsub = spidergramRuntime.subscribeUi(() => {
      setPrompt(spidergramRuntime.getOpenlyPrompt());
    });
    return () => {
      unsub();
      unregister();
    };
  }, []);

  useEffect(() => {
    if (!prompt) return undefined;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        spidergramRuntime.resolveOpenlyPrompt(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [prompt]);

  if (!prompt) {
    return undefined;
  }

  return (
    <div
      className="spider-modal-backdrop"
      role="dialog"
      aria-modal="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          spidergramRuntime.resolveOpenlyPrompt(false);
        }
      }}
    >
      <div className="spider-modal" style="max-width:24rem;">
        <div className="spider-modal-header">
          <span className="spider-modal-title">Нельзя зашифровать</span>
          <button
            type="button"
            className="spider-modal-close"
            onClick={() => spidergramRuntime.resolveOpenlyPrompt(false)}
            aria-label="Закрыть"
          >
            ×
          </button>
        </div>
        <div className="spider-modal-body">
          <p style="margin:0 0 1rem;line-height:1.45;">{prompt.text}</p>
          <div className="spider-row" style="margin-bottom:0;justify-content:flex-end;gap:0.5rem;">
            <button
              type="button"
              className="spider-btn spider-btn-secondary"
              onClick={() => spidergramRuntime.resolveOpenlyPrompt(false)}
            >
              Отмена
            </button>
            <button
              type="button"
              className="spider-btn"
              onClick={() => spidergramRuntime.resolveOpenlyPrompt(true)}
            >
              Отправить открыто
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default memo(SpiderOpenlyModal);
