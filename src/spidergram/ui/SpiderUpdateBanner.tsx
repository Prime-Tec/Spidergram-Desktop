import { memo, useEffect, useState } from '../../lib/teact/teact';

import { spidergramRuntime, type SpiderUpdateUiState } from '../runtime/spidergramRuntime';

import './spidergram.css';

function formatProgress(state: SpiderUpdateUiState): string {
  const p = state.progress;
  if (!p) return '';
  if (p.stage === 'checksum') return 'Проверка SHA-256...';
  if (p.stage === 'downloading') {
    const dlMb = (p.downloaded / (1024 * 1024)).toFixed(1);
    const totMb = p.total > 0 ? ` / ${(p.total / (1024 * 1024)).toFixed(1)} МБ` : ' МБ';
    return `Загрузка: ${p.percent}% (${dlMb}${totMb})`;
  }
  if (p.stage === 'verifying') return 'Проверка целостности...';
  if (p.stage === 'installing') return 'Установка обновления...';
  return 'Перезапуск Spidergram...';
}

const SpiderUpdateBanner = () => {
  const [updateState, setUpdateState] = useState<SpiderUpdateUiState>(() => spidergramRuntime.getUpdateUiState());

  useEffect(() => {
    void spidergramRuntime.ensureLoaded();
    setUpdateState(spidergramRuntime.getUpdateUiState());
    return spidergramRuntime.subscribeUi(() => {
      setUpdateState(spidergramRuntime.getUpdateUiState());
    });
  }, []);

  if (!updateState.hasUpdate || updateState.dismissed || !updateState.release) {
    return undefined;
  }

  return (
    <div className="spider-update-banner" role="status" data-spider-update-tag={updateState.release.tagName}>
      <div className="spider-row" style="margin-bottom:0.35rem;">
        <strong>Обновление Spidergram {updateState.release.tagName}</strong>
        {!updateState.installing && (
          <button
            type="button"
            className="spider-modal-close"
            style="padding:0 0.35rem;font-size:1.1rem;"
            onClick={() => spidergramRuntime.dismissUpdateBanner()}
            aria-label="Скрыть"
          >
            ×
          </button>
        )}
      </div>
      <div className="spider-hint" style="margin-top:0;margin-bottom:0.5rem;">
        {updateState.installing
          ? formatProgress(updateState)
          : `Доступна новая версия (у вас v${updateState.currentVersion}). Профиль и ключи сохранятся.`}
      </div>
      {updateState.installing && updateState.progress ? (
        <div className="spider-progress-track">
          <div className="spider-progress-fill" style={`width:${updateState.progress.percent}%`} />
        </div>
      ) : (
        <div className="spider-row" style="margin-bottom:0;justify-content:flex-end;">
          {updateState.canSelfUpdate ? (
            <button
              type="button"
              className="spider-btn"
              onClick={() => void spidergramRuntime.installAvailableUpdate()}
            >
              Обновить и перезапустить
            </button>
          ) : (
            <a
              className="spider-btn"
              href={updateState.release.htmlUrl}
              target="_blank"
              rel="noreferrer"
              style="text-decoration:none;"
            >
              Открыть релиз
            </a>
          )}
        </div>
      )}
      {updateState.error && (
        <div className="spider-hint" style="color:#f85149;">
          {updateState.error}
        </div>
      )}
    </div>
  );
};

export default memo(SpiderUpdateBanner);
