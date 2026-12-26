import { memo, useEffect, useState } from '../../lib/teact/teact';

import {
  GHOST_ONLINE,
  GHOST_READ,
  GHOST_STORIES,
  GHOST_TYPING,
  type GhostUiState,
} from '../engine/ghost';
import { spidergramRuntime, type SpiderUpdateUiState } from '../runtime/spidergramRuntime';

import './spidergram.css';

type TabId = 'ghost' | 'premium' | 'themes';

const NAME_COLOR_LABELS = ['По умолчанию', 'Красный', 'Оранжевый', 'Фиолетовый', 'Зелёный', 'Голубой', 'Синий', 'Розовый'];

export const SpiderGhostModal = memo(({ onClose }: { onClose: () => void }) => {
  const [state, setState] = useState<GhostUiState>(() => spidergramRuntime.getGhostUiState());
  const [updateState, setUpdateState] = useState<SpiderUpdateUiState>(() => spidergramRuntime.getUpdateUiState());
  const [tab, setTab] = useState<TabId>('ghost');
  const [statusMsg, setStatusMsg] = useState('');
  const [, setTick] = useState(0);

  useEffect(() => {
    setState(spidergramRuntime.getGhostUiState());
    setUpdateState(spidergramRuntime.getUpdateUiState());
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getGhostUiState());
      setUpdateState(spidergramRuntime.getUpdateUiState());
      setTick((t) => t + 1);
    });
  }, []);

  const uid = spidergramRuntime.getCurrentUserId();

  const handleImportTheme = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const theme = await spidergramRuntime.themes.importTheme(buf, file.name);
      setStatusMsg(`Тема «${theme.name}» импортирована и применена.`);
      setTick((t) => t + 1);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Ошибка импорта темы.');
    }
  };

  const openChatId = spidergramRuntime.getOpenWebChatId();
  const ownLook = uid !== 0n ? spidergramRuntime.circle.getLook(uid) : undefined;
  const circleJoined = uid !== 0n ? spidergramRuntime.circle.isJoined(uid) : false;
  const themes = spidergramRuntime.themes.listThemes();
  const activeThemeId = spidergramRuntime.themes.getActiveThemeId();

  const formatProgress = () => {
    const p = updateState.progress;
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
  };

  return (
        <div className="spider-modal-backdrop" onClick={onClose}>
          <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
            <div className="spider-modal-header">
              <h3 className="spider-modal-title">🕷 Spidergram Desktop</h3>
              <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
            </div>

            <div className="spider-row" style="gap:0.35rem;margin-bottom:0.85rem;justify-content:flex-start;flex-wrap:wrap;">
              {([
                ['ghost', '👻 Призрак'],
                ['premium', '✨ Для своих'],
                ['themes', '🎨 Темы'],
              ] as const).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={tab === id ? 'spider-btn' : 'spider-btn secondary'}
                  onClick={() => { setTab(id); setStatusMsg(''); }}
                >
                  {label}
                </button>
              ))}
            </div>

            {tab === 'ghost' && (
              <>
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
                          ? 'Чат в исключениях (призрак для него выключен).'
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
              </>
            )}

            {tab === 'premium' && (
              <>
                <div className="spider-row">
                  <div>
                    <strong>Премиум для пользователей Spidergram</strong>
                    <div className="spider-hint">
                      Статус, цвета имени/профиля, премиум-реакции, анимированные эмодзи, эффекты и обои для обоих видны всем, у кого стоит Spidergram.
                    </div>
                    <div className="spider-hint">
                      Статус круга: <strong>{circleJoined ? 'подключено' : 'ожидание подключения'}</strong>
                    </div>
                  </div>
                  <div style="display:flex;flex-direction:column;gap:0.3rem;align-items:flex-end;">
                    <button
                      type="button"
                      className={spidergramRuntime.circle.isEnabled() ? 'spider-btn' : 'spider-btn secondary'}
                      onClick={() => void spidergramRuntime.circle.setEnabled(!spidergramRuntime.circle.isEnabled())}
                    >
                      {spidergramRuntime.circle.isEnabled() ? 'Вкл' : 'Выкл'}
                    </button>
                    {spidergramRuntime.circle.isEnabled() && !circleJoined && uid !== 0n && (
                      <button
                        type="button"
                        className="spider-btn secondary"
                        onClick={() => void spidergramRuntime.circle.ensureJoined(uid, true).then((ok) => {
                          setStatusMsg(ok ? 'Устройство подключено к кругу Spidergram.' : 'Не удалось подключиться — проверьте связь с Telegram и Yandex Cloud.');
                          setTick((t) => t + 1);
                        })}
                      >
                        Подключить
                      </button>
                    )}
                  </div>
                </div>

                <div className="spider-section">
                  <div className="spider-section-title">Цвет имени (SpiderLook)</div>
                  <div className="spider-row" style="flex-wrap:wrap;justify-content:flex-start;">
                    {NAME_COLOR_LABELS.map((label, idx) => {
                      const val = idx - 1;
                      const active = (ownLook?.nameColor ?? -1) === val;
                      return (
                        <button
                          key={label}
                          type="button"
                          className={active ? 'spider-btn' : 'spider-btn secondary'}
                          onClick={() => void spidergramRuntime.setOwnSpiderLook({ nameColor: val })}
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="spider-section">
                  <div className="spider-section-title">Цвет профиля (SpiderLook)</div>
                  <div className="spider-row" style="flex-wrap:wrap;justify-content:flex-start;">
                    {NAME_COLOR_LABELS.map((label, idx) => {
                      const val = idx - 1;
                      const active = (ownLook?.profileColor ?? -1) === val;
                      return (
                        <button
                          key={`p-${label}`}
                          type="button"
                          className={active ? 'spider-btn' : 'spider-btn secondary'}
                          onClick={() => void spidergramRuntime.setOwnSpiderLook({ profileColor: val })}
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="spider-section">
                  <div className="spider-section-title">Локальные возможности (без Premium)</div>
                  <div className="spider-hint">
                    • Живые видеоаватарки в списке чатов и у сообщений<br />
                    • Метки Избранного: {uid !== 0n ? spidergramRuntime.tags.listAllTags(uid).length : 0} шт. (до 3 на сообщение)<br />
                    • Локальные папки (&gt;10): {uid !== 0n ? spidergramRuntime.folders.listLocalFolders(uid).length : 0} шт. (лимит 50)<br />
                    • Архив GIF (&gt;200): {uid !== 0n ? spidergramRuntime.gifs.count(uid) : 0} шт.
                  </div>
                </div>
              </>
            )}

            {tab === 'themes' && (
              <>
                <div className="spider-section">
                  <div className="spider-section-title">Импорт темы (.spidertheme)</div>
                  <div className="spider-row">
                    <input type="file" accept=".spidertheme,.zip" onChange={handleImportTheme} />
                    {activeThemeId && (
                      <button
                        type="button"
                        className="spider-btn secondary"
                        onClick={() => void spidergramRuntime.themes.activateTheme(undefined).then(() => setTick((t) => t + 1))}
                      >
                        Сбросить
                      </button>
                    )}
                  </div>
                  <div className="spider-hint">
                    Темы оформляют цвета, фон и пузыри, но никогда не могут скрыть или подделать значок шифрования.
                  </div>
                </div>

                <div className="spider-section">
                  <div className="spider-section-title">Установленные темы ({themes.length})</div>
                  {themes.length === 0 && (
                    <div className="spider-hint">Темы пока не импортированы.</div>
                  )}
                  {themes.map((th) => (
                    <div key={th.id} className="spider-row">
                      <span>
                        <strong>{th.name}</strong>
                        {th.author && <span className="spider-hint"> · {th.author}</span>}
                      </span>
                      <div style="display:flex;gap:0.35rem;">
                        <button
                          type="button"
                          className={activeThemeId === th.id ? 'spider-btn' : 'spider-btn secondary'}
                          onClick={() => void spidergramRuntime.themes.activateTheme(th.id).then(() => setTick((t) => t + 1))}
                        >
                          {activeThemeId === th.id ? 'Активна' : 'Применить'}
                        </button>
                        <button
                          type="button"
                          className="spider-btn danger"
                          onClick={() => void spidergramRuntime.themes.deleteTheme(th.id).then(() => setTick((t) => t + 1))}
                        >
                          ×
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}

            <div className="spider-section">
              <div className="spider-section-title">Обновление Spidergram Desktop</div>
              <div className="spider-row">
                <span className="spider-hint">
                  {updateState.hasUpdate && updateState.release
                    ? `Доступно: ${updateState.release.tagName} (у вас v${updateState.currentVersion})`
                    : `Версия v${updateState.currentVersion} (${updateState.isPortable ? 'portable' : 'установленная'})`}
                </span>
                <div style="display:flex;gap:0.35rem;">
                  {updateState.hasUpdate && updateState.canSelfUpdate && (
                    <button
                      type="button"
                      className="spider-btn"
                      disabled={updateState.installing}
                      onClick={() => void spidergramRuntime.installAvailableUpdate()}
                    >
                      {updateState.installing ? 'Обновление...' : 'Обновить'}
                    </button>
                  )}
                  <button
                    type="button"
                    className="spider-btn secondary"
                    disabled={updateState.checking || updateState.installing}
                    onClick={() => {
                      void spidergramRuntime.checkUpdates(false).then((res) => {
                        if (res.error) setStatusMsg(res.error);
                        else if (res.hasUpdate && res.release) setStatusMsg(`Доступна версия ${res.release.tagName}.`);
                        else setStatusMsg(`Установлена актуальная версия v${res.currentVersion}.`);
                      });
                    }}
                  >
                    {updateState.checking ? 'Проверка...' : 'Проверить'}
                  </button>
                </div>
              </div>
              {updateState.installing && updateState.progress && (
                <div>
                  <div className="spider-hint">{formatProgress()}</div>
                  <div className="spider-progress-track">
                    <div className="spider-progress-fill" style={`width:${updateState.progress.percent}%`} />
                  </div>
                </div>
              )}
              {updateState.error && (
                <div className="spider-hint" style="color:#f85149;">
                  {updateState.error}
                </div>
              )}
            </div>

            {statusMsg && (
              <div className="spider-hint" style="margin-top:0.5rem;color:var(--color-primary);">
                {statusMsg}
              </div>
            )}
          </div>
        </div>
  );
});

const SpiderGhostButton = () => {
  const [state, setState] = useState<GhostUiState>(() => spidergramRuntime.getGhostUiState());
  const [updateState, setUpdateState] = useState<SpiderUpdateUiState>(() => spidergramRuntime.getUpdateUiState());
  const [isModalOpen, setIsModalOpen] = useState(false);

  useEffect(() => {
    setState(spidergramRuntime.getGhostUiState());
    setUpdateState(spidergramRuntime.getUpdateUiState());
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getGhostUiState());
      setUpdateState(spidergramRuntime.getUpdateUiState());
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

  const title = state.enabled
    ? 'Режим призрака включён (клик — выкл, ПКМ — центр Spidergram)'
    : 'Режим призрака выключен (клик — вкл, ПКМ — центр Spidergram)';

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
        {updateState.hasUpdate && <span className="spider-update-dot" aria-hidden="true" />}
      </button>

      {isModalOpen && (
        <SpiderGhostModal onClose={() => setIsModalOpen(false)} />
      )}
    </span>
  );
};

export default memo(SpiderGhostButton);
