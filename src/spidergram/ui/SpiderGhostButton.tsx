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

type TabId = 'ghost' | 'premium' | 'music' | 'themes';

const NAME_COLOR_LABELS = ['По умолчанию', 'Красный', 'Оранжевый', 'Фиолетовый', 'Зелёный', 'Голубой', 'Синий', 'Розовый'];

const SpiderGhostButton = () => {
  const [state, setState] = useState<GhostUiState>(() => spidergramRuntime.getGhostUiState());
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [tab, setTab] = useState<TabId>('ghost');
  const [playlistName, setPlaylistName] = useState('');
  const [musicOrigin, setMusicOrigin] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [, setTick] = useState(0);

  useEffect(() => {
    setState(spidergramRuntime.getGhostUiState());
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getGhostUiState());
      setTick((t) => t + 1);
    });
  }, []);

  const uid = spidergramRuntime.getCurrentUserId();

  useEffect(() => {
    if (isModalOpen && uid !== 0n) {
      setMusicOrigin(spidergramRuntime.music.getOwnOrigin(uid));
    }
  }, [isModalOpen, uid]);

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

  const handleCreatePlaylist = async () => {
    if (!playlistName.trim() || uid === 0n) return;
    await spidergramRuntime.music.createPlaylist(uid, playlistName.trim());
    setPlaylistName('');
    setStatusMsg('Плейлист создан.');
    setTick((t) => t + 1);
  };

  const handleSaveOrigin = async () => {
    if (uid === 0n) return;
    const ok = await spidergramRuntime.music.setOwnOrigin(uid, musicOrigin);
    setStatusMsg(ok ? 'Сервер музыки сохранён.' : 'Неверный URL (нужен https://домен без пути и порта).');
  };

  const openChatId = spidergramRuntime.getOpenWebChatId();
  const title = state.enabled
    ? 'Режим призрака включён (клик — выкл, ПКМ — центр Spidergram)'
    : 'Режим призрака выключен (клик — вкл, ПКМ — центр Spidergram)';

  const ownLook = uid !== 0n ? spidergramRuntime.circle.getLook(uid) : undefined;
  const playlists = uid !== 0n ? spidergramRuntime.music.listPlaylists(uid) : [];
  const themes = spidergramRuntime.themes.listThemes();
  const activeThemeId = spidergramRuntime.themes.getActiveThemeId();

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
              <h3 className="spider-modal-title">🕷 Spidergram Desktop</h3>
              <button type="button" className="spider-modal-close" onClick={() => setIsModalOpen(false)} aria-label="Закрыть">×</button>
            </div>

            <div className="spider-row" style="gap:0.35rem;margin-bottom:0.85rem;justify-content:flex-start;flex-wrap:wrap;">
              {([
                ['ghost', '👻 Призрак'],
                ['premium', '✨ Для своих'],
                ['music', '🎵 Музыка'],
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
                      Статус, цвета имени/профиля, премиум-реакции и эффекты видны всем, у кого установлен Spidergram.
                    </div>
                  </div>
                  <button
                    type="button"
                    className={spidergramRuntime.circle.isEnabled() ? 'spider-btn' : 'spider-btn secondary'}
                    onClick={() => void spidergramRuntime.circle.setEnabled(!spidergramRuntime.circle.isEnabled())}
                  >
                    {spidergramRuntime.circle.isEnabled() ? 'Вкл' : 'Выкл'}
                  </button>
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
                  <div className="spider-section-title">Локальные возможности (без Premium)</div>
                  <div className="spider-hint">
                    • Метки Избранного: {uid !== 0n ? spidergramRuntime.tags.listAllTags(uid).length : 0} шт. (до 3 на сообщение)<br />
                    • Локальные папки (&gt;10): {uid !== 0n ? spidergramRuntime.folders.listLocalFolders(uid).length : 0} шт. (лимит 50)<br />
                    • Архив GIF (&gt;200): {uid !== 0n ? spidergramRuntime.gifs.count(uid) : 0} шт.
                  </div>
                </div>
              </>
            )}

            {tab === 'music' && (
              <>
                <div className="spider-section">
                  <div className="spider-section-title">Плейлисты ({playlists.length})</div>
                  {playlists.length === 0 && (
                    <div className="spider-hint">Пока нет плейлистов. Создайте первый ниже.</div>
                  )}
                  {playlists.map((pl) => (
                    <div key={pl.id} className="spider-row">
                      <span>{pl.name} <span className="spider-hint">({pl.tracks.length} треков)</span></span>
                      <button
                        type="button"
                        className="spider-btn danger"
                        onClick={() => void spidergramRuntime.music.deletePlaylist(uid, pl.id).then(() => setTick((t) => t + 1))}
                      >
                        Удалить
                      </button>
                    </div>
                  ))}
                  <div className="spider-row" style="margin-top:0.5rem;">
                    <input
                      type="text"
                      className="spider-input"
                      placeholder="Название плейлиста..."
                      value={playlistName}
                      onInput={(e) => setPlaylistName((e.target as HTMLInputElement).value)}
                    />
                    <button type="button" className="spider-btn" onClick={handleCreatePlaylist}>Создать</button>
                  </div>
                </div>

                <div className="spider-section">
                  <div className="spider-section-title">Свой сервер музыки (SpiderOwnMusic)</div>
                  <div className="spider-row">
                    <input
                      type="text"
                      className="spider-input"
                      placeholder="https://music.example.com"
                      value={musicOrigin}
                      onInput={(e) => setMusicOrigin((e.target as HTMLInputElement).value)}
                    />
                    <button type="button" className="spider-btn secondary" onClick={handleSaveOrigin}>Сохранить</button>
                  </div>
                  <div className="spider-hint">
                    Используется только по вашему явному запросу, никогда автоматически.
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

            {statusMsg && (
              <div className="spider-hint" style="margin-top:0.5rem;color:var(--color-primary);">
                {statusMsg}
              </div>
            )}
          </div>
        </div>
      )}
    </span>
  );
};

export default memo(SpiderGhostButton);
