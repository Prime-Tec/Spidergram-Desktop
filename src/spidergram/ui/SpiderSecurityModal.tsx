import { memo, useEffect, useState } from '../../lib/teact/teact';

import {
  NOTIFY_NAME_AND_TEXT,
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
  type SecurityGlobalConfig,
} from '../engine/securityPrefs';
import { spidergramRuntime } from '../runtime/spidergramRuntime';
import SpiderBackupModal from './SpiderBackupModal';
import SpiderEncryptionModal from './SpiderEncryptionModal';
import { SpiderGhostModal } from './SpiderGhostButton';

import './spidergram.css';

type OwnProps = {
  onClose: () => void;
};

const SpiderSecurityModal = ({ onClose }: OwnProps) => {
  const [globalCfg, setGlobalCfg] = useState<SecurityGlobalConfig>(() => spidergramRuntime.getSecurityGlobal());
  const [summary, setSummary] = useState(() => spidergramRuntime.getSecurityStatusSummary());
  const [chats, setChats] = useState(() => spidergramRuntime.listEnabledWebChats());
  const [ghostOn, setGhostOn] = useState(() => spidergramRuntime.getGhostUiState().enabled);
  const [showBackup, setShowBackup] = useState(false);
  const [showGhost, setShowGhost] = useState(false);
  const [showNoCopyList, setShowNoCopyList] = useState(false);
  const [openChatId, setOpenChatId] = useState<string | undefined>(undefined);
  const [confirmMaxOff, setConfirmMaxOff] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  const sync = () => {
    setGlobalCfg(spidergramRuntime.getSecurityGlobal());
    setSummary(spidergramRuntime.getSecurityStatusSummary());
    setChats(spidergramRuntime.listEnabledWebChats());
    setGhostOn(spidergramRuntime.getGhostUiState().enabled);
  };

  useEffect(() => {
    sync();
    return spidergramRuntime.subscribeUi(sync);
  }, []);

  const updateGlobal = async (patch: Partial<SecurityGlobalConfig>) => {
    if (summary.isStandbyWindow) return;
    const next = { ...globalCfg, ...patch };
    setGlobalCfg(next);
    await spidergramRuntime.setSecurityGlobal(next);
  };

  const handleToggleMaxProtection = () => {
    if (!globalCfg.maxProtection) {
      // Turning ON is immediate; underlying personal values remain preserved.
      void updateGlobal({ maxProtection: true });
    } else {
      setConfirmMaxOff(true);
    }
  };

  const confirmDisableMaxProtection = () => {
    setConfirmMaxOff(false);
    void updateGlobal({ maxProtection: false });
  };

  const handleQuickBackup = async () => {
    if (!summary.hasRecoveryCode) {
      setShowBackup(true);
      return;
    }
    setStatusMsg('Создание копии...');
    const res = await spidergramRuntime.createBackupNow(true);
    setStatusMsg(res.ok ? `Копия создана (${res.recordsCount} сообщ.).` : (res.error || 'Не удалось создать копию.'));
  };

  const privateChats = chats.filter((c) => c.isPrivate);
  const noCopyEnabledCount = privateChats.filter((c) => c.noCopyByMe || c.noCopyByThem).length;
  const locked = globalCfg.maxProtection;
  const effNotify = locked ? NOTIFY_NOTHING : globalCfg.notifyMode;

  if (showBackup) {
    return <SpiderBackupModal onClose={() => { setShowBackup(false); sync(); }} />;
  }
  if (showGhost) {
    return <SpiderGhostModal onClose={() => { setShowGhost(false); sync(); }} />;
  }
  if (openChatId) {
    return <SpiderEncryptionModal chatId={openChatId} onClose={() => { setOpenChatId(undefined); sync(); }} />;
  }

  return (
    <div className="spider-modal-backdrop" onClick={onClose}>
      <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
        <div className="spider-modal-header">
          <h3 className="spider-modal-title">🔒 Защита и копия</h3>
          <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
        </div>

        {summary.isStandbyWindow && (
          <div className="spider-notice is-warn">
            Ключ активен в другом окне приложения. Настройки защиты можно изменить только в основном окне.
          </div>
        )}

        {/* 1. Status card */}
        <div className="spider-device-card" style="text-align:center;margin-bottom:0.75rem;">
          <div style="font-size:1.05rem;font-weight:700;margin-bottom:0.35rem;">{summary.headline}</div>
          {summary.archiveError ? (
            <div className="spider-hint" style="color:#c62828;">
              Локальный архив временно недоступен ({summary.archiveError}). Старые ключи сохранены до восстановления хранилища.
            </div>
          ) : summary.pendingTotal > 0 ? (
            <button
              type="button"
              className="spider-btn"
              onClick={() => {
                const first = chats.find((c) => c.pending > 0);
                if (first) setOpenChatId(first.webChatId);
              }}
            >
              Подтвердить устройство
            </button>
          ) : summary.backupFoundInSavedMessages ? (
            <div style="display:flex;gap:0.45rem;justify-content:center;">
              <button type="button" className="spider-btn" onClick={() => setShowBackup(true)}>
                Восстановить копию
              </button>
              <button
                type="button"
                className="spider-btn secondary"
                onClick={() => void spidergramRuntime.dismissRestorePrompt()}
              >
                Не сейчас
              </button>
            </div>
          ) : !summary.hasRecoveryCode || !summary.hasBackup ? (
            <button type="button" className="spider-btn" onClick={() => setShowBackup(true)}>
              {summary.hasRecoveryCode ? 'Создать первую копию' : 'Настроить копию'}
            </button>
          ) : summary.needsAttention ? (
            <button type="button" className="spider-btn" onClick={() => void handleQuickBackup()}>
              Создать копию сейчас
            </button>
          ) : (
            <div className="spider-hint">Архив и защита работают в обычном режиме</div>
          )}
        </div>

        {/* 2. Backup */}
        <div className="spider-section">
          <div className="spider-section-title">Резервная копия</div>
          <div className="spider-row">
            <div>
              <strong>{summary.hasBackup ? 'Последняя копия' : 'Копия ещё не создавалась'}</strong>
              <div className="spider-hint">
                {summary.hasBackup
                  ? new Date(summary.lastBackupAt * 1000).toLocaleString('ru-RU')
                  : 'Настройте 30-значный код от копии, чтобы не потерять переписки.'}
              </div>
            </div>
            <div style="display:flex;gap:0.35rem;">
              <button type="button" className="spider-btn" onClick={() => void handleQuickBackup()}>
                Создать
              </button>
              <button type="button" className="spider-btn secondary" onClick={() => setShowBackup(true)}>
                Настроить
              </button>
            </div>
          </div>
        </div>

        {/* 3. In encrypted chats (A5 switches) */}
        <div className="spider-section">
          <div className="spider-section-title">В шифрованных чатах</div>

          <div className="spider-row">
            <div>
              <strong>Максимальная защита</strong>
              <div className="spider-hint">Включает всё ниже и скрывает уведомления</div>
            </div>
            <input
              type="checkbox"
              checked={globalCfg.maxProtection}
              onChange={handleToggleMaxProtection}
            />
          </div>

          {confirmMaxOff && (
            <div className="spider-device-card" style="margin-bottom:0.6rem;">
              <div style="font-weight:600;margin-bottom:0.3rem;">Выключить максимальную защиту?</div>
              <div className="spider-hint" style="margin-bottom:0.45rem;">
                Вернутся ваши прежние настройки каждого переключателя.
              </div>
              <div className="spider-row" style="justify-content:flex-end;">
                <button type="button" className="spider-btn secondary" onClick={() => setConfirmMaxOff(false)}>
                  Отмена
                </button>
                <button type="button" className="spider-btn danger" onClick={confirmDisableMaxProtection}>
                  Выключить
                </button>
              </div>
            </div>
          )}

          <div className="spider-row" style={locked ? 'opacity:0.55;' : undefined}>
            <div>
              <strong>Всегда шифровать</strong>
              <div className="spider-hint">
                {locked ? 'Включено максимальной защитой' : 'Не даст случайно отправить обычным текстом'}
              </div>
            </div>
            <input
              type="checkbox"
              disabled={locked}
              checked={locked || globalCfg.alwaysEncrypt}
              onChange={() => void updateGlobal({ alwaysEncrypt: !globalCfg.alwaysEncrypt })}
            />
          </div>

          <div className="spider-row" style={locked ? 'opacity:0.55;' : undefined}>
            <div>
              <strong>Запретить снимки экрана</strong>
              <div className="spider-hint">
                {locked ? 'Включено максимальной защитой' : 'Скрывает окно чата от скриншотов и записи экрана'}
              </div>
            </div>
            <input
              type="checkbox"
              disabled={locked}
              checked={locked || globalCfg.noScreenshots}
              onChange={() => void updateGlobal({ noScreenshots: !globalCfg.noScreenshots })}
            />
          </div>

          <div className="spider-row" style={locked ? 'opacity:0.55;' : undefined}>
            <div>
              <strong>Уведомления</strong>
              <div className="spider-hint">
                {locked ? 'Включено максимальной защитой' : 'Что показывать в уведомлениях из шифрованных чатов'}
              </div>
            </div>
            <select
              className="spider-input"
              style="width:auto;"
              disabled={locked}
              value={String(effNotify)}
              onChange={(e) => void updateGlobal({ notifyMode: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(NOTIFY_NAME_AND_TEXT)} selected={effNotify === NOTIFY_NAME_AND_TEXT}>Имя и текст</option>
              <option value={String(NOTIFY_NAME_ONLY)} selected={effNotify === NOTIFY_NAME_ONLY}>Только имя</option>
              <option value={String(NOTIFY_NOTHING)} selected={effNotify === NOTIFY_NOTHING}>Ничего</option>
            </select>
          </div>

          <div className="spider-row" style={locked ? 'opacity:0.55;' : undefined}>
            <div>
              <strong>Подтверждать новые устройства</strong>
              <div className="spider-hint">
                {locked ? 'Включено максимальной защитой' : 'Новые устройства в личке ждут вашего нажатия'}
              </div>
            </div>
            <input
              type="checkbox"
              disabled={locked}
              checked={locked || globalCfg.confirmNewDevices}
              onChange={() => void updateGlobal({ confirmNewDevices: !globalCfg.confirmNewDevices })}
            />
          </div>
        </div>

        {/* 4. Forbid copying (per-chat DM list only — NO global toggle!) */}
        <div className="spider-section">
          <div className="spider-row">
            <div>
              <strong>Запретить копирование</strong>
              <div className="spider-hint">
                Включено в личных чатах: {noCopyEnabledCount} · действует у обоих
              </div>
            </div>
            <button
              type="button"
              className="spider-btn secondary"
              onClick={() => setShowNoCopyList(!showNoCopyList)}
            >
              {showNoCopyList ? 'Скрыть' : 'Чаты'}
            </button>
          </div>
          {showNoCopyList && (
            <div style="margin-top:0.4rem;">
              {privateChats.length === 0 && (
                <div className="spider-hint">Пока нет шифрованных личных чатов.</div>
              )}
              {privateChats.map((c) => (
                <div key={c.webChatId} className="spider-row">
                  <span>Чат {c.webChatId}</span>
                  <button
                    type="button"
                    className={c.noCopyByMe ? 'spider-btn danger' : 'spider-btn secondary'}
                    onClick={() => void spidergramRuntime.toggleNoCopy(c.webChatId).then((r) => {
                      setStatusMsg(r.message);
                      sync();
                    })}
                  >
                    {c.noCopyByMe ? 'Снять мой запрет' : 'Запретить'}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 5. Ghost mode */}
        <div className="spider-section">
          <div className="spider-row">
            <div>
              <strong>Режим призрака</strong>
              <div className="spider-hint">{ghostOn ? 'Включён' : 'Выключен'}</div>
            </div>
            <button type="button" className="spider-btn secondary" onClick={() => setShowGhost(true)}>
              Настроить
            </button>
          </div>
        </div>

        {/* 6. My devices */}
        <div className="spider-section">
          <div className="spider-section-title">Мои устройства</div>
          <div className="spider-code-box">{summary.myFullCode}</div>
          <div className="spider-row" style="margin-top:0.35rem;">
            <span className="spider-hint">Код этого компьютера</span>
            <button
              type="button"
              className="spider-btn secondary"
              onClick={() => void navigator.clipboard?.writeText(summary.myFullCode).then(() => setStatusMsg('Код скопирован.'))}
            >
              Копировать
            </button>
          </div>
          {summary.showCodeFormatNotice && (
            <div className="spider-hint">
              Код устройства обновился, прежние сверки сохранены.
            </div>
          )}
        </div>

        {/* 7. Encrypted chats */}
        <div className="spider-section">
          <div className="spider-section-title">Шифрованные чаты ({chats.length})</div>
          {chats.length === 0 && (
            <div className="spider-hint">Пока нет чатов с шифрованием Spidergram.</div>
          )}
          {chats.map((c) => (
            <div key={c.webChatId} className="spider-row">
              <span>
                🔒 Чат {c.webChatId} {c.pending > 0 ? `(⏳ ${c.pending})` : ''}
              </span>
              <button
                type="button"
                className="spider-btn secondary"
                onClick={() => setOpenChatId(c.webChatId)}
              >
                Защита чата
              </button>
            </div>
          ))}
        </div>

        {statusMsg && (
          <div className="spider-hint" style="margin-top:0.5rem;color:var(--color-primary);">
            {statusMsg}
          </div>
        )}
      </div>
    </div>
  );
};

export default memo(SpiderSecurityModal);
