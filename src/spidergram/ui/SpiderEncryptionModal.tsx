import { memo, useEffect, useState } from '../../lib/teact/teact';

import type { ApiPeer } from '../../api/types';
import { DEVICE_STATE_PENDING, DEVICE_STATE_REJECTED, DEVICE_STATE_TRUSTED } from '../engine/auto';
import {
  NOTIFY_INHERIT,
  NOTIFY_NAME_AND_TEXT,
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
  OVERRIDE_INHERIT,
  OVERRIDE_OFF,
  OVERRIDE_ON,
  type SecurityChatOverride,
} from '../engine/securityPrefs';
import {
  type SpiderChatUiState,
  spidergramRuntime,
  type SpiderUpdateUiState,
} from '../runtime/spidergramRuntime';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  threadId?: number | string;
  peer?: ApiPeer;
  onClose: () => void;
};

/** Unified "Защита чата" screen (A6), matching Android SpiderEncryptionActivity layout and order. */
const SpiderEncryptionModal = ({ chatId, threadId, peer, onClose }: OwnProps) => {
  const [state, setState] = useState<SpiderChatUiState>(() => spidergramRuntime.getChatUiState(chatId, threadId));
  const [updateState, setUpdateState] = useState<SpiderUpdateUiState>(() => spidergramRuntime.getUpdateUiState());
  const [chatOv, setChatOv] = useState<SecurityChatOverride>(() => spidergramRuntime.getSecurityChatOverride(chatId));
  const [chatEff, setChatEff] = useState(() => spidergramRuntime.getSecurityEffective(chatId));
  const [importInput, setImportInput] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [showExport, setShowExport] = useState(false);
  const [confirmMaxOff, setConfirmMaxOff] = useState(false);
  const [pendingMaxVal, setPendingMaxVal] = useState<number>(OVERRIDE_INHERIT);

  const sync = () => {
    setState(spidergramRuntime.getChatUiState(chatId, threadId));
    setUpdateState(spidergramRuntime.getUpdateUiState());
    setChatOv(spidergramRuntime.getSecurityChatOverride(chatId));
    setChatEff(spidergramRuntime.getSecurityEffective(chatId));
  };

  useEffect(() => {
    sync();
    return spidergramRuntime.subscribeUi(sync);
  }, [chatId, threadId]);

  const handleToggle = async () => {
    const res = await spidergramRuntime.toggleChatEncryption(chatId, threadId, peer);
    if (res.blockedByAlwaysEncrypt && res.message) {
      setStatusMsg(res.message);
    }
  };

  const handleToggleNoCopy = async () => {
    const res = await spidergramRuntime.toggleNoCopy(chatId, peer);
    setStatusMsg(res.message);
  };

  const applyChatOverride = async (patch: Partial<SecurityChatOverride>) => {
    const next = { ...chatOv, ...patch };
    setChatOv(next);
    await spidergramRuntime.setSecurityChatOverride(chatId, next);
  };

  const handleMaxOverrideChange = (val: number) => {
    const globalMax = spidergramRuntime.getSecurityGlobal().maxProtection;
    const disabling = chatEff.maxProtection && (val === OVERRIDE_OFF || (val === OVERRIDE_INHERIT && !globalMax));
    if (disabling) {
      setPendingMaxVal(val);
      setConfirmMaxOff(true);
    } else {
      void applyChatOverride({ maxProtection: val });
    }
  };

  const handleImport = async () => {
    if (!importInput.trim()) return;
    const ok = await spidergramRuntime.importManualKey(chatId, importInput.trim());
    if (ok) {
      setImportInput('');
      setStatusMsg('Ключ импортирован.');
    } else {
      setStatusMsg('Неверный формат ключа (ожидается spidergram1:...).');
    }
  };

  const handleRotate = async () => {
    const ok = await spidergramRuntime.rotateChatKey(chatId);
    setStatusMsg(ok ? 'Ключ чата сменён и разослан доверенным устройствам.' : 'Не удалось сменить ключ.');
  };

  const handlePingRelay = async () => {
    setStatusMsg('Проверка запасного канала...');
    const ok = await spidergramRuntime.pingRelay();
    setStatusMsg(ok ? 'Запасной канал отвечает.' : 'Запасной канал недоступен.');
  };

  const handleCheckUpdate = async () => {
    setStatusMsg('');
    const res = await spidergramRuntime.checkUpdates(false);
    if (res.error) {
      setStatusMsg(res.error);
    } else if (res.hasUpdate && res.release) {
      setStatusMsg(`Доступна новая версия ${res.release.tagName}.`);
    } else {
      setStatusMsg(`Установлена актуальная версия v${res.currentVersion}.`);
    }
  };

  const handleSendHistory = async (targetDevKey: string) => {
    setStatusMsg('Шифрование и отправка истории...');
    const ok = await spidergramRuntime.sendOwnHistoryTransfer(chatId, targetDevKey);
    setStatusMsg(ok
      ? 'История зашифрована и отправлена в «Избранное» для нового устройства.'
      : 'Не удалось отправить историю.');
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(() => {
      setStatusMsg(`${label} скопирован.`);
    });
  };

  const pendingDevices = state.devices.filter((d) => d.state === DEVICE_STATE_PENDING && !d.isSelf);
  const maxLocked = chatEff.maxProtection;

  return (
    <div className="spider-modal-backdrop" onClick={onClose}>
      <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
        <div className="spider-modal-header">
          <h3 className="spider-modal-title">🔒 Защита чата</h3>
          <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
        </div>

        {/* 1. Encryption status + device code + backup channel */}
        <div className="spider-row">
          <div>
            <strong>{state.isSendingEncrypted ? 'Шифрование включено' : state.hasKey ? 'Шифрование на паузе' : 'Шифрование выключено'}</strong>
            <div className="spider-hint">
              Запасной канал: {state.relayStatus.reachable ? 'на связи' : 'нет ответа'}
              {' · '}
              Telegram: {state.telegramConnected ? 'подключён' : 'офлайн'}
            </div>
          </div>
          <button type="button" className="spider-btn" onClick={() => void handleToggle()}>
            {state.isSendingEncrypted ? 'Выключить' : 'Включить'}
          </button>
        </div>

        {state.peerOutdatedConfirmWarning && (
          <div className="spider-hint" style="color:#e65100;margin-bottom:0.5rem;">
            ⚠️ Собеседник на старой версии Spidergram — попросите обновиться, чтобы новые устройства ждали подтверждения.
          </div>
        )}

        {/* 2. Pending 1-tap approvals & own-device history transfer offers */}
        {pendingDevices.length > 0 && (
          <div className="spider-section">
            <div className="spider-section-title">Ждут подтверждения ({pendingDevices.length})</div>
            {pendingDevices.map((dev) => (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-row">
                  <span>Новое устройство (пользователь {dev.userId.toString()})</span>
                  <span className="spider-device-badge pending">Ждёт</span>
                </div>
                <div className="spider-code-box">{dev.fullCode}</div>
                <div className="spider-row" style="margin-top:0.45rem;justify-content:flex-end;">
                  <button
                    type="button"
                    className="spider-btn"
                    onClick={() => void spidergramRuntime.approveDevice(chatId, dev.deviceKey)}
                  >
                    Подтвердить
                  </button>
                  <button
                    type="button"
                    className="spider-btn danger"
                    onClick={() => void spidergramRuntime.rejectDevice(chatId, dev.deviceKey)}
                  >
                    Отклонить
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {state.historyOffers.length > 0 && (
          <div className="spider-section">
            <div className="spider-section-title">Новое ваше устройство</div>
            {state.historyOffers.map((dev) => (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-hint" style="margin-bottom:0.35rem;">
                  Открыть на новом устройстве старые сообщения? Код: <strong>{dev.code}</strong>
                </div>
                <div className="spider-row" style="justify-content:flex-end;">
                  <button
                    type="button"
                    className="spider-btn"
                    onClick={() => void handleSendHistory(dev.deviceKey)}
                  >
                    Открыть старые сообщения
                  </button>
                  <button
                    type="button"
                    className="spider-btn secondary"
                    onClick={() => void spidergramRuntime.dismissHistoryOffer(chatId, dev.deviceKey)}
                  >
                    Позже
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* 3. Per-chat A5 security switches */}
        <div className="spider-section">
          <div className="spider-section-title">Защита в этом чате</div>

          <div className="spider-row">
            <span><strong>Максимальная защита</strong></span>
            <select
              className="spider-input"
              style="width:auto;"
              value={String(chatOv.maxProtection)}
              onChange={(e) => handleMaxOverrideChange(Number((e.target as HTMLSelectElement).value))}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={chatOv.maxProtection === OVERRIDE_INHERIT}>Как в общих настройках</option>
              <option value={String(OVERRIDE_ON)} selected={chatOv.maxProtection === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={chatOv.maxProtection === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          {confirmMaxOff && (
            <div className="spider-device-card" style="margin-bottom:0.5rem;">
              <div style="font-weight:600;margin-bottom:0.25rem;">Выключить максимальную защиту для чата?</div>
              <div className="spider-row" style="justify-content:flex-end;">
                <button type="button" className="spider-btn secondary" onClick={() => setConfirmMaxOff(false)}>
                  Отмена
                </button>
                <button
                  type="button"
                  className="spider-btn danger"
                  onClick={() => {
                    setConfirmMaxOff(false);
                    void applyChatOverride({ maxProtection: pendingMaxVal });
                  }}
                >
                  Выключить
                </button>
              </div>
            </div>
          )}

          <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
            <span>Всегда шифровать</span>
            <select
              className="spider-input"
              style="width:auto;"
              disabled={maxLocked}
              value={String(maxLocked ? OVERRIDE_ON : chatOv.alwaysEncrypt)}
              onChange={(e) => void applyChatOverride({ alwaysEncrypt: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.alwaysEncrypt === OVERRIDE_INHERIT}>Как в общих настройках</option>
              <option value={String(OVERRIDE_ON)} selected={maxLocked || chatOv.alwaysEncrypt === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={!maxLocked && chatOv.alwaysEncrypt === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
            <span>Запретить снимки экрана</span>
            <select
              className="spider-input"
              style="width:auto;"
              disabled={maxLocked}
              value={String(maxLocked ? OVERRIDE_ON : chatOv.noScreenshots)}
              onChange={(e) => void applyChatOverride({ noScreenshots: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.noScreenshots === OVERRIDE_INHERIT}>Как в общих настройках</option>
              <option value={String(OVERRIDE_ON)} selected={maxLocked || chatOv.noScreenshots === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={!maxLocked && chatOv.noScreenshots === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
            <span>Уведомления</span>
            <select
              className="spider-input"
              style="width:auto;"
              disabled={maxLocked}
              value={String(maxLocked ? NOTIFY_NOTHING : chatOv.notifyMode)}
              onChange={(e) => void applyChatOverride({ notifyMode: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(NOTIFY_INHERIT)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_INHERIT}>Как в общих настройках</option>
              <option value={String(NOTIFY_NAME_AND_TEXT)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_NAME_AND_TEXT}>Имя и текст</option>
              <option value={String(NOTIFY_NAME_ONLY)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_NAME_ONLY}>Только имя</option>
              <option value={String(NOTIFY_NOTHING)} selected={maxLocked || chatOv.notifyMode === NOTIFY_NOTHING}>Ничего</option>
            </select>
          </div>

          {state.isPrivateChat && (
            <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
              <div>
                <span>Подтверждать новые устройства</span>
                {state.confirmByPeer && (
                  <div className="spider-hint">Включено собеседником</div>
                )}
              </div>
              <select
                className="spider-input"
                style="width:auto;"
                disabled={maxLocked}
                value={String(maxLocked ? OVERRIDE_ON : chatOv.confirmNewDevices)}
                onChange={(e) => void applyChatOverride({ confirmNewDevices: Number((e.target as HTMLSelectElement).value) })}
              >
                <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.confirmNewDevices === OVERRIDE_INHERIT}>Как в общих настройках</option>
                <option value={String(OVERRIDE_ON)} selected={maxLocked || chatOv.confirmNewDevices === OVERRIDE_ON}>Включено</option>
                <option value={String(OVERRIDE_OFF)} selected={!maxLocked && chatOv.confirmNewDevices === OVERRIDE_OFF}>Выключено</option>
              </select>
            </div>
          )}
        </div>

        {/* 4. Forbid copying (DM only) */}
        {state.isPrivateChat && (
          <div className="spider-section">
            <div className="spider-row">
              <div>
                <strong>Запретить копирование</strong>
                <div className="spider-hint">
                  {state.isNoCopyProtected
                    ? `Включено${state.noCopyByMe && state.noCopyByThem ? ' обоими' : state.noCopyByMe ? ' вами' : ' собеседником'} · действует у обоих`
                    : 'Действует у обоих · запрещает копирование, пересылку и снимки экрана'}
                </div>
                {state.noCopyByMe && !state.peerSupportsNoCopy && state.devices.length > 1 && (
                  <div className="spider-hint" style="color:#e65100;">
                    Собеседнику нужно обновить Spidergram: в старой версии запрет у него не сработает.
                  </div>
                )}
              </div>
              <button
                type="button"
                className={state.noCopyByMe ? 'spider-btn danger' : 'spider-btn secondary'}
                onClick={() => void handleToggleNoCopy()}
              >
                {state.noCopyByMe ? 'Снять мой запрет' : 'Запретить'}
              </button>
            </div>
          </div>
        )}

        {/* 5. Devices in chat */}
        <div className="spider-section">
          <div className="spider-section-title">Устройства в чате ({state.devices.length})</div>
          <div className="spider-code-box" style="margin-bottom:0.4rem;">{state.myFullCode}</div>
          <div className="spider-row" style="margin-bottom:0.55rem;">
            <span className="spider-hint">Код этого компьютера</span>
            <button type="button" className="spider-btn secondary" onClick={() => copyText(state.myFullCode, 'Код')}>
              Копировать
            </button>
          </div>
          {state.devices.filter((d) => !d.isSelf && d.state !== DEVICE_STATE_PENDING).map((dev) => {
            const badgeClass = dev.state === DEVICE_STATE_TRUSTED ? 'trusted' : 'rejected';
            const badgeText = dev.state === DEVICE_STATE_TRUSTED
              ? (dev.verified ? 'Код сверен' : 'Подключено')
              : 'Отклонено';

            return (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-row">
                  <span>Пользователь {dev.userId.toString()}</span>
                  <span className={`spider-device-badge ${badgeClass}`}>{badgeText}</span>
                </div>
                <div className="spider-code-box">{dev.fullCode}</div>
                {dev.state !== DEVICE_STATE_REJECTED && (
                  <div className="spider-row" style="margin-top:0.45rem;justify-content:flex-end;">
                    {!dev.verified && (
                      <button
                        type="button"
                        className="spider-btn"
                        onClick={() => void spidergramRuntime.approveDevice(chatId, dev.deviceKey)}
                      >
                        Код сверен
                      </button>
                    )}
                    <button
                      type="button"
                      className="spider-btn danger"
                      onClick={() => void spidergramRuntime.rejectDevice(chatId, dev.deviceKey)}
                    >
                      Отклонить
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* 6. Rare actions at bottom */}
        <div className="spider-section">
          <div className="spider-section-title">Дополнительно</div>
          {state.keyFingerprint && (
            <div className="spider-row">
              <span>Ключ: <code>{state.keyFingerprint}</code></span>
              <div style="display:flex;gap:0.35rem;">
                <button type="button" className="spider-btn secondary" onClick={() => setShowExport(!showExport)}>
                  {showExport ? 'Скрыть' : 'Экспорт'}
                </button>
                <button type="button" className="spider-btn secondary" onClick={() => void handleRotate()}>
                  Сменить ключ
                </button>
              </div>
            </div>
          )}
          {showExport && state.keyExport && (
            <div style="margin-bottom:0.5rem;">
              <div className="spider-code-box">{state.keyExport}</div>
              <button
                type="button"
                className="spider-btn secondary"
                style="margin-top:0.3rem;"
                onClick={() => copyText(state.keyExport!, 'Ключ')}
              >
                Скопировать ключ
              </button>
            </div>
          )}
          <div className="spider-row">
            <input
              type="text"
              className="spider-input"
              placeholder="Импорт ключа spidergram1:..."
              value={importInput}
              onInput={(e) => setImportInput((e.target as HTMLInputElement).value)}
            />
            <button type="button" className="spider-btn secondary" onClick={() => void handleImport()}>Импорт</button>
          </div>
          <div className="spider-row">
            <span className="spider-hint">Spidergram Desktop v{updateState.currentVersion}</span>
            <div style="display:flex;gap:0.35rem;">
              <button type="button" className="spider-btn secondary" onClick={() => void handlePingRelay()}>
                Запасной канал
              </button>
              <button type="button" className="spider-btn secondary" onClick={() => void handleCheckUpdate()}>
                Обновления
              </button>
            </div>
          </div>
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

export default memo(SpiderEncryptionModal);
