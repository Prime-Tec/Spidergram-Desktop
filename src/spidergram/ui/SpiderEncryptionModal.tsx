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
import type { V2WaitingPeer } from '../v2';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  threadId?: number | string;
  peer?: ApiPeer;
  onClose: () => void;
};

function formatDaysNoun(days: number): string {
  const mod100 = Math.abs(days) % 100;
  const mod10 = mod100 % 10;
  if (mod100 >= 11 && mod100 <= 14) return 'дн.';
  if (mod10 === 1) return 'дн.';
  return 'дн.';
}

function waitingPeerLine(p: V2WaitingPeer): string {
  const label = `Пользователь ${p.userId.toString()}`;
  if (p.silentOver10Days) {
    return `${label} (код ${p.code}) — молчит ${p.silentDays} дн.`;
  }
  if (p.missingPreKey) {
    return `${label} (код ${p.code}) — ещё не выходил на связь`;
  }
  return `${label} (код ${p.code}) — старая версия`;
}

/** Unified "Защита чата" screen (A6 + Release B v2), word-for-word parity with Android SpiderEncryptionActivity. */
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
  const [confirmDisablePeer, setConfirmDisablePeer] = useState<V2WaitingPeer | undefined>(undefined);
  const [confirmAdminHistoryDev, setConfirmAdminHistoryDev] = useState<{ deviceKey: string; label: string; code: string } | undefined>(undefined);
  const [postApproveHistoryOffer, setPostApproveHistoryOffer] = useState<{ deviceKey: string; label: string; code: string } | undefined>(undefined);
  const [confirmForgetKeys, setConfirmForgetKeys] = useState(false);
  const [confirmCreateKey, setConfirmCreateKey] = useState(false);

  const [adminNotice, setAdminNotice] = useState(() => spidergramRuntime.getLastAdminHistoryNotice());

  const sync = () => {
    setState(spidergramRuntime.getChatUiState(chatId, threadId));
    setUpdateState(spidergramRuntime.getUpdateUiState());
    setChatOv(spidergramRuntime.getSecurityChatOverride(chatId));
    setChatEff(spidergramRuntime.getSecurityEffective(chatId));
    setAdminNotice(spidergramRuntime.getLastAdminHistoryNotice());
  };

  useEffect(() => {
    sync();
    return spidergramRuntime.subscribeUi(sync);
  }, [chatId, threadId]);

  /** Settings belong to the window that owns the account, so elsewhere the click only explains the refusal. */
  const isBlockedInStandby = () => {
    if (!state.isStandbyWindow) return false;
    setStatusMsg(state.standbyText);
    return true;
  };

  const handleToggle = async () => {
    if (isBlockedInStandby()) return;
    const res = await spidergramRuntime.toggleChatEncryption(chatId, threadId, peer);
    if (res.blockedByAlwaysEncrypt && res.message) {
      setStatusMsg(res.message);
    }
  };

  const handleToggleNoCopy = async () => {
    if (isBlockedInStandby()) return;
    const res = await spidergramRuntime.toggleNoCopy(chatId, peer);
    setStatusMsg(res.message);
  };

  const applyChatOverride = async (patch: Partial<SecurityChatOverride>) => {
    if (isBlockedInStandby()) return;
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
    if (!importInput.trim() || isBlockedInStandby()) return;
    const ok = await spidergramRuntime.importManualKey(chatId, importInput.trim());
    if (ok) {
      setImportInput('');
      setStatusMsg('Ключ импортирован.');
    } else {
      setStatusMsg('Неверный формат ключа (ожидается spidergram1:...).');
    }
  };

  const handleRotate = async () => {
    if (isBlockedInStandby()) return;
    const ok = await spidergramRuntime.rotateChatKey(chatId);
    setStatusMsg(ok ? 'Ключ чата сменён и разослан доверенным устройствам.' : 'Не удалось сменить ключ.');
  };

  const handleConfirmCreateKey = async () => {
    setConfirmCreateKey(false);
    if (isBlockedInStandby()) return;
    const ok = await spidergramRuntime.rotateChatKey(chatId);
    setStatusMsg(ok ? 'Новый ключ шифрования создан.' : 'Не удалось создать ключ.');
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

  const handleApprovePending = async (devKey: string, userId: bigint, code: string) => {
    if (isBlockedInStandby()) return;
    const ok = await spidergramRuntime.approveDevice(chatId, devKey);
    if (ok && state.canSendAdminHistory30d) {
      setPostApproveHistoryOffer({
        deviceKey: devKey,
        label: `Пользователь ${userId.toString()}`,
        code,
      });
    }
  };

  const handleApprove = (devKey: string) => {
    if (!isBlockedInStandby()) void spidergramRuntime.approveDevice(chatId, devKey);
  };

  const handleReject = (devKey: string) => {
    if (!isBlockedInStandby()) void spidergramRuntime.rejectDevice(chatId, devKey);
  };

  const handleAgreePlainWait = () => {
    if (!isBlockedInStandby()) void spidergramRuntime.agreePlainWait(chatId);
  };

  const handleDismissHistoryOffer = (devKey: string) => {
    if (!isBlockedInStandby()) void spidergramRuntime.dismissHistoryOffer(chatId, devKey);
  };

  const handleConfirmDisableSilent = async () => {
    if (!confirmDisablePeer) return;
    const target = confirmDisablePeer;
    setConfirmDisablePeer(undefined);
    if (isBlockedInStandby()) return;
    const ok = await spidergramRuntime.disableSilentDevice(chatId, target.userId, target.deviceId);
    setStatusMsg(ok ? 'Устройство отключено' : 'Не удалось отключить устройство.');
  };

  const handleConfirmAdminHistory = async () => {
    if (!confirmAdminHistoryDev) return;
    const target = confirmAdminHistoryDev;
    setConfirmAdminHistoryDev(undefined);
    setPostApproveHistoryOffer(undefined);
    setStatusMsg('Подготовка истории за 30 дней...');
    const res = await spidergramRuntime.sendAdminGroupHistory30d(chatId, target.deviceKey, target.label);
    setStatusMsg(res.message);
  };

  const handleConfirmForgetKeys = async () => {
    setConfirmForgetKeys(false);
    if (isBlockedInStandby()) return;
    await spidergramRuntime.forgetChatKeys(chatId);
    setStatusMsg('Ключи этого чата удалены.');
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(() => {
      setStatusMsg(`${label} скопирован.`);
    });
  };

  const pendingDevices = state.devices.filter((d) => d.state === DEVICE_STATE_PENDING && !d.isSelf);
  const maxLocked = chatEff.maxProtection;
  const upg = state.upgradeStatus;
  const nowSec = Math.floor(Date.now() / 1000);
  const activeEpochDays = upg.activeEpochCreated > 0
    ? Math.max(0, Math.floor((nowSec - upg.activeEpochCreated) / 86400))
    : 0;

  const statusHeadline = state.isSendingEncrypted
    ? 'Шифрование включено'
    : state.waitsForKey
      ? 'Ожидание ключа шифрования…'
      : state.hasKey
        ? 'Шифрование на паузе'
        : 'Шифрование выключено';

  return (
    <div className="spider-modal-backdrop" onClick={onClose}>
      <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
        <div className="spider-modal-header">
          <h3 className="spider-modal-title">🔒 Защита чата</h3>
          <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
        </div>

        {/* 1. Encryption status + backup channel */}
        <div className="spider-row">
          <div className="spider-row-main">
            <strong>{statusHeadline}</strong>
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

        {state.isStandbyWindow && (
          <div className="spider-notice is-warn">
            {`${state.standbyText}. Отправка защищённых сообщений и настройки защиты здесь недоступны.`}
          </div>
        )}

        {state.isScreenExposed && (
          <div className="spider-notice is-warn">
            Windows не дала скрыть окно: снимки и запись экрана этого чата сейчас возможны.
          </div>
        )}

        {state.scheduledTooFarWarning && (
          <div className="spider-notice is-warn">
            {state.scheduledTooFarWarning}
          </div>
        )}

        {adminNotice && (
          <div className="spider-notice is-info">
            <span>{adminNotice}</span>
            <button
              type="button"
              className="spider-btn spider-btn-sm"
              onClick={() => spidergramRuntime.clearLastAdminHistoryNotice()}
            >
              Понятно
            </button>
          </div>
        )}

        {state.peerLegacyV1NeedsUpdate && (
          <div className="spider-notice is-warn">
            Собеседник использует старую версию Spidergram. Чтобы включить шифрование, ему нужно обновить приложение.
          </div>
        )}

        {state.waitsForKey && !chatEff.alwaysEncrypt && (
          <div className="spider-notice is-info">
            <span>Ждём ключ шифрования для этого чата.</span>
            <button
              type="button"
              className="spider-btn spider-btn-sm"
              onClick={handleAgreePlainWait}
            >
              Писать без шифрования, пока ждём
            </button>
          </div>
        )}

        {state.waitsForKey && !confirmCreateKey && (
          <div className="spider-row">
            <span className="spider-hint" style="margin-top:0;">Никто не отвечает?</span>
            <button type="button" className="spider-btn secondary" onClick={() => setConfirmCreateKey(true)}>
              Не ждать: создать новый ключ
            </button>
          </div>
        )}
        {state.waitsForKey && confirmCreateKey && (
          <div className="spider-confirm-card">
            <div className="spider-confirm-title">Создать новый ключ шифрования?</div>
            <div className="spider-hint" style="margin-bottom:0.45rem;">
              {chatId.startsWith('-')
                ? 'Если в группе уже есть общий ключ, создание нового разделит переписку, пока устройства не подтвердят '
                + 'друг друга. Создавайте новый ключ, только если старых ключей ни у кого не осталось.'
                : 'Будет создан новый ключ шифрования и сразу отправлен собеседнику.'}
            </div>
            <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
              <button type="button" className="spider-btn secondary" onClick={() => setConfirmCreateKey(false)}>
                Отмена
              </button>
              <button type="button" className="spider-btn" onClick={() => void handleConfirmCreateKey()}>
                Создать
              </button>
            </div>
          </div>
        )}

        {/* Release B: v2 status / upgrade waiting peers / 7-day countdown */}
        {upg.onV2 ? (
          <div className="spider-v2-card is-active">
            <div className="spider-v2-card-title">🛡 Усиленная защита включена</div>
            <div className="spider-hint">
              {upg.activeEpochCreated > 0
                ? `ключи обновляются сами · ${activeEpochDays} ${formatDaysNoun(activeEpochDays)}`
                : 'ключи обновляются сами'}
            </div>
          </div>
        ) : upg.waitingPeers.length > 0 ? (
          <div className="spider-v2-card is-waiting">
            <div className="spider-v2-card-title">Ждём обновления для усиленной защиты</div>
            <div className="spider-waiting-list">
              {upg.waitingPeers.map((wp) => (
                <div key={wp.deviceKey} className="spider-waiting-item">
                  <span className="spider-waiting-text">{waitingPeerLine(wp)}</span>
                  {wp.silentOver10Days && (
                    <button
                      type="button"
                      className="spider-btn danger spider-btn-sm"
                      onClick={() => setConfirmDisablePeer(wp)}
                    >
                      Отключить
                    </button>
                  )}
                </div>
              ))}
            </div>
            <div className="spider-hint">
              Пока эти устройства не обновятся или не будут отключены, чат работает в прежнем режиме.
            </div>
          </div>
        ) : upg.v2ReadySince > 0 ? (
          <div className="spider-v2-card is-ready">
            <div className="spider-v2-card-title">
              {upg.daysUntilV2 > 0
                ? `Все устройства готовы. Усиленная защита включится через ${upg.daysUntilV2} дн. — успейте сделать резервную копию.`
                : 'Все устройства готовы. Усиленная защита включится совсем скоро.'}
            </div>
          </div>
        ) : undefined}

        {confirmDisablePeer && (
          <div className="spider-confirm-card">
            <div className="spider-confirm-title">Отключить молчащее устройство?</div>
            <div className="spider-hint" style="margin-bottom:0.5rem;">
              {`Устройство Пользователь ${confirmDisablePeer.userId.toString()} (код ${confirmDisablePeer.code}) молчит больше 10 дней. Отключить его, чтобы чат перешёл на усиленную защиту?`}
            </div>
            <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
              <button type="button" className="spider-btn secondary" onClick={() => setConfirmDisablePeer(undefined)}>
                Отмена
              </button>
              <button type="button" className="spider-btn danger" onClick={() => void handleConfirmDisableSilent()}>
                Отключить
              </button>
            </div>
          </div>
        )}

        {state.peerOutdatedConfirmWarning && (
          <div className="spider-notice is-warn">
            ⚠️ Собеседник на старой версии Spidergram — попросите обновиться, чтобы новые устройства ждали подтверждения.
          </div>
        )}

        {/* 2. Pending 1-tap approvals & own-device / admin history transfer offers */}
        {pendingDevices.length > 0 && (
          <div className="spider-section">
            <div className="spider-section-title">Ждут подтверждения ({pendingDevices.length})</div>
            {pendingDevices.map((dev) => (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-row">
                  <span className="spider-row-main">Новое устройство (пользователь {dev.userId.toString()})</span>
                  <span className="spider-device-badge pending">Ждёт</span>
                </div>
                <div className="spider-code-box">{dev.fullCode}</div>
                {dev.unsaid && (
                  <div className="spider-hint">
                    Этот человек выходил из группы, а Telegram скрывает список участников и не говорит, вернулся ли он.
                    Если вы знаете, что он сейчас в группе, подтвердите устройство.
                  </div>
                )}
                <div className="spider-row" style="margin-top:0.45rem;justify-content:flex-end;margin-bottom:0;">
                  <button
                    type="button"
                    className="spider-btn"
                    onClick={() => void handleApprovePending(dev.deviceKey, dev.userId, dev.code)}
                  >
                    Подтвердить
                  </button>
                  <button
                    type="button"
                    className="spider-btn danger"
                    onClick={() => handleReject(dev.deviceKey)}
                  >
                    Отклонить
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {postApproveHistoryOffer && state.canSendAdminHistory30d && (
          <div className="spider-confirm-card">
            <div className="spider-confirm-title">Устройство подтверждено</div>
            <div className="spider-hint" style="margin-bottom:0.45rem;">
              Передать {postApproveHistoryOffer.label} ({postApproveHistoryOffer.code}) сообщения группы за последние 30 дней?
            </div>
            <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
              <button type="button" className="spider-btn secondary" onClick={() => setPostApproveHistoryOffer(undefined)}>
                Не сейчас
              </button>
              <button
                type="button"
                className="spider-btn"
                onClick={() => setConfirmAdminHistoryDev(postApproveHistoryOffer)}
              >
                Отдать историю за 30 дней
              </button>
            </div>
          </div>
        )}

        {confirmAdminHistoryDev && (
          <div className="spider-confirm-card">
            <div className="spider-confirm-title">Отдать историю за 30 дней?</div>
            <div className="spider-hint" style="margin-bottom:0.5rem;">
              {`Устройство ${confirmAdminHistoryDev.label} (код ${confirmAdminHistoryDev.code}) получит сообщения за последние 30 дней (кроме исчезающих). В чате появится строка о передаче истории, её увидят все участники.`}
            </div>
            <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
              <button type="button" className="spider-btn secondary" onClick={() => setConfirmAdminHistoryDev(undefined)}>
                Отмена
              </button>
              <button type="button" className="spider-btn" onClick={() => void handleConfirmAdminHistory()}>
                Отдать историю за 30 дней
              </button>
            </div>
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
                <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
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
                    onClick={() => handleDismissHistoryOffer(dev.deviceKey)}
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
            <span className="spider-row-main"><strong>Максимальная защита</strong></span>
            <select
              className="spider-input spider-select"
              value={String(chatOv.maxProtection)}
              onChange={(e) => handleMaxOverrideChange(Number((e.target as HTMLSelectElement).value))}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={chatOv.maxProtection === OVERRIDE_INHERIT}>Как в настройках</option>
              <option value={String(OVERRIDE_ON)} selected={chatOv.maxProtection === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={chatOv.maxProtection === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          {confirmMaxOff && (
            <div className="spider-confirm-card">
              <div className="spider-confirm-title">Выключить максимальную защиту для чата?</div>
              <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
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
            <span className="spider-row-main">Всегда шифровать</span>
            <select
              className="spider-input spider-select"
              disabled={maxLocked}
              value={String(maxLocked ? OVERRIDE_ON : chatOv.alwaysEncrypt)}
              onChange={(e) => void applyChatOverride({ alwaysEncrypt: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.alwaysEncrypt === OVERRIDE_INHERIT}>Как в настройках</option>
              <option value={String(OVERRIDE_ON)} selected={maxLocked || chatOv.alwaysEncrypt === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={!maxLocked && chatOv.alwaysEncrypt === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
            <span className="spider-row-main">Запретить снимки экрана</span>
            <select
              className="spider-input spider-select"
              disabled={maxLocked}
              value={String(maxLocked ? OVERRIDE_ON : chatOv.noScreenshots)}
              onChange={(e) => void applyChatOverride({ noScreenshots: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.noScreenshots === OVERRIDE_INHERIT}>Как в настройках</option>
              <option value={String(OVERRIDE_ON)} selected={maxLocked || chatOv.noScreenshots === OVERRIDE_ON}>Включено</option>
              <option value={String(OVERRIDE_OFF)} selected={!maxLocked && chatOv.noScreenshots === OVERRIDE_OFF}>Выключено</option>
            </select>
          </div>

          <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
            <span className="spider-row-main">Уведомления</span>
            <select
              className="spider-input spider-select"
              disabled={maxLocked}
              value={String(maxLocked ? NOTIFY_NOTHING : chatOv.notifyMode)}
              onChange={(e) => void applyChatOverride({ notifyMode: Number((e.target as HTMLSelectElement).value) })}
            >
              <option value={String(NOTIFY_INHERIT)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_INHERIT}>Как в настройках</option>
              <option value={String(NOTIFY_NAME_AND_TEXT)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_NAME_AND_TEXT}>Имя и текст</option>
              <option value={String(NOTIFY_NAME_ONLY)} selected={!maxLocked && chatOv.notifyMode === NOTIFY_NAME_ONLY}>Только имя</option>
              <option value={String(NOTIFY_NOTHING)} selected={maxLocked || chatOv.notifyMode === NOTIFY_NOTHING}>Ничего</option>
            </select>
          </div>

          {state.isPrivateChat && (
            <div className="spider-row" style={maxLocked ? 'opacity:0.55;' : undefined}>
              <div className="spider-row-main">
                <span>Подтверждать новые устройства</span>
                {state.confirmByPeer && (
                  <div className="spider-hint">Включено собеседником</div>
                )}
              </div>
              <select
                className="spider-input spider-select"
                disabled={maxLocked}
                value={String(maxLocked ? OVERRIDE_ON : chatOv.confirmNewDevices)}
                onChange={(e) => void applyChatOverride({ confirmNewDevices: Number((e.target as HTMLSelectElement).value) })}
              >
                <option value={String(OVERRIDE_INHERIT)} selected={!maxLocked && chatOv.confirmNewDevices === OVERRIDE_INHERIT}>Как в настройках</option>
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
              <div className="spider-row-main">
                <strong>Запретить копирование</strong>
                <div className="spider-hint">
                  {state.isNoCopyProtected
                    ? `Включено${state.noCopyByMe && state.noCopyByThem ? ' обоими' : state.noCopyByMe ? ' вами' : ' собеседником'} · действует у обоих`
                    : 'Действует у обоих · запрещает копирование, пересылку и снимки экрана'}
                </div>
                {state.noCopyByMe && !state.peerSupportsNoCopy && state.devices.length > 1 && (
                  <div className="spider-hint is-warn-text">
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
          <div className="spider-row" style="margin-bottom:0.35rem;">
            <span className="spider-hint" style="margin-top:0;">Код этого компьютера</span>
            <button type="button" className="spider-btn secondary" onClick={() => copyText(state.myFullCode, 'Код')}>
              Копировать
            </button>
          </div>
          {state.showCodeFormatNotice && (
            <div className="spider-hint" style="margin-bottom:0.55rem;">
              Код устройства обновился, прежние сверки сохранены.
            </div>
          )}
          {state.devices.filter((d) => !d.isSelf && d.state !== DEVICE_STATE_PENDING).map((dev) => {
            const badgeClass = dev.state === DEVICE_STATE_TRUSTED ? 'trusted' : 'rejected';
            const badgeText = dev.state === DEVICE_STATE_TRUSTED
              ? (dev.verified ? 'Код сверен' : 'Подключено')
              : 'Отклонено';

            return (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-row">
                  <span className="spider-row-main">Пользователь {dev.userId.toString()}</span>
                  <span className={`spider-device-badge ${badgeClass}`}>{badgeText}</span>
                </div>
                <div className="spider-code-box">{dev.fullCode}</div>
                {dev.state !== DEVICE_STATE_REJECTED && (
                  <div className="spider-row spider-actions-end" style="margin-top:0.45rem;margin-bottom:0;">
                    {state.canSendAdminHistory30d && dev.state === DEVICE_STATE_TRUSTED && (
                      <button
                        type="button"
                        className="spider-btn secondary"
                        onClick={() => setConfirmAdminHistoryDev({
                          deviceKey: dev.deviceKey,
                          label: `Пользователь ${dev.userId.toString()}`,
                          code: dev.code,
                        })}
                      >
                        Отдать историю за 30 дней
                      </button>
                    )}
                    {!dev.verified && (
                      <button
                        type="button"
                        className="spider-btn"
                        onClick={() => handleApprove(dev.deviceKey)}
                      >
                        Код сверен
                      </button>
                    )}
                    <button
                      type="button"
                      className="spider-btn danger"
                      onClick={() => handleReject(dev.deviceKey)}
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
          {(state.keyFingerprint || state.isV2) && (
            <div className="spider-row">
              <span className="spider-row-main">
                {state.isV2 ? 'Ключи обновляются автоматически (v2)' : <>Ключ: <code>{state.keyFingerprint}</code></>}
              </span>
              <div className="spider-actions-end">
                {!state.isV2 && state.keyExport && (
                  <button type="button" className="spider-btn secondary" onClick={() => setShowExport(!showExport)}>
                    {showExport ? 'Скрыть' : 'Экспорт'}
                  </button>
                )}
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
          {!state.isV2 && (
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
          )}
          {state.hasKey && !confirmForgetKeys && (
            <div className="spider-row">
              <span className="spider-hint" style="margin-top:0;">Удалить локальные ключи этого чата</span>
              <button type="button" className="spider-btn danger" onClick={() => setConfirmForgetKeys(true)}>
                Удалить ключи
              </button>
            </div>
          )}
          {confirmForgetKeys && (
            <div className="spider-confirm-card">
              <div className="spider-confirm-title">Удалить ключи этого чата?</div>
              <div className="spider-hint" style="margin-bottom:0.45rem;">
                Новые сообщения не будут расшифровываться, пока не придёт новый ключ. Сохранённый архив останется на месте.
              </div>
              <div className="spider-row" style="justify-content:flex-end;margin-bottom:0;">
                <button type="button" className="spider-btn secondary" onClick={() => setConfirmForgetKeys(false)}>
                  Отмена
                </button>
                <button type="button" className="spider-btn danger" onClick={() => void handleConfirmForgetKeys()}>
                  Удалить
                </button>
              </div>
            </div>
          )}
          <div className="spider-row">
            <span className="spider-hint" style="margin-top:0;">Spidergram Desktop v{updateState.currentVersion}</span>
            <div className="spider-actions-end">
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
          <div className="spider-status-line">
            {statusMsg}
          </div>
        )}
      </div>
    </div>
  );
};

export default memo(SpiderEncryptionModal);
