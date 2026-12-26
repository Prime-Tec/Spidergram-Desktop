import { memo, useEffect, useState } from '../../lib/teact/teact';

import type { ApiPeer } from '../../api/types';
import type { GithubReleaseInfo } from '../desktop/bridge';
import { DEVICE_STATE_PENDING, DEVICE_STATE_REJECTED, DEVICE_STATE_TRUSTED } from '../engine/auto';
import { type SpiderChatUiState, spidergramRuntime } from '../runtime/spidergramRuntime';

import './spidergram.css';

type OwnProps = {
  chatId: string;
  threadId?: number | string;
  peer?: ApiPeer;
  onClose: () => void;
};

const SpiderEncryptionModal = ({ chatId, threadId, peer, onClose }: OwnProps) => {
  const [state, setState] = useState<SpiderChatUiState>(() => spidergramRuntime.getChatUiState(chatId, threadId));
  const [importInput, setImportInput] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [showExport, setShowExport] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<GithubReleaseInfo | undefined>();
  const [checkingUpdate, setCheckingUpdate] = useState(false);

  useEffect(() => {
    setState(spidergramRuntime.getChatUiState(chatId, threadId));
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getChatUiState(chatId, threadId));
    });
  }, [chatId, threadId]);

  const handleToggle = async () => {
    await spidergramRuntime.toggleChatEncryption(chatId, threadId, peer);
  };

  const handleToggleNoCopy = async () => {
    const res = await spidergramRuntime.toggleNoCopy(chatId, peer);
    setStatusMsg(res.message);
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
    setStatusMsg(ok ? 'Запасной канал Yandex Cloud отвечает.' : 'Запасной канал недоступен.');
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setStatusMsg('');
    try {
      const rel = await spidergramRuntime.checkUpdates();
      setUpdateInfo(rel);
      if (!rel) setStatusMsg('Выпусков на GitHub пока нет или сервер недоступен.');
    } finally {
      setCheckingUpdate(false);
    }
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text).then(() => {
      setStatusMsg(`${label} скопирован.`);
    });
  };

  return (
    <div className="spider-modal-backdrop" onClick={onClose}>
      <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
        <div className="spider-modal-header">
          <h3 className="spider-modal-title">🔒 Шифрование Spidergram</h3>
          <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
        </div>

        <div className="spider-row">
          <div>
            <strong>{state.isSendingEncrypted ? 'Шифрование включено' : state.hasKey ? 'Шифрование на паузе' : 'Шифрование выключено'}</strong>
            <div className="spider-hint">
              AES-256-GCM-SIV · X25519 + ML-KEM-768 · уровень {state.capsLevel}
            </div>
          </div>
          <button type="button" className="spider-btn" onClick={handleToggle}>
            {state.isSendingEncrypted ? 'Выключить' : 'Включить'}
          </button>
        </div>

        {state.isPrivateChat && (
          <div className="spider-section">
            <div className="spider-row">
              <div>
                <strong>🛡 Запрет копирования и пересылки</strong>
                <div className="spider-hint">
                  {state.isNoCopyProtected
                    ? `Включён${state.noCopyByMe && state.noCopyByThem ? ' обоими' : state.noCopyByMe ? ' вами' : ' собеседником'} (защита окна Windows активна).`
                    : 'Без Premium и без уведомления Telegram: запрещает копирование, пересылку и снимки экрана.'}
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
                onClick={handleToggleNoCopy}
              >
                {state.noCopyByMe ? 'Снять мой запрет' : 'Запретить'}
              </button>
            </div>
          </div>
        )}

        <div className="spider-section">
          <div className="spider-section-title">Код этого устройства (Windows)</div>
          <div className="spider-code-box">{state.myFullCode}</div>
          <div className="spider-row" style="margin-top:0.4rem;">
            <span className="spider-hint">Ключи защищены Windows DPAPI</span>
            <button type="button" className="spider-btn secondary" onClick={() => copyText(state.myFullCode, 'Код')}>
              Копировать
            </button>
          </div>
        </div>

        <div className="spider-section">
          <div className="spider-section-title">
            Устройства и коды ({state.devices.length})
          </div>
          {state.devices.length === 0 && (
            <div className="spider-hint">Пока нет других устройств в этом чате.</div>
          )}
          {state.devices.map((dev) => {
            const badgeClass = dev.state === DEVICE_STATE_TRUSTED
              ? 'trusted'
              : dev.state === DEVICE_STATE_PENDING
                ? 'pending'
                : 'rejected';
            const badgeText = dev.isSelf
              ? 'Это устройство'
              : dev.state === DEVICE_STATE_TRUSTED
                ? (dev.verified ? 'Сверено' : 'Доверено (TOFU)')
                : dev.state === DEVICE_STATE_PENDING
                  ? 'Ожидает подтверждения'
                  : 'Отклонено';

            return (
              <div key={dev.deviceKey} className="spider-device-card">
                <div className="spider-row">
                  <span>Пользователь {dev.userId.toString()}</span>
                  <span className={`spider-device-badge ${badgeClass}`}>{badgeText}</span>
                </div>
                <div className="spider-code-box">{dev.fullCode}</div>
                {!dev.isSelf && dev.state !== DEVICE_STATE_REJECTED && (
                  <div className="spider-row" style="margin-top:0.45rem;justify-content:flex-end;">
                    {(!dev.verified || dev.state === DEVICE_STATE_PENDING) && (
                      <button
                        type="button"
                        className="spider-btn"
                        onClick={() => void spidergramRuntime.approveDevice(chatId, dev.deviceKey)}
                      >
                        {dev.state === DEVICE_STATE_PENDING ? 'Подтвердить' : 'Код сверен'}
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

        <div className="spider-section">
          <div className="spider-section-title">Ключ чата</div>
          {state.keyFingerprint && (
            <div className="spider-row">
              <span>Отпечаток: <code>{state.keyFingerprint}</code></span>
              <div style="display:flex;gap:0.35rem;">
                <button type="button" className="spider-btn secondary" onClick={() => setShowExport(!showExport)}>
                  {showExport ? 'Скрыть' : 'Экспорт'}
                </button>
                <button type="button" className="spider-btn secondary" onClick={handleRotate}>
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
            <button type="button" className="spider-btn secondary" onClick={handleImport}>Импорт</button>
          </div>
        </div>

        <div className="spider-section">
          <div className="spider-section-title">Запасной канал (без VPN) и обновления</div>
          <div className="spider-row">
            <span>
              Yandex Cloud: <strong>{state.relayStatus.reachable ? 'на связи' : 'нет ответа'}</strong>
              {' · '}
              Telegram: <strong>{state.telegramConnected ? 'подключён' : 'офлайн'}</strong>
            </span>
            <button type="button" className="spider-btn secondary" onClick={handlePingRelay}>
              Проверить
            </button>
          </div>
          <div className="spider-row">
            <span className="spider-hint">
              {updateInfo ? `Доступен выпуск: ${updateInfo.tagName}` : 'Spidergram Desktop v0.1.0'}
            </span>
            <button
              type="button"
              className="spider-btn secondary"
              disabled={checkingUpdate}
              onClick={handleCheckUpdate}
            >
              {checkingUpdate ? 'Проверка...' : 'Проверить обновления'}
            </button>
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
