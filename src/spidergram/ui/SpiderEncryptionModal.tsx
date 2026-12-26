import { memo, useEffect, useState } from '../../lib/teact/teact';

import type { ApiPeer } from '../../api/types';
import { DEVICE_STATE_PENDING, DEVICE_STATE_REJECTED, DEVICE_STATE_TRUSTED } from '../engine/auto';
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

const SpiderEncryptionModal = ({ chatId, threadId, peer, onClose }: OwnProps) => {
  const [state, setState] = useState<SpiderChatUiState>(() => spidergramRuntime.getChatUiState(chatId, threadId));
  const [updateState, setUpdateState] = useState<SpiderUpdateUiState>(() => spidergramRuntime.getUpdateUiState());
  const [importInput, setImportInput] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [showExport, setShowExport] = useState(false);

  useEffect(() => {
    setState(spidergramRuntime.getChatUiState(chatId, threadId));
    setUpdateState(spidergramRuntime.getUpdateUiState());
    return spidergramRuntime.subscribeUi(() => {
      setState(spidergramRuntime.getChatUiState(chatId, threadId));
      setUpdateState(spidergramRuntime.getUpdateUiState());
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

  const handleInstallUpdate = () => {
    setStatusMsg('');
    void spidergramRuntime.installAvailableUpdate();
  };

  const formatUpdateProgress = () => {
    const p = updateState.progress;
    if (!p) return '';
    if (p.stage === 'checksum') return 'Получение контрольной суммы SHA-256...';
    if (p.stage === 'downloading') {
      const dlMb = (p.downloaded / (1024 * 1024)).toFixed(1);
      const totMb = p.total > 0 ? ` / ${(p.total / (1024 * 1024)).toFixed(1)} МБ` : ' МБ';
      return `Загрузка: ${p.percent}% (${dlMb}${totMb})`;
    }
    if (p.stage === 'verifying') return 'Проверка подписи SHA-256...';
    if (p.stage === 'installing') return 'Запуск установки...';
    return 'Перезапуск Spidergram...';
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
              {updateState.hasUpdate && updateState.release
                ? `Доступно обновление: ${updateState.release.tagName} (сейчас v${updateState.currentVersion})`
                : `Spidergram Desktop v${updateState.currentVersion}`}
            </span>
            <div style="display:flex;gap:0.35rem;">
              {updateState.hasUpdate && updateState.canSelfUpdate && (
                <button
                  type="button"
                  className="spider-btn"
                  disabled={updateState.installing}
                  onClick={handleInstallUpdate}
                >
                  {updateState.installing ? 'Обновление...' : 'Обновить'}
                </button>
              )}
              <button
                type="button"
                className="spider-btn secondary"
                disabled={updateState.checking || updateState.installing}
                onClick={handleCheckUpdate}
              >
                {updateState.checking ? 'Проверка...' : 'Проверить'}
              </button>
            </div>
          </div>
          {updateState.installing && updateState.progress && (
            <div>
              <div className="spider-hint">{formatUpdateProgress()}</div>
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
};

export default memo(SpiderEncryptionModal);
