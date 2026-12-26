import { memo, useEffect, useState } from '../../lib/teact/teact';

import {
  type BackupPartSource,
  blobPartSource,
  FILE_POLICY_ALL,
  FILE_POLICY_NONE,
  FILE_POLICY_RELAY_ONLY,
  MEDIA_CATEGORY_COUNT,
} from '../core/backupCodec';
import { getDefaultBackupDir, isTauriRuntime } from '../desktop/bridge';
import type { BackupDestination, BackupEstimate, BackupSchedule, BackupSettings } from '../engine/backup';
import { spidergramRuntime } from '../runtime/spidergramRuntime';

import './spidergram.css';

type OwnProps = {
  onClose: () => void;
};

const MEDIA_LABELS = [
  'Фотографии',
  'Видео',
  'Кружки (видеосообщения)',
  'Голосовые сообщения',
  'Музыка',
  'Документы и файлы',
  'Стикеры и гифки',
];

function pickTwoRandomGroups(): [number, number] {
  const g1 = Math.floor(Math.random() * 6);
  const g2 = (g1 + 1 + Math.floor(Math.random() * 5)) % 6;
  return g1 < g2 ? [g1, g2] : [g2, g1];
}

const SpiderBackupModal = ({ onClose }: OwnProps) => {
  const uid = spidergramRuntime.getCurrentUserId();
  const initialSettings = spidergramRuntime.getBackupSettings();
  const initiallyConfigured = uid !== 0n
    && spidergramRuntime.backup.hasRecoveryCode(uid)
    && initialSettings.recoveryCodeConfirmed;

  const [step, setStep] = useState<number>(initiallyConfigured ? 0 : 1);
  const [settings, setSettings] = useState<BackupSettings>(initialSettings);
  const [pendingCode, setPendingCode] = useState<string>('');
  const [verifyPair, setVerifyPair] = useState<[number, number]>(() => pickTwoRandomGroups());
  const [v1, setV1] = useState('');
  const [v2, setV2] = useState('');
  const [showVerify, setShowVerify] = useState(false);
  const [showSavedCode, setShowSavedCode] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreCode, setRestoreCode] = useState('');
  const [restoreSources, setRestoreSources] = useState<BackupPartSource[]>([]);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [estimate, setEstimate] = useState<BackupEstimate | undefined>(undefined);

  const refreshEstimate = () => {
    void spidergramRuntime.estimateBackup().then((est) => setEstimate(est));
  };

  useEffect(() => {
    refreshEstimate();
    if (isTauriRuntime() && !initialSettings.folderName) {
      void getDefaultBackupDir().then((dir) => {
        if (dir) {
          const cur = spidergramRuntime.getBackupSettings();
          if (!cur.folderName) {
            void spidergramRuntime.updateBackupSettings({ ...cur, folderName: dir });
          }
        }
      });
    }
    return spidergramRuntime.subscribeUi(() => {
      const curUid = spidergramRuntime.getCurrentUserId();
      if (curUid !== 0n) {
        setSettings(spidergramRuntime.getBackupSettings());
      }
    });
  }, []);

  const persistSettings = async (next: BackupSettings) => {
    setSettings(next);
    if (uid !== 0n) {
      await spidergramRuntime.updateBackupSettings(next);
      refreshEstimate();
    }
  };

  const enterStep2 = async () => {
    if (uid === 0n) return;
    let code = spidergramRuntime.backup.getRecoveryCode(uid);
    if (!code) {
      code = await spidergramRuntime.backup.createOrRotateRecoveryCode(uid);
    }
    setPendingCode(code);
    setVerifyPair(pickTwoRandomGroups());
    setV1('');
    setV2('');
    setShowVerify(false);
    setStep(2);
  };

  const handleConfirmTwoGroups = async () => {
    const groups = pendingCode.split('-');
    if (groups.length === 6 && groups[verifyPair[0]] === v1.trim() && groups[verifyPair[1]] === v2.trim()) {
      await spidergramRuntime.backup.confirmRecoveryCode(uid);
      setPendingCode('');
      setShowVerify(false);
      setStatusMsg('');
      setStep(3);
    } else {
      setStatusMsg('Группы не совпадают — проверьте записанный код от копии.');
    }
  };

  const handleCreateNow = async () => {
    if (busy) return;
    setBusy(true);
    setStatusMsg('Создание зашифрованной копии...');
    try {
      const res = await spidergramRuntime.createBackupNow(true);
      if (res.ok) {
        setStep(0);
        if (res.writtenPaths && res.writtenPaths.length > 0) {
          setStatusMsg(`Копия сохранена в папку (${res.recordsCount} сообщ., ${res.filesCount} файлов).`);
        } else {
          setStatusMsg(`Копия создана (${res.recordsCount} сообщ., ${res.filesCount} файлов).`);
        }
        if (settings.destination === 'folder' && res.parts && res.parts.length > 0) {
          res.parts.forEach((part) => {
            const copy = new Uint8Array(part.bytes.length);
            copy.set(part.bytes);
            const blob = new Blob([copy], { type: 'application/octet-stream' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = part.fileName;
            a.click();
            URL.revokeObjectURL(url);
          });
        }
      } else {
        setStatusMsg(res.error || 'Не удалось создать копию.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handlePickRestoreFiles = (e: Event) => {
    const input = e.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const sources: BackupPartSource[] = [];
    for (let i = 0; i < input.files.length; i++) {
      sources.push(blobPartSource(input.files[i]));
    }
    setRestoreSources(sources);
    setStatusMsg(`Выбрано файлов: ${sources.length}`);
  };

  const handleRunRestore = async () => {
    if (busy || restoreSources.length === 0 || !restoreCode.trim()) return;
    setBusy(true);
    setStatusMsg('Проверка и расшифровка копии...');
    try {
      const res = await spidergramRuntime.restoreBackupSources(restoreSources, restoreCode.trim());
      if (res.ok) {
        setStatusMsg(`Восстановлено сообщений: ${res.recordsImported}, файлов: ${res.filesRestored}`);
        setRestoreOpen(false);
        setRestoreCode('');
        setRestoreSources([]);
        refreshEstimate();
      } else if (res.errorCode === 'WRONG_CODE') {
        setStatusMsg('Код от копии не подходит. Проверьте 30 цифр.');
      } else if (res.errorCode === 'WRONG_ACCOUNT') {
        setStatusMsg('Эта копия создана для другого аккаунта Telegram.');
      } else if (res.errorCode === 'INCOMPLETE_PARTS') {
        setStatusMsg('Не хватает частей многотомной копии.');
      } else if (res.errorCode === 'UNSUPPORTED_VERSION') {
        setStatusMsg('Копия создана более новой версией Spidergram — обновите приложение.');
      } else {
        setStatusMsg(res.errorMessage || 'Файл копии повреждён или скачан не полностью.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRotateCode = async () => {
    if (uid === 0n) return;
    const nextCode = await spidergramRuntime.backup.createOrRotateRecoveryCode(uid);
    setPendingCode(nextCode);
    setVerifyPair(pickTwoRandomGroups());
    setV1('');
    setV2('');
    setShowVerify(false);
    setStep(2);
  };

  const formatSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} Б`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
  };

  const currentSavedCode = uid !== 0n ? spidergramRuntime.backup.getRecoveryCode(uid) : undefined;

  return (
    <div className="spider-modal-backdrop" onClick={onClose}>
      <div className="spider-modal" onClick={(e) => e.stopPropagation()}>
        <div className="spider-modal-header">
          <h3 className="spider-modal-title">Резервная копия</h3>
          <button type="button" className="spider-modal-close" onClick={onClose} aria-label="Закрыть">×</button>
        </div>

        {step === 1 && (
          <div>
            <div className="spider-section-title">Шаг 1 из 3 — Как работает копия</div>
            <p className="spider-hint" style="line-height:1.45;margin-bottom:0.75rem;">
              Копия сохраняет ваши зашифрованные переписки и настройки в зашифрованном файле.
              Без 30-значного кода от копии её не откроет никто — даже Telegram.
            </p>
            <ul className="spider-hint" style="padding-left:1.1rem;line-height:1.45;margin-bottom:0.9rem;">
              <li>Если потерять код от копии, восстановить её невозможно.</li>
              <li>Кто получит и файл, и код, сможет прочитать переписку.</li>
              <li>Удалённые сообщения остаются в старых копиях, пока их не заменят две новые.</li>
            </ul>
            <div className="spider-row">
              <button type="button" className="spider-btn" onClick={() => void enterStep2()}>
                Продолжить
              </button>
              <button type="button" className="spider-btn secondary" onClick={() => setRestoreOpen(!restoreOpen)}>
                Восстановить из копии
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div>
            <div className="spider-section-title">Шаг 2 из 3 — Код от копии</div>
            <p className="spider-hint" style="margin-bottom:0.5rem;">
              Запишите этот 30-значный код на бумаге или сохраните в менеджере паролей.
            </p>
            <div className="spider-code-box" style="text-align:center;font-size:0.98rem;font-weight:700;margin-bottom:0.65rem;">
              {pendingCode}
            </div>
            <div className="spider-row">
              <button
                type="button"
                className="spider-btn secondary"
                onClick={() => void navigator.clipboard?.writeText(pendingCode).then(() => setStatusMsg('Код скопирован.'))}
              >
                Скопировать код
              </button>
              <button type="button" className="spider-btn" onClick={() => setShowVerify(true)}>
                Я сохранил код
              </button>
            </div>
            {showVerify && (
              <div className="spider-section">
                <div className="spider-hint" style="margin-bottom:0.45rem;">
                  Введите группы №{verifyPair[0] + 1} и №{verifyPair[1] + 1} (по 5 цифр), чтобы проверить запись:
                </div>
                <div className="spider-row">
                  <input
                    type="text"
                    className="spider-input"
                    placeholder={`Группа №${verifyPair[0] + 1}`}
                    value={v1}
                    onInput={(e) => setV1((e.target as HTMLInputElement).value)}
                  />
                  <input
                    type="text"
                    className="spider-input"
                    placeholder={`Группа №${verifyPair[1] + 1}`}
                    value={v2}
                    onInput={(e) => setV2((e.target as HTMLInputElement).value)}
                  />
                  <button type="button" className="spider-btn" onClick={() => void handleConfirmTwoGroups()}>
                    Проверить
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {(step === 0 || step === 3) && (
          <div>
            {step === 3 ? (
              <div className="spider-section-title">Шаг 3 из 3 — Где и что сохранять</div>
            ) : (
              <div className="spider-row" style="margin-bottom:0.65rem;">
                <div>
                  <strong>{settings.lastBackupAt > 0 ? 'Копия настроена' : 'Копия ещё не создавалась'}</strong>
                  <div className="spider-hint">
                    {settings.lastBackupAt > 0
                      ? `Последняя копия: ${new Date(settings.lastBackupAt * 1000).toLocaleString('ru-RU')}`
                      : 'Нажмите «Создать копию сейчас».'}
                  </div>
                </div>
                <div style="display:flex;gap:0.35rem;">
                  <button type="button" className="spider-btn" disabled={busy} onClick={() => void handleCreateNow()}>
                    {busy ? 'Создание...' : 'Создать сейчас'}
                  </button>
                  <button type="button" className="spider-btn secondary" onClick={() => setRestoreOpen(!restoreOpen)}>
                    Восстановить
                  </button>
                </div>
              </div>
            )}

            <div className="spider-section">
              <div className="spider-row">
                <span>Куда сохранять</span>
                <select
                  className="spider-input"
                  style="width:auto;"
                  value={settings.destination}
                  onChange={(e) => void persistSettings({
                    ...settings,
                    destination: (e.target as HTMLSelectElement).value as BackupDestination,
                  })}
                >
                  <option value="saved_messages" selected={settings.destination === 'saved_messages'}>В «Избранное» Telegram</option>
                  <option value="folder" selected={settings.destination === 'folder'}>В папку на компьютере</option>
                </select>
              </div>
              {settings.destination === 'folder' && (
                <div className="spider-row" style="gap:0.5rem;">
                  <span>Папка копий</span>
                  <input
                    type="text"
                    className="spider-input"
                    style="flex:1;min-width:12rem;"
                    placeholder="C:\Users\...\Documents\Spidergram Backups"
                    value={settings.folderName}
                    onChange={(e) => void persistSettings({
                      ...settings,
                      folderName: (e.target as HTMLInputElement).value.trim(),
                    })}
                  />
                </div>
              )}
              <div className="spider-row">
                <span>Расписание</span>
                <select
                  className="spider-input"
                  style="width:auto;"
                  value={settings.schedule}
                  onChange={(e) => void persistSettings({
                    ...settings,
                    schedule: (e.target as HTMLSelectElement).value as BackupSchedule,
                  })}
                >
                  <option value="daily" selected={settings.schedule === 'daily'}>Каждый день</option>
                  <option value="weekly" selected={settings.schedule === 'weekly'}>Раз в неделю</option>
                  <option value="monthly" selected={settings.schedule === 'monthly'}>Раз в месяц</option>
                  <option value="off" selected={settings.schedule === 'off'}>Вручную</option>
                </select>
              </div>
              {settings.schedule !== 'off' && (
                <div className="spider-row">
                  <span>Время автоматической копии</span>
                  <select
                    className="spider-input"
                    style="width:auto;"
                    value={String(settings.scheduleHour)}
                    onChange={(e) => void persistSettings({
                      ...settings,
                      scheduleHour: Number((e.target as HTMLSelectElement).value),
                    })}
                  >
                    {Array.from({ length: 24 }).map((_, h) => (
                      <option key={h} value={String(h)} selected={settings.scheduleHour === h}>
                        {String(h).padStart(2, '0')}:00
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div className="spider-row">
                <span>Максимальный размер файла</span>
                <select
                  className="spider-input"
                  style="width:auto;"
                  value={String(settings.maxFileSizeBytes)}
                  onChange={(e) => void persistSettings({
                    ...settings,
                    maxFileSizeBytes: Number((e.target as HTMLSelectElement).value),
                  })}
                >
                  <option value={String(10 * 1024 * 1024)} selected={settings.maxFileSizeBytes === 10 * 1024 * 1024}>До 10 МБ</option>
                  <option value={String(50 * 1024 * 1024)} selected={settings.maxFileSizeBytes === 50 * 1024 * 1024}>До 50 МБ</option>
                  <option value={String(200 * 1024 * 1024)} selected={settings.maxFileSizeBytes === 200 * 1024 * 1024}>До 200 МБ</option>
                  <option value="0" selected={settings.maxFileSizeBytes === 0}>Без ограничения</option>
                </select>
              </div>
              {estimate && (
                <div className="spider-hint">
                  Оценка копии: {estimate.recordsCount} сообщ., {estimate.filesCount} файлов (~{formatSize(estimate.estimatedBytes)})
                </div>
              )}
            </div>

            <div className="spider-section">
              <div className="spider-section-title">Медиафайлы в копии</div>
              {Array.from({ length: MEDIA_CATEGORY_COUNT }).map((_, i) => (
                <div key={MEDIA_LABELS[i]} className="spider-row">
                  <span>{MEDIA_LABELS[i]}</span>
                  <select
                    className="spider-input"
                    style="width:auto;"
                    value={String(settings.mediaPolicies[i] ?? FILE_POLICY_RELAY_ONLY)}
                    onChange={(e) => {
                      const nextPolicies = [...settings.mediaPolicies];
                      nextPolicies[i] = Number((e.target as HTMLSelectElement).value);
                      void persistSettings({ ...settings, mediaPolicies: nextPolicies });
                    }}
                  >
                    <option value={String(FILE_POLICY_RELAY_ONLY)} selected={(settings.mediaPolicies[i] ?? FILE_POLICY_RELAY_ONLY) === FILE_POLICY_RELAY_ONLY}>Только те, которых нет в Telegram</option>
                    <option value={String(FILE_POLICY_ALL)} selected={(settings.mediaPolicies[i] ?? FILE_POLICY_RELAY_ONLY) === FILE_POLICY_ALL}>Сохранять все</option>
                    <option value={String(FILE_POLICY_NONE)} selected={(settings.mediaPolicies[i] ?? FILE_POLICY_RELAY_ONLY) === FILE_POLICY_NONE}>Не сохранять</option>
                  </select>
                </div>
              ))}
            </div>

            {step === 3 ? (
              <div className="spider-section">
                <button type="button" className="spider-btn" disabled={busy} onClick={() => void handleCreateNow()}>
                  {busy ? 'Создание копии...' : 'Создать первую копию'}
                </button>
              </div>
            ) : (
              <div className="spider-section">
                <div className="spider-section-title">Код от копии</div>
                <div className="spider-row">
                  <button
                    type="button"
                    className="spider-btn secondary"
                    onClick={() => setShowSavedCode(!showSavedCode)}
                  >
                    {showSavedCode ? 'Скрыть код' : 'Показать код от копии'}
                  </button>
                  <button type="button" className="spider-btn danger" onClick={() => void handleRotateCode()}>
                    Сменить код
                  </button>
                </div>
                {showSavedCode && currentSavedCode && (
                  <div className="spider-code-box" style="margin-top:0.4rem;text-align:center;">
                    {currentSavedCode}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {restoreOpen && (
          <div className="spider-section">
            <div className="spider-section-title">Восстановить из файла .spiderbackup</div>
            <div className="spider-row">
              <input
                type="file"
                multiple
                accept=".spiderbackup,*/*"
                onChange={(e) => void handlePickRestoreFiles(e as unknown as Event)}
              />
            </div>
            <div className="spider-row">
              <input
                type="text"
                className="spider-input"
                placeholder="30-значный код от копии"
                value={restoreCode}
                onInput={(e) => setRestoreCode((e.target as HTMLInputElement).value)}
              />
              <button
                type="button"
                className="spider-btn"
                disabled={busy || restoreSources.length === 0 || !restoreCode.trim()}
                onClick={() => void handleRunRestore()}
              >
                Восстановить
              </button>
            </div>
          </div>
        )}

        {statusMsg && (
          <div className="spider-hint" style="margin-top:0.65rem;color:var(--color-primary);">
            {statusMsg}
          </div>
        )}
      </div>
    </div>
  );
};

export default memo(SpiderBackupModal);
