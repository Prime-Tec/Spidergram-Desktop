import {
  memo, useEffect, useMemo, useRef, useState,
} from '../../../lib/teact/teact';
import { getActions, getPromiseActions } from '../../../global';

import {
  selectHasLocalOnlyWalletPhrase, selectIsWalletAvailable, selectIsWalletKeyRotationPending,
  selectWalletLocalOnlyNanos, selectWalletSavedWallets,
} from '../../../global/selectors';
import { formatTonAsIcon, formatTonNumber } from '../../../util/localization/format';
import { pause } from '../../../util/schedulers';

import useSelector from '../../../hooks/data/useSelector';
import useFlag from '../../../hooks/useFlag';
import useLang from '../../../hooks/useLang';
import useLastCallback from '../../../hooks/useLastCallback';

import { spidergramRuntime } from '../../../spidergram/runtime/spidergramRuntime';
import SpiderBackupModal from '../../../spidergram/ui/SpiderBackupModal';

import Button from '../../ui/Button';
import ConfirmDialog from '../../ui/ConfirmDialog';

type OwnProps = {
  isOpen: boolean;
  onClose: NoneToVoidFunction;
};

const WALLET_CHECK_TIMEOUT = 10000;

const SignOutDialog = ({ isOpen, onClose }: OwnProps) => {
  const { signOut } = getActions();

  const lang = useLang();
  const [isWalletCheckDone, markWalletCheckDone, unmarkWalletCheckDone] = useFlag();
  const [isWalletCheckTimedOut, setIsWalletCheckTimedOut] = useState(false);
  const [hasSpiderData, setHasSpiderData] = useState(false);
  const [laterCount, setLaterCount] = useState(0);
  const [isBackupModalOpen, setIsBackupModalOpen] = useState(false);
  const walletCheckIdRef = useRef(0);
  const isWalletAvailable = useSelector(selectIsWalletAvailable);
  const hasLocalOnlyWalletPhrase = useSelector(selectHasLocalOnlyWalletPhrase);
  const localOnlyWalletNanos = useSelector(selectWalletLocalOnlyNanos);
  const savedWallets = useSelector(selectWalletSavedWallets);
  const isKeyRotationPending = useSelector(selectIsWalletKeyRotationPending);
  const unbackedWalletNanos = useMemo(() => (
    savedWallets?.reduce((sum, { balance }) => sum + (balance ?? 0n), localOnlyWalletNanos) ?? localOnlyWalletNanos
  ), [savedWallets, localOnlyWalletNanos]);
  // A wallet without Grams may still hold collectibles, which are not loaded here, so any wallet whose keys are
  // only on this device is warned about, as in Telegram Desktop
  const hasUnbackedWallet = isWalletAvailable && (hasLocalOnlyWalletPhrase || Boolean(savedWallets?.length));
  const isKeyRotationWarned = isWalletAvailable && (isKeyRotationPending || isWalletCheckTimedOut);

  // Until the checks answer, the dialog would offer a logout that deletes the local phrases, so the button waits,
  // but no longer than `WALLET_CHECK_TIMEOUT` in case a check stalls
  const checkWallets = useLastCallback(async () => {
    const checkId = ++walletCheckIdRef.current;
    const {
      loadWalletState, loadSavedWallets, loadWalletKeyRotationPending, loadWalletStaking,
    } = getPromiseActions();

    const isChecked = await Promise.race([
      (async () => {
        await loadWalletState();
        await Promise.all([loadSavedWallets(), loadWalletKeyRotationPending(), loadWalletStaking()]);
        return true;
      })(),
      pause(WALLET_CHECK_TIMEOUT).then(() => false),
    ]);

    if (checkId !== walletCheckIdRef.current) return;

    setIsWalletCheckTimedOut(!isChecked);
    markWalletCheckDone();
  });

  useEffect(() => {
    if (isOpen) {
      if (isWalletAvailable) checkWallets();
      setLaterCount(spidergramRuntime.getLaterCount());
      const uid = spidergramRuntime.getCurrentUserId();
      if (uid !== 0n) {
        if (spidergramRuntime.keyStore.hasAnyKeys(uid)) {
          setHasSpiderData(true);
        } else {
          void spidergramRuntime.archive.exportRecords(uid)
            .then((recs) => setHasSpiderData(recs.length > 0))
            .catch(() => setHasSpiderData(false));
        }
      } else {
        setHasSpiderData(false);
      }
      return;
    }

    walletCheckIdRef.current++;
    unmarkWalletCheckDone();
    setIsBackupModalOpen(false);
  }, [isOpen, isWalletAvailable, checkWallets, unmarkWalletCheckDone]);

  const handleConfirm = useLastCallback(() => {
    onClose();
    signOut({ forceInitApi: true });
  });

  return (
    <ConfirmDialog
      isOpen={isOpen}
      onClose={onClose}
      confirmLabel={lang('AccountSettingsLogout')}
      confirmHandler={handleConfirm}
      confirmIsDestructive
      isConfirmLoading={isWalletAvailable && !isWalletCheckDone}
    >
      <p>
        {hasUnbackedWallet && unbackedWalletNanos > 0 ? lang(
          'AreYouSureLogoutGrams',
          { amount: formatTonAsIcon(lang, formatTonNumber(lang, unbackedWalletNanos, true)) },
          { withNodes: true, withMarkdown: true, renderTextFilters: ['br'] },
        ) : lang('SureLogout')}
      </p>
      {hasUnbackedWallet && !unbackedWalletNanos && <p>{lang('WalletLogoutWarning')}</p>}
      {isKeyRotationWarned && <p>{lang('WalletLogoutKeyRotation')}</p>}
      {hasSpiderData && (
        <div className="mt-2">
          <p>
            При выходе ключи и локальный архив шифрованных сообщений на этом компьютере будут удалены.
            Сделайте резервную копию, чтобы не потерять переписку.
          </p>
          <Button
            size="smaller"
            color="primary"
            onClick={() => setIsBackupModalOpen(true)}
          >
            Создать копию перед выходом
          </Button>
        </div>
      )}
      {laterCount > 0 && (
        <p className="mt-2">
          {`Отложенных сообщений, которые ждут на сервере Spidergram: ${laterCount}. `}
          Они уйдут в срок и после выхода, а отменить или изменить их с этого устройства будет уже нельзя.
          Лишние отмените до выхода.
        </p>
      )}
      {isBackupModalOpen && (
        <SpiderBackupModal onClose={() => setIsBackupModalOpen(false)} />
      )}
    </ConfirmDialog>
  );
};

export default memo(SignOutDialog);
