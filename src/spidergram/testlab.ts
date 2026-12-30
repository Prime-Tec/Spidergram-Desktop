/**
 * The build for the test bench (SPIDER_TESTLAB=1, branch test-lab-2 only): Telegram's test servers, the mailbox
 * server of the bench, no updates. The places that hold an address compare the variable themselves, so that
 * the bundler drops the branch that is not used; scripts/testlab/guard.mjs looks whether it did.
 */
export const IS_TESTLAB = import.meta.env.TG_SPIDER_TESTLAB === '1';

export const TESTLAB_MARK = import.meta.env.TG_SPIDER_TESTLAB === '1' ? 'spidergram-testlab-build' : '';

/** Made-up accounts of the test servers: 99966XYYYY. No other number is sent anywhere from the bench. */
export function isTestlabPhone(phoneNumber: string) {
  return /^99966[123]\d{4}$/.test(phoneNumber.replace(/\D/g, ''));
}
