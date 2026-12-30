/** As in vite/client, for tsconfig.spidergram.json, which does not have it. */
interface ImportMetaEnv {
  readonly TG_SPIDER_TESTLAB?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
