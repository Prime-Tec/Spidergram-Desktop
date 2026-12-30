# Desktop test-lab harness (`scripts/testlab`)

Runs Desktop test parts independently (<= 45 min each) and produces normalized `results/<part>.json` files compatible with Android `e2e/lab/summary.py`.

## Usage (where `node_modules` is installed)

```bash
node scripts/testlab/run_part.mjs lab-pc-core results
node scripts/testlab/run_part.mjs lab-pc-critical results
node scripts/testlab/summary.mjs --manifest scripts/testlab/manifest.json --profile pc --results-dir results
```

Reproducers for open findings (expected to fail until fixed):
```bash
```

Cross-platform chat against Android emulator (`SpiderE2ELab`):
```bash
SPIDER_CROSS_CHAT_URL=http://127.0.0.1:8099/ npx vitest run --config vitest.spidergram.config.ts src/spidergram/runtime/cross_chat.test.ts
```
