#!/usr/bin/env bash
# Dentro do contêiner da prova (prova/run.sh): copia a extensão, gera a variante de laboratório e roda o Playwright.
set -euo pipefail
rm -rf /w && cp -r /ext /w && rm -rf /w/node_modules /w/dist
ln -s /opt/prova/node_modules /w/node_modules
cd /w
node --test testes/*.test.js 2>&1 | tee "$EVIDENCIA/node-test.txt" | tail -8
node scripts/build-lab.mjs /w/dist/lab
# cópia exata da variante de produção (só o que vai no pacote)
mkdir -p /w/dist/prod && cp -r manifest.json managed_schema.json catalogo.json src /w/dist/prod/
export EXT_LAB=/w/dist/lab EXT_PROD=/w/dist/prod
npx playwright --version | tee "$EVIDENCIA/playwright-versao.txt"
set +e
npx playwright test -c prova/playwright.config.js "$@" 2>&1 | tee "$EVIDENCIA/playwright.txt"
rc=${PIPESTATUS[0]}
exit "$rc"
