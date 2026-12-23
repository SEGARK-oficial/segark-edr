// Ambiente da extensão. Produção: só Chrome e Edge (≥ 121) contam como navegador suportado. A variante de
// laboratório (scripts/build-lab.mjs) troca este arquivo para aceitar também o Chromium do Playwright.
globalThis.OEDR_AMBIENTE = Object.freeze({ laboratorio: false, navegadores: ['chrome', 'edge'], versaoMinima: 121 });
