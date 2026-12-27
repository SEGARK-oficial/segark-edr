// Conferência periódica dos seletores do catálogo (`accountSelector`, `responseSelector`). Os sites mudam sem aviso:
// um seletor só vale enquanto alguém o confere.
//
//   node scripts/conferir-seletores.mjs                        lista o que não é lido e o que venceu (mais de 90 dias)
//   node scripts/conferir-seletores.mjs --abrir <perfil>       abre cada app que tem seletor num Chromium com esse perfil
//                                                              (conta de TESTE já conectada) e procura cada seletor
//   --catalogo <arquivo>, --sem-janela                         outro catálogo (o do laboratório, por exemplo); sem janela
//
// Sai com 1 quando um seletor venceu ou não achou nada. Não lê nem imprime o texto da página. Não roda no CI: precisa
// de conta e de rede. Depois de conferir, atualize `seletoresConferidosEm` no catálogo.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const VALIDADE_DIAS = 90;
const raiz = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (nome) => {
  const i = process.argv.indexOf(nome);
  return i < 0 ? null : process.argv[i + 1];
};
const catalogo = JSON.parse(readFileSync(arg('--catalogo') || join(raiz, 'catalogo.json'), 'utf8'));
const CAMPOS = { accountSelector: 'conta', responseSelector: 'resposta' };
let falhas = 0;

for (const [campo, nome] of Object.entries(CAMPOS)) {
  const sem = catalogo.apps.filter((a) => !a[campo]);
  console.log(`${nome}: lida em ${catalogo.apps.length - sem.length} de ${catalogo.apps.length} apps`);
}
const com = catalogo.apps.filter((a) => Object.keys(CAMPOS).some((c) => a[c]));
for (const a of com) {
  const dias = (Date.now() - Date.parse(a.seletoresConferidosEm)) / 86400000;
  if (!(dias <= VALIDADE_DIAS)) {
    falhas++;
    console.log(`vencido: ${a.id} (conferido em ${a.seletoresConferidosEm || 'data ausente'})`);
  }
}

const perfil = arg('--abrir');
if (perfil && com.length) {
  const { chromium } = createRequire(import.meta.url)(join(raiz, '..', '..', 'web', 'node_modules', 'playwright-core'));
  const contexto = await chromium.launchPersistentContext(resolve(perfil), { channel: 'chromium', headless: process.argv.includes('--sem-janela') });
  for (const a of com) {
    const p = await contexto.newPage();
    try {
      await p.goto(a.url || `https://${a.hosts[0]}/`, { timeout: 30000 });
      for (const [campo, nome] of Object.entries(CAMPOS)) {
        if (!a[campo]) continue;
        const achou = await p.locator(a[campo]).first().waitFor({ state: 'attached', timeout: 15000 }).then(() => true, () => false);
        if (!achou) falhas++;
        console.log(`${achou ? 'ok' : 'NÃO ACHOU'}: ${a.id} ${nome}`);
      }
    } catch (e) {
      falhas++;
      console.log(`NÃO ABRIU: ${a.id}`);
    }
    await p.close();
  }
  await contexto.close();
}
process.exitCode = falhas ? 1 : 0;
