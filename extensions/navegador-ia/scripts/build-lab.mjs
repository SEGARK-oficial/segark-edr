// Gera a variante de LABORATÓRIO da extensão em `dist/lab/` (ou no diretório do 1º argumento):
// - acrescenta `http://127.0.0.1/*` aos hosts dos content scripts (a página fictícia da prova);
// - troca `src/ambiente.js` para aceitar também o Chromium do Playwright como navegador suportado e, com um arquivo
//   JSON no 2º argumento, para usar esse JSON no lugar de `storage.managed` (a prova local, sem política no sistema).
// A variante de produção (a raiz desta pasta) não tem localhost nem Chromium genérico.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const raiz = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const destino = resolve(process.argv[2] || join(raiz, 'dist', 'lab'));

rmSync(destino, { recursive: true, force: true });
mkdirSync(destino, { recursive: true });
for (const item of ['manifest.json', 'managed_schema.json', 'catalogo.json', 'src']) {
  cpSync(join(raiz, item), join(destino, item), { recursive: true });
}

const manifesto = JSON.parse(readFileSync(join(destino, 'manifest.json'), 'utf8'));
manifesto.name += ' (laboratório)';
for (const cs of manifesto.content_scripts) cs.matches.push('http://127.0.0.1/*');
writeFileSync(join(destino, 'manifest.json'), JSON.stringify(manifesto, null, 2) + '\n');

const gerenciada = process.argv[3] ? JSON.parse(readFileSync(process.argv[3], 'utf8')) : null;
writeFileSync(
  join(destino, 'src', 'ambiente.js'),
  "// VARIANTE DE LABORATÓRIO (scripts/build-lab.mjs): aceita o Chromium do Playwright. Não distribuir.\n" +
    "globalThis.OEDR_AMBIENTE = Object.freeze({ laboratorio: true, navegadores: ['chrome', 'edge'], versaoMinima: 121, gerenciada: " +
    JSON.stringify(gerenciada) +
    ' });\n',
);
console.log('variante de laboratório em', destino);
