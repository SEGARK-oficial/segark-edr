#!/usr/bin/env sh
# Prova local da extensão gerenciada (fase 4A) no receptor de dados sintéticos.
#
#   extensions/navegador-ia/prova/run.sh [filtro do Playwright, ex.: -g "pessoal"]
#
# Sobe um contêiner descartável (docker run --rm) com o Playwright 1.63.0 e o Chromium dele; escreve a política
# corporativa REAL em /etc/chromium/policies/managed/ DENTRO do contêiner; carrega a variante de laboratório da
# extensão desempacotada com perfil temporário. Não instala nada no host e não toca no navegador do usuário.
# Evidência fora do git: $EVIDENCIA_RAIZ/<data>/ (padrão: navegador-ia-evidencia na pasta temporária).
# PROVA_IMAGEM e PROVA_NOME trocam a etiqueta da imagem e o nome do contêiner (para rodar ao lado de outra prova).
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
ext="$(cd "$aqui/.." && pwd)"
raiz_ev="${EVIDENCIA_RAIZ:-${TMPDIR:-/tmp}/navegador-ia-evidencia}"
ev="$raiz_ev/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$ev"
img="${PROVA_IMAGEM:-oedr4a-prova:1}"
nome="${PROVA_NOME:-oedr4a-prova-$$}"
docker build -q -t "$img" "$aqui" >/dev/null
rc=0
docker run --rm --name "$nome" --ipc=host -v "$ext":/ext:ro -v "$ev":/evidencia -e EVIDENCIA=/evidencia "$img" bash /ext/prova/dentro.sh "$@" || rc=$?
echo "evidência: $ev"
exit $rc
