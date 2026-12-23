# Imagem da prova local: o Playwright 1.63.0 (o mesmo do web/) com o Chromium dele. Nada é instalado no host.
FROM mcr.microsoft.com/playwright:v1.63.0-noble
WORKDIR /opt/prova
RUN npm init -y >/dev/null && npm install --no-audit --no-fund --silent @playwright/test@1.63.0
