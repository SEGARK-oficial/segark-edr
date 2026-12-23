// Prova local da extensão (roda DENTRO do contêiner; veja prova/run.sh).
'use strict';
const { defineConfig } = require('@playwright/test');
const evid = process.env.EVIDENCIA || '/tmp/evidencia';
module.exports = defineConfig({
  testDir: __dirname,
  testMatch: /.*\.spec\.js$/,
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 60000,
  reporter: [['list'], ['json', { outputFile: evid + '/playwright.json' }]],
});
