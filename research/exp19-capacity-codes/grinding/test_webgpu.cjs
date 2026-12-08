// Drives grinding/index.html in headless Chromium with SwiftShader WebGPU: correctness only.
const { chromium } = require('playwright-core');
const http = require('http');
const fs = require('fs');
const html = fs.readFileSync('/web/index.html');
const srv = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(html); })
  .listen(8765, '127.0.0.1');
const channel = process.argv[2] || undefined;
(async () => {
  const browser = await chromium.launch({ channel, args: ['--enable-unsafe-webgpu', '--use-webgpu-adapter=swiftshader', '--enable-unsafe-swiftshader', '--enable-features=Vulkan'] });
  console.log('browser', browser.version(), 'channel', channel || 'default');
  const page = await browser.newPage();
  page.on('dialog', d => { console.log('DIALOG', d.message()); d.dismiss(); });
  page.on('console', m => { if (m.type() !== 'log') console.log('console', m.type(), m.text()); });
  await page.goto('http://127.0.0.1:8765/');
  await page.waitForFunction(() => !document.getElementById('dev').textContent.startsWith('Checking'), null, { timeout: 60000 });
  console.log('DEV\n' + await page.textContent('#dev'));
  if (await page.isDisabled('#btnTest')) { console.log('NO WEBGPU'); await browser.close(); srv.close(); process.exit(2); }
  await page.click('#btnTest');
  await page.waitForFunction(() => /PASSED|FAILED/.test(document.getElementById('test').textContent), null, { timeout: 600000 });
  console.log('TEST\n' + await page.textContent('#test'));
  await page.fill('#secs', '2');
  await page.click('#btnBench');
  await page.waitForFunction(() => /Best:/.test(document.getElementById('bench').textContent), null, { timeout: 1200000 });
  console.log('BENCH (SwiftShader on CPU; not a device rate)\n' + await page.textContent('#bench'));
  for (const bits of ['12', '16']) {
    await page.fill('#bits', bits);
    await page.click('#btnGrind');
    await page.waitForFunction(() => /CPU check|No witness/.test(document.getElementById('grind').textContent), null, { timeout: 1200000 });
    console.log(`GRIND ${bits}\n` + await page.textContent('#grind'));
  }
  await browser.close(); srv.close();
})().catch(e => { console.error('ERROR', e); process.exit(1); });
