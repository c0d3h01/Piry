const { chromium } = require('playwright');
(async () => {
  // Run: EXT_DIR=<dist copy whose manifest adds tabs + the test hosts> with `wrangler dev --local-protocol https --port 9443` running.
  const ext = process.env.EXT_DIR;
  const ctx = await chromium.launchPersistentContext('', { headless: true, channel: 'chromium', ignoreHTTPSErrors: true,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--ignore-certificate-errors'] });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker');
  const id = sw.url().split('/')[2];
  // A fake login page on a real-looking origin, plus an evil look-alike.
  await ctx.route('https://example.com/**', r => r.fulfill({ contentType: 'text/html', body: '<form><input name="email"><input type="password" name="pw"></form>' }));
  await ctx.route('https://example.com.evil.io/**', r => r.fulfill({ contentType: 'text/html', body: '<form><input name="email"><input type="password" name="pw"></form>' }));
  const site = await ctx.newPage(); await site.goto('https://example.com/login');
  const evil = await ctx.newPage(); await evil.goto('https://example.com.evil.io/login');
  const popup = await ctx.newPage(); await popup.goto(`chrome-extension://${id}/src/popup.html`);
  const send = (msg) => popup.evaluate(m => chrome.runtime.sendMessage(m), msg);
  const tabId = (url) => popup.evaluate(u => chrome.tabs.query({}).then(t => t.find(x => x.url.startsWith(u)).id), url);
  const server = 'https://127.0.0.1:9443';
  const email = `ext-${Date.now()}@example.com`;
  let r = await send({ type: 'create', password: 'correct horse battery staple' });
  console.log('create local vault:', r.ok, r.error || '', 'recovery key len', (await send({ type: 'pendingRecoveryKey' })).value.length);
  await send({ type: 'confirmRecovery' });
  r = await send({ type: 'enableSyncNew', server, email, password: 'correct horse battery staple' });
  console.log('turn on sync:', r.ok, r.error || '', 'new recovery key len', (await send({ type: 'pendingRecoveryKey' })).value.length);
  await send({ type: 'confirmRecovery' });
  r = await send({ type: 'save', item: { type: 'login', name: 'Example', login: { username: 'alice@example.com', password: 'S3cret-pw!', uris: ['https://example.com'] } } });
  console.log('save:', r.ok);
  console.log('sync:', JSON.stringify(await send({ type: 'sync' })));
  const itemId = r.value;
  console.log('matches site:', (await send({ type: 'matches', url: 'https://example.com/login' })).value.length,
              'matches evil:', (await send({ type: 'matches', url: 'https://example.com.evil.io/login' })).value.length);
  r = await send({ type: 'fill', id: itemId, tabId: await tabId('https://example.com/') });
  console.log('fill site:', r.ok, r.error || '', '->', await site.inputValue('input[name=email]'), (await site.inputValue('input[type=password]')).length, 'chars');
  r = await send({ type: 'fill', id: itemId, tabId: await tabId('https://example.com.evil.io/') });
  console.log('fill evil refused:', !r.ok, r.error, '-> evil pw field:', JSON.stringify(await evil.inputValue('input[type=password]')));
  // Content script context must be refused.
  const fromPage = await site.evaluate(() => typeof chrome !== 'undefined' && chrome.runtime ? 'has runtime' : 'no runtime');
  console.log('web page sees chrome.runtime:', fromPage);
  await send({ type: 'lock' });
  console.log('after lock list:', JSON.stringify(await send({ type: 'list' })));
  r = await send({ type: 'unlock', password: 'wrong password!!' }); console.log('wrong unlock:', r.ok, r.error);
  r = await send({ type: 'unlock', password: 'correct horse battery staple' }); console.log('unlock:', r.ok);
  console.log('items after unlock:', (await send({ type: 'list' })).value.map(i => i.name));
  await ctx.close();
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
