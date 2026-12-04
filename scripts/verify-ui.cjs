/* Usage: NODE_PATH=<temporary QA install>/node_modules node scripts/verify-ui.cjs [base URL] [output dir] */
const { chromium } = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const base = process.argv[2] || 'http://127.0.0.1:8787';
const out = process.argv[3] || '/private/tmp/bt-url-ui-results';
fs.mkdirSync(out, { recursive: true });

(async () => {
  const browser = await chromium.launch(process.env.BT_URL_QA_CHROME ? { executablePath: process.env.BT_URL_QA_CHROME } : {});
  const findings = [];
  for (const colorScheme of ['dark', 'light']) {
    for (const width of [320, 375, 768, 1280]) {
      const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme, reducedMotion: 'reduce', acceptDownloads: true });
      const page = await context.newPage();
      const errors = [];
      let expectedHttpError = false;
      page.on('pageerror', e => errors.push(e.message));
      page.on('console', m => { if (m.type() === 'error' && !(expectedHttpError && m.text().includes('429'))) errors.push(m.text()); });
      await page.goto(base);
      await page.locator('#status').filter({ hasText: 'TI' }).waitFor();
      await page.screenshot({ path: path.join(out, `home-${colorScheme}-${width}.png`), fullPage: true });
      await page.route('**/static/qa-axe.js', route => route.fulfill({ contentType: 'application/javascript', body: fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8') }));
      await page.addScriptTag({ url: base + '/static/qa-axe.js' });
      async function check(state) {
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        assert.equal(overflow, 0, `${state} ${width}: overflow`);
        const violations = await page.evaluate(async () => (await axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa', 'best-practice'] } })).violations.map(v => ({ id: v.id, nodes: v.nodes.map(n => ({ target: n.target, summary: n.failureSummary })) })));
        findings.push({ state, colorScheme, width, violations });
        const small = await page.evaluate(() => [...document.querySelectorAll('button,input,select,summary,a[href]')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.height && (r.width < 24 || r.height < 24); }).map(e => e.outerHTML.slice(0, 100)));
        assert.deepEqual(small, [], `${state}: small targets`);
        assert.deepEqual(violations, [], JSON.stringify({ state, colorScheme, width, violations }));
      }
      await check('home');
      // Analyse réelle, réutilisable en cache ; aucune clé API requise.
      await page.locator('#url').fill('https://example.com/');
      await page.locator('#submit').click();
      await page.locator('#result').waitFor({ state: 'visible', timeout: 90000 });
      assert(Number(await page.locator('#feature-count').textContent()) > 100);
      await check('report');
      if (width === 1280) {
        await page.locator('html').evaluate(e => { e.style.fontSize = '200%'; });
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, '200% text overflow');
        await page.locator('html').evaluate(e => { e.style.fontSize = ''; });
      }
      await page.screenshot({ path: path.join(out, `report-${colorScheme}-${width}.png`), fullPage: true });
      await page.locator('#feature-search').fill('formulaire');
      assert(await page.locator('.feature-row').count() > 0);
      await page.locator('#feature-search').fill('zzzzzz-no-match');
      assert.equal(await page.locator('.feature-row').count(), 0);
      await page.locator('#feature-search').fill('');
      await page.locator('#feature-group').selectOption('TLS / disponibilité');
      assert.equal(await page.locator('details.group').count(), 1);
      await page.locator('#available-only').check();
      assert.equal(await page.locator('.feature-value .na').count(), 0);
      const downloadEvent = page.waitForEvent('download');
      await page.locator('#export-report').click();
      const download = await downloadEvent;
      const exported = JSON.parse(fs.readFileSync(await download.path(), 'utf8'));
      assert(exported.observations.length > 100);
      if (width === 1280) {
        const chosen = colorScheme === 'dark' ? 'light' : 'dark';
        await page.locator('#theme').selectOption(chosen);
        await page.reload();
        assert.equal(await page.locator('html').getAttribute('data-theme'), chosen);
        // Validation au clavier et focus visible.
        await page.locator('#url').fill('');
        await page.locator('#url').focus();
        await page.keyboard.press('Enter');
        assert.equal(await page.locator('#url').getAttribute('aria-invalid'), 'true');
        assert(await page.locator('#url').evaluate(e => e === document.activeElement));
        assert(await page.locator('#url').evaluate(e => getComputedStyle(e).outlineStyle !== 'none'));
        await page.locator('#url').fill('https://example.com/');
        await page.keyboard.press('Enter');
        await page.locator('#result').waitFor({ state: 'visible' });
        // Contenu tiers hostile : doit rester du texte, même dans une valeur structurée.
        const fixture = JSON.parse(JSON.stringify(exported));
        fixture.observations[0].value = '<img src=x onerror="window.INJECTED=true">';
        await page.route('**/api/analyze', route => route.fulfill({ json: fixture }));
        await page.locator('#submit').click();
        await page.locator('#result').waitFor({ state: 'visible' });
        assert.equal(await page.evaluate(() => Boolean(window.INJECTED)), false);
        assert.equal(await page.locator('#collected img').count(), 0);
        await page.unroute('**/api/analyze');
        // Chargement, refus serveur et reprise après Retry-After.
        await page.route('**/api/analyze', async route => {
          await new Promise(resolve => setTimeout(resolve, 300));
          await route.fulfill({ status: 429, headers: { 'Retry-After': '2' }, json: { error: { message: 'Quota de test atteint.' } } });
        });
        expectedHttpError = true;
        await page.locator('#submit').click();
        assert(await page.locator('#loading').isVisible());
        await page.locator('#error').waitFor({ state: 'visible' });
        assert(await page.locator('#submit').isDisabled());
        await page.waitForFunction(() => !document.getElementById('submit').disabled, { timeout: 5000 });
        await page.screenshot({ path: path.join(out, `error-${colorScheme}.png`) });
        await page.unroute('**/api/analyze');
      }
      assert.deepEqual(errors, [], `browser errors: ${errors}`);
      await context.close();
      console.log(`PASS ${colorScheme} ${width}px`);
    }
  }
  fs.writeFileSync(path.join(out, 'checks.json'), JSON.stringify(findings, null, 2));
  await browser.close();
})().catch(error => { console.error(error); process.exit(1); });
