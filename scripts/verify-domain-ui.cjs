/* API locale réelle, résolution réseau désactivée dans le serveur de test.
 * NODE_PATH=<QA>/node_modules BT_URL_QA_CHROME=<chromium> node scripts/verify-domain-ui.cjs [URL] [sortie]
 */
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const base = process.argv[2] || 'http://127.0.0.1:8788';
const out = process.argv[3] || '/private/tmp/bt-url-domain-ui';

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch(process.env.BT_URL_QA_CHROME
    ? { executablePath: process.env.BT_URL_QA_CHROME } : {});
  const checks = [];
  try {
    for (const colorScheme of ['dark', 'light']) {
      for (const width of [320, 375, 768, 1280]) {
        const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme,
          reducedMotion: 'reduce', acceptDownloads: true });
        const page = await context.newPage();
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.goto(base);
        await page.route('**/static/qa-axe.js', route => route.fulfill({ contentType: 'application/javascript',
          body: fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8') }));
        await page.addScriptTag({ url: base + '/static/qa-axe.js' });
        async function scan(url) {
          await page.locator('#url').fill(url);
          const response = page.waitForResponse(r => r.url().endsWith('/api/analyze') && r.request().method() === 'POST');
          await page.locator('#submit').click();
          const result = await response;
          assert.equal(result.status(), 200);
          await page.locator('#result').waitFor({ state: 'visible' });
          return result.json();
        }
        for (const host of ['google-login.com', 'login-google.com']) {
          const result = await scan('https://' + host + '/');
          assert.equal(result.domain_comparison.comparison_engine, 'Rust domain_matcher');
          assert(result.domain_comparison.matches.some(m => m.official_domain === 'google.com' && m.techniques.includes('combosquat')));
          assert.match(await page.locator('#url-analysis').textContent(), /google\.com.*mot trompeur/);
        }
        const combo = await scan('https://secure-paypal.com/');
        assert(combo.domain_comparison.matches.some(m => m.official_domain === 'paypal.com'));
        assert.match(await page.locator('#url-analysis').textContent(), /paypal\.com.*mot trompeur/);
        assert.doesNotMatch(await page.locator('#url-analysis').textContent(), /distance null|distance undefined/);
        const idn = await scan('https://xn--pypal-4ve.com/login');
        assert.equal(idn.domain_comparison.matches[0].official_domain, 'paypal.com');
        assert.match(await page.locator('#url-analysis').textContent(), /U\+0430/);
        await page.locator('#feature-group').selectOption('Comparaison des domaines');
        assert.equal(await page.locator('details.group').count(), 1);
        assert.equal(await page.locator('.feature-row').count(), 3);
        assert.match(await page.locator('.feature-value').first().textContent(), /paypal\.com.*U\+0430/);
        assert.equal(await page.locator('.feature-value pre').count(), 0);
        const downloadEvent = page.waitForEvent('download');
        await page.locator('#export-report').click();
        const download = await downloadEvent;
        const exported = JSON.parse(fs.readFileSync(await download.path(), 'utf8'));
        assert.equal(exported.domain_comparison.matches[0].official_domain, 'paypal.com');
        await page.locator('#url-analysis').scrollIntoViewIfNeeded();
        await page.screenshot({ path: path.join(out, `comparison-${colorScheme}-${width}.png`), fullPage: true });
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0);
        const violations = await page.evaluate(async () => (await axe.run(document, {
          runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] },
        })).violations.map(v => ({ id: v.id, targets: v.nodes.map(n => n.target) })));
        assert.deepEqual(violations, []);
        await scan('https://login.amazon.fr/');
        assert.match(await page.locator('#url-analysis').textContent(), /amazon\.fr/);
        assert.match(await page.locator('#url-analysis').textContent(), /Aucune ressemblance détectée/);

        // Les preuves, même hostiles, doivent rester des textes DOM.
        const hostile = '<img src=x onerror="window.INJECTED=true">';
        const fixture = JSON.parse(JSON.stringify(idn));
        fixture.domain_comparison.known_domain = hostile;
        fixture.domain_comparison.matches[0].legitimate_domain = hostile;
        fixture.domain_comparison.matches[0].characters[0].looks_like = hostile;
        fixture.typosquatting.matches = fixture.domain_comparison.matches;
        fixture.observations.find(f => f.name === 'typosquatting_matches').value = fixture.domain_comparison.matches;
        await page.route('**/api/analyze', route => route.fulfill({ json: fixture }));
        await scan('https://example.test/hostile-fixture');
        assert.equal(await page.locator('#url-analysis img').count(), 0);
        assert.equal(await page.locator('#collected img').count(), 0);
        assert.equal(await page.evaluate(() => Boolean(window.INJECTED)), false);
        assert((await page.locator('#url-analysis').textContent()).includes(hostile));
        assert.deepEqual(errors, []);
        checks.push({ colorScheme, width, passed: true, violations });
        await context.close();
        console.log(`PASS domain comparison ${colorScheme} ${width}px`);
      }
    }
    fs.writeFileSync(path.join(out, 'checks.json'), JSON.stringify({
      browser: browser.version(), playwright: require('playwright/package.json').version, checks,
    }, null, 2));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exit(1); });
