package web

// The automatic Find Best SNIs panel shows the typed full-retention refusal,
// keeps the existing Retry action available, never turns the refused attempt
// into a selectable target or writes the SNI field, and Retry starts a fresh
// server-issued run without naming the refused one.

import "testing"

func TestSNIAutoRunRetainedLimitOffersFreshRetry(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const opener = $('vlessScanBtn');
  const autoBodies = [];
  let limited = true;
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoBodies.push(entry.body);
      if (limited) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'the first attempt starts a server-issued run');
        return jsonResponse(429, { error: 'sni_auto_run_limit', detail: '5 automatic runs are already retained for this server' });
      }
      assert.deepStrictEqual(entry.body, { new_run: true }, 'Retry starts a fresh run without naming the refused one');
      return jsonResponse(200, batchWith(
        ['fresh.example'],
        [okResult('fresh.example')],
        [],
        ['fresh.example'],
        { run_id: 'run-fresh', attempted: ['fresh.example'], remaining: 0 }
      ));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'error'; }, 'the retained-limit refusal is reported');
  assert.strictEqual($('vlessSniError').hidden, false);
  assert.strictEqual($('vlessSniError').textContent,
    tr('sni_auto_run_limit') + ': 5 automatic runs are already retained for this server');
  assert.strictEqual($('vlessSniActions').hidden, false, 'Retry is offered while the run cap is full');
  assert.strictEqual($('vlessSniRetryBtn').hidden, false, 'the existing Retry control is visible');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0,
    'nothing from a refused start is selectable');
  assert.strictEqual($('installVlessSni').value, 'gateway.icloud.com', 'the refusal never writes the SNI input');
  assert.strictEqual(autoBodies.length, 1);

  limited = false;
  $('vlessSniRetryBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'Retry starts a fresh run and finds a recommendation');
  assert.strictEqual(autoBodies.length, 2);
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 1);
  assert.strictEqual($('vlessSniActions').hidden, true, 'the retry action row hides after a successful fresh run');
  console.log('AUTO_SNI_LIMIT_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_LIMIT_PASS")
}
