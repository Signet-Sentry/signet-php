<?php
// php tests/run.php   (no PHPUnit needed; exits non-zero on failure)
declare(strict_types=1);
require __DIR__ . '/../src/Signet.php';

use Signet\Client;
use Signet\SignetException;
use Signet\Webhook;

$failures = 0;
function check(string $name, bool $ok): void
{
    global $failures;
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . PHP_EOL;
    if (!$ok) {
        $failures++;
    }
}

/** The SDK's own transport against a local HTTP server: what goes out, what comes back, an error, a CSV answer and the timeout. */
function transportChecks(int $port): array
{
    $c = new Client('sk_test_t', 'http://127.0.0.1:' . $port, null, 0.4, null, 0);
    $r = [];
    $echo = $c->createVerification(['reference' => 'r 1']);
    $r['a POST: method, path, headers and body'] = ($echo['method'] ?? '') === 'POST' && ($echo['path'] ?? '') === '/v1/verifications'
        && ($echo['body'] ?? '') === '{"reference":"r 1"}' && ($echo['authorization'] ?? '') === 'Bearer sk_test_t'
        && ($echo['content_type'] ?? '') === 'application/json' && preg_match('/^[0-9a-f-]{36}$/', (string)($echo['idempotency_key'] ?? '')) === 1
        && strpos((string)($echo['user_agent'] ?? ''), 'signet-php/') === 0;
    $get = $c->customer('cus 1');
    $r['a GET: no body'] = ($get['method'] ?? '') === 'GET' && ($get['path'] ?? '') === '/v1/customers/cus%201' && ($get['body'] ?? null) === '';
    try {
        $c->customer('missing');
        $r['an error: status, code and request id'] = false;
    } catch (SignetException $e) {
        $r['an error: status, code and request id'] = $e->status === 404 && $e->errorCode === 'not_found' && $e->requestId === 'req_t';
    }
    $r['a CSV answer'] = $c->reportTableCsv('summary', 'top') === "a,b\n1,2\n";
    $started = microtime(true);
    try {
        $c->visitor('slow');
        $r['the timeout'] = false;
    } catch (SignetException $e) {
        $r['the timeout'] = $e->status === 0 && microtime(true) - $started < 1.0;
    }
    return $r;
}

if (($argv[1] ?? '') === '--transport') {
    echo json_encode(transportChecks((int)($argv[2] ?? 0)));
    exit(0);
}

$body = '{"event":"deny","session_id":"s_1"}';
$sig = 't=1700000000,v1=fd5ca81d47f3aad3d17991a47463874973f6a8064751819fa95c0cf28248f7a3';
check('webhook: shared vector', Webhook::verify($body, $sig, 'whsec_test', 300, 1700000100));
check('webhook: tampered body', !Webhook::verify($body . ' ', $sig, 'whsec_test', 300, 1700000100));
check('webhook: wrong secret', !Webhook::verify($body, $sig, 'other', 300, 1700000100));
check('webhook: too old', !Webhook::verify($body, $sig, 'whsec_test', 300, 1700000400));
check('webhook: junk header', !Webhook::verify($body, 't=x,v1=ab', 'whsec_test', 300, 1700000100));
check('webhook: missing header', !Webhook::verify($body, null, 'whsec_test'));
$both = 't=1700000000,v1=1b78054a077d581c7f28506075487ca77f53d52a9ffaed9417b72a728cd69524,v1=fd5ca81d47f3aad3d17991a47463874973f6a8064751819fa95c0cf28248f7a3';
check('webhook: rotation, new secret', Webhook::verify($body, $both, 'whsec_new', 300, 1700000100));
check('webhook: rotation, previous secret', Webhook::verify($body, $both, 'whsec_test', 300, 1700000100));
check('webhook: rotation, other secret', !Webhook::verify($body, $both, 'other', 300, 1700000100));

$calls = [];
$transport = function (string $method, string $url, array $headers, ?string $payload) use (&$calls): array {
    $calls[] = compact('method', 'url', 'headers', 'payload');
    if (substr($url, -12) === '/v1/feedback') {
        return [404, '{"error":"not_found","message":"No such session."}'];
    }
    return [200, '{"decision":"allow","risk_score":4}'];
};
$s = new Client('sk_test_x', 'https://api.example/', 'default', 8.0, $transport);
$v = $s->assess('s_1', ['event' => 'login', 'ip' => '203.0.113.5', 'user_agent' => 'UA', 'account_id' => 'u1', 'email' => null]);
check('assess: decision', $v['decision'] === 'allow');
check('assess: risk_score', $v['risk_score'] === 4);
check('assess: url', $calls[0]['url'] === 'https://api.example/v1/assess');
check('assess: auth header', in_array('Authorization: Bearer sk_test_x', $calls[0]['headers'], true));
check('assess: body', json_decode($calls[0]['payload'], true) === ['session_id' => 's_1', 'event' => 'login', 'ip' => '203.0.113.5', 'user_agent' => 'UA', 'account_id' => 'u1', 'profile' => 'default']);
try {
    $s->feedback('s_nope', 'fraud');
    check('feedback: error surfaces', false);
} catch (SignetException $e) {
    check('feedback: error surfaces', $e->status === 404 && $e->errorCode === 'not_found' && $e->retryable === false);
}
foreach ([[402, 'quota_exceeded', false], [402, 'spend_cap_reached', false], [400, 'invalid_body', false], [409, 'idempotency_key_reused', false],
          [409, 'idempotency_in_progress', true], [429, 'rate_limited', true], [500, 'internal', true], [0, 'timeout', true]] as [$st, $c, $r]) {
    check("retryable: $st $c", (new SignetException($st, $c, 'm'))->retryable === $r);
}
try {
    $s->feedback('s_1', 'maybe');
    check('feedback: bad label rejected', false);
} catch (InvalidArgumentException $e) {
    check('feedback: bad label rejected', true);
}

$calls = [];
$s->createDecoy('promo_code', ['like' => 'SPRING-24AB', 'value' => null]);
$s->decoys();
$s->removeDecoy('dc_1');
$s->promoCheck('spring', ['code' => 'K7TX-93QP']);
check('decoys: create', $calls[0]['method'] === 'POST' && $calls[0]['url'] === 'https://api.example/v1/decoys' && json_decode($calls[0]['payload'], true) === ['kind' => 'promo_code', 'like' => 'SPRING-24AB']);
check('decoys: list', $calls[1]['method'] === 'GET' && $calls[1]['url'] === 'https://api.example/v1/decoys');
check('decoys: remove', $calls[2]['method'] === 'DELETE' && $calls[2]['url'] === 'https://api.example/v1/decoys/dc_1');
check('promo check: typed code', json_decode($calls[3]['payload'], true) === ['campaign' => 'spring', 'code' => 'K7TX-93QP']);

$calls = [];
$s->createRecovery('s_1', ['account_id' => 'u1', 'steps' => ['id'], 'amount' => null]);
$s->recovery('rc_1');
check('recovery: offer', $calls[0]['url'] === 'https://api.example/v1/recoveries' && json_decode($calls[0]['payload'], true) === ['session_id' => 's_1', 'account_id' => 'u1', 'steps' => ['id']]);
check('recovery: read', $calls[1]['method'] === 'GET' && $calls[1]['url'] === 'https://api.example/v1/recoveries/rc_1');

$calls = [];
$s->visitor('v/1');
check('visitor: read', $calls[0]['method'] === 'GET' && $calls[0]['url'] === 'https://api.example/v1/visitors/v%2F1');

$calls = [];
$s->risk->create([['type' => 'session', 'id' => 's_1'], ['type' => 'email', 'decision' => 'allow', 'risk_score' => 10]], ['base' => 0.3, 'emphasis' => ['email' => 'low']]);
check('risk: create', $calls[0]['method'] === 'POST' && $calls[0]['url'] === 'https://api.example/v1/risk'
    && json_decode($calls[0]['payload'], true) === ['evidence' => [['type' => 'session', 'id' => 's_1'], ['type' => 'email', 'decision' => 'allow', 'risk_score' => 10]], 'base' => 0.3, 'emphasis' => ['email' => 'low']]);
try {
    $s->risk->create([]);
    check('risk: evidence is required', false);
} catch (InvalidArgumentException $e) {
    check('risk: evidence is required', true);
}

$calls = [];
$api = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$calls): array {
    $calls[] = [$method, substr($url, strlen('https://api.example')), $payload];
    return strpos($url, '/ck_1') !== false ? [204, ''] : [200, '{"id":"x_1"}'];
});
check('verification: link', $api->createVerification(['level' => 2, 'reference' => 'cust-1', 'min_age' => null])['id'] === 'x_1');
$api->verification('ver_1');
$api->createPhotoProof(['reference' => 'claim 7', 'customer' => 'cust-1', 'shots' => 2]);
$api->photoProof('pp_1');
$api->photoProofManifest('pp_1');
$api->deletePhotoProof('pp_1');
$api->startWorkflow('wf_1', ['reference' => 'order-1', 'account_id' => 'cust-1', 'amount' => 20, 'currency' => 'USD']);
$api->startWorkflow('wf_1');
$api->workflowSession('ws_1');
$api->workflowSessions(['account_id' => 'a b', 'limit' => 5]);
$api->workflowSessions();
$api->cancelWorkflowSession('ws_1');
$api->workflowSession('ws_1', 'wf_1');
$api->cancelWorkflowSession('ws_1', 'wf_1');
try { $api->workflowSession(''); check('workflow session: an empty id is refused', false); } catch (\InvalidArgumentException $e) { check('workflow session: an empty id is refused', true); }
$api->checkCameraKey('cust/1', ['reason' => 'Change your payout account']);
$api->cameraKeys('cust/1');
check('camera key: removed', $api->removeCameraKey('cust/1', 'ck_1') === []);
$api->removeAllCameraKeys('cust/1');
$api->logProof(['workflow_session_id' => 'ws_1']);
check('verifications, photo proofs, workflows and camera keys: calls', $calls === [
    ['POST', '/v1/verifications', '{"level":2,"reference":"cust-1"}'],
    ['GET', '/v1/verifications/ver_1', null],
    ['POST', '/v1/photo-proofs', '{"reference":"claim 7","customer":"cust-1","shots":2}'],
    ['GET', '/v1/photo-proofs/pp_1', null],
    ['GET', '/v1/photo-proofs/pp_1/manifest', null],
    ['DELETE', '/v1/photo-proofs/pp_1', null],
    ['POST', '/v1/workflows/wf_1/sessions', '{"reference":"order-1","account_id":"cust-1","amount":20,"currency":"USD"}'],
    ['POST', '/v1/workflows/wf_1/sessions', '{}'],
    ['GET', '/v1/workflow-sessions/ws_1', null],
    ['GET', '/v1/workflow-sessions?account_id=a%20b&limit=5', null],
    ['GET', '/v1/workflow-sessions', null],
    ['POST', '/v1/workflow-sessions/ws_1/cancel', '{}'],
    ['GET', '/v1/workflows/wf_1/sessions/ws_1', null],
    ['POST', '/v1/workflows/wf_1/sessions/ws_1/cancel', '{}'],
    ['POST', '/v1/accounts/cust%2F1/camera-keys/check', '{"reason":"Change your payout account"}'],
    ['GET', '/v1/accounts/cust%2F1/camera-keys', null],
    ['DELETE', '/v1/accounts/cust%2F1/camera-keys/ck_1', null],
    ['DELETE', '/v1/accounts/cust%2F1/camera-keys', null],
    ['GET', '/v1/log/proof?kind=workflow&id=ws_1', null],
]);
$calls = [];
$api->createWorkflowLink('wf_1', ['mode' => 'live', 'per_day' => 5, 'allow' => ['reference'], 'name' => null]);
$api->workflowLinks('wf_1');
$api->updateWorkflowLink('wf_1', 'wl_1', ['active' => false]);
$api->replaceWorkflowLinkSecret('wf_1', 'wl_1');
$api->deleteWorkflowLink('wf_1', 'wl_1');
$api->workflowResults('wf_1', ['days' => 7]);
check('workflow links: calls', $calls === [
    ['POST', '/v1/workflows/wf_1/links', '{"mode":"live","per_day":5,"allow":["reference"]}'],
    ['GET', '/v1/workflows/wf_1/links', null],
    ['PUT', '/v1/workflows/wf_1/links/wl_1', '{"active":false}'],
    ['POST', '/v1/workflows/wf_1/links/wl_1/secret', '{}'],
    ['DELETE', '/v1/workflows/wf_1/links/wl_1', null],
    ['GET', '/v1/workflows/wf_1/results?days=7', null],
]);
check('workflow link: signed as the server checks it', \Signet\Client::signWorkflowLink('https://s.example/go/a/b', ['reference' => "order 1001/\u{00e9}'(x)", 'email' => 'a+b@example.com', 'account_id' => null], 'wls_secret', 3600, 1800000000)
    === 'https://s.example/go/a/b?email=a%2Bb%40example.com&exp=1800003600&reference=order%201001%2F%C3%A9%27%28x%29&sig=2077e27fda4a8d473e5b11b76b619eb582219ae85afd939c9d1da01eff1df5dc');
try {
    $api->startWorkflow('');
    check('workflow: an id is required', false);
} catch (InvalidArgumentException $e) {
    check('workflow: an id is required', true);
}
try {
    $api->cameraKeys('');
    check('camera keys: an account is required', false);
} catch (InvalidArgumentException $e) {
    check('camera keys: an account is required', true);
}

$calls = [];
$passkeys = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$calls): array {
    $calls[] = [$method, substr($url, strlen('https://api.example')), $payload];
    return substr($url, -6) === '/pky_1' ? [204, ''] : [200, '{"verified":true,"binding":"key","data":[]}'];
});
$credential = ['id' => 'AQ', 'type' => 'public-key', 'response' => ['clientDataJSON' => 'e30', 'signature' => 'AA']];
$passkeys->passkeyOptions('cust/1', 's_1', 'create', 'Jordan');
$passkeys->createPasskey('cust/1', 's_1', $credential, 'Laptop');
check('passkeys: checked', $passkeys->checkPasskey('cust/1', 's_1', $credential)['binding'] === 'key');
$passkeys->passkeys('cust/1');
check('passkeys: removed', $passkeys->removePasskey('cust/1', 'pky_1') === []);
$passkeys->removeAllPasskeys('cust/1');
$sent = '"credential":{"id":"AQ","type":"public-key","response":{"clientDataJSON":"e30","signature":"AA"}}';
check('passkeys: calls', $calls === [
    ['POST', '/v1/accounts/cust%2F1/passkeys/options', '{"session_id":"s_1","purpose":"create","user_name":"Jordan"}'],
    ['POST', '/v1/accounts/cust%2F1/passkeys', '{"session_id":"s_1",' . $sent . ',"label":"Laptop"}'],
    ['POST', '/v1/accounts/cust%2F1/passkeys/check', '{"session_id":"s_1",' . $sent . '}'],
    ['GET', '/v1/accounts/cust%2F1/passkeys', null],
    ['DELETE', '/v1/accounts/cust%2F1/passkeys/pky_1', null],
    ['DELETE', '/v1/accounts/cust%2F1/passkeys', null],
]);
try {
    $passkeys->passkeys('');
    check('passkeys: an account is required', false);
} catch (InvalidArgumentException $e) {
    check('passkeys: an account is required', true);
}

$urls = [];
$lookup = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$urls): array {
    $urls[] = $method . ' ' . substr($url, strlen('https://api.example'));
    return [200, strpos($url, 'order_id=none') !== false ? '{"data":[]}' : '{"data":[{"id":"rcpt_1","verified":true}]}'];
});
check('receipts: by order', $lookup->receiptForOrder('#1001 & co')['id'] === 'rcpt_1');
check('receipts: none', $lookup->receiptForOrder('none') === null);
$lookup->receipt('rcpt_1');
$lookup->receiptProof('rcpt_1');
$lookup->logProof(['assessment_id' => 42]);
$lookup->logProof(['session_id' => 's_1']);
$lookup->logProof(['verification_id' => 'ver_1']);
check('receipts and log: urls', $urls === ['GET /v1/receipts?order_id=%231001%20%26%20co', 'GET /v1/receipts?order_id=none', 'GET /v1/receipts/rcpt_1', 'GET /v1/receipts/rcpt_1/proof',
    'GET /v1/log/proof?kind=assessment&id=42', 'GET /v1/log/proof?kind=assessment&session_id=s_1', 'GET /v1/log/proof?kind=verification&id=ver_1']);
try {
    $lookup->logProof([]);
    check('log: an id is required', false);
} catch (InvalidArgumentException $e) {
    check('log: an id is required', true);
}

// Customers, transactions, screenings, phone, link and bank checks, and verification list, cancel and review.
$sent = [];
$more = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$sent): array {
    $sent[] = [$method, substr($url, strlen('https://api.example')), $payload === null ? null : json_decode($payload, true)];
    return [200, '{}'];
});
$more->verifications(['status' => 'completed', 'limit' => 5, 'starting_after' => 'ver_9']);
$more->cancelVerification('ver_1');
$more->reviewVerification('ver_1', 'approved', 'Checked by hand.');
$more->screenName('Sam Test Sanctioned', ['date_of_birth' => '1965']);
$more->phoneCheck('+14155550100', ['session_id' => 's_1']);
$more->urlCheck('https://example.com/a');
$more->urlCheckBatch(['https://example.com/a', 'https://example.com/b']);
$more->reportUrl('https://example.com/bad', ['malicious' => true]);
$more->bankVerify(['routing_number' => '011000015', 'account_number' => '12345678', 'account_holder_name' => 'Ada Lovelace']);
$more->createBankLink(['iban' => 'GB82WEST12345698765432', 'account_id' => 'u1']);
$more->bankLink('bl_1');
$more->confirmBankLink('bl_1', [12, 34]);
$more->deleteBankLink('bl_1');
$more->createCustomer(['reference' => 'u1', 'first_name' => 'Ada', 'last_name' => 'Lovelace']);
$more->upsertCustomer('u 1', ['email' => 'ada@example.com']);
$more->customer('cus_1');
$more->updateCustomer('cus_1', ['country' => 'GB']);
$more->customers(['kyc_status' => 'verified', 'due_for_review' => true]);
$more->deleteCustomer('cus_1');
$more->setCustomerStatus('cus_1', 'suspended', 'Asked us to pause.');
$more->createCustomerVerification('cus_1', ['checks' => ['document']]);
$more->screenCustomer('cus_1');
$more->customerEvents('cus_1', ['limit' => 10]);
$more->customerNotes('cus_1');
$more->addCustomerNote('cus_1', 'Called back.');
$more->customerRelationships('cus_b');
$more->addCustomerRelationship('cus_b', 'cus_1', 'director', ['ownership_percent' => 30]);
$more->removeCustomerRelationship('cus_b', 'rel_1');
$more->createTransaction(['external_id' => 'o1', 'customer' => 'u1', 'amount' => 25, 'currency' => 'USD']);
$more->createTransactions([['external_id' => 'o2', 'customer' => 'u1', 'amount' => 5]], ['backfill' => true]);
$more->transaction('txn_1');
$more->transactions(['customer' => 'u1', 'has_alert' => true]);
$more->setTransactionStatus('txn_1', 'charged_back');
$want = [
    ['GET', '/v1/verifications?status=completed&limit=5&starting_after=ver_9', null],
    ['POST', '/v1/verifications/ver_1/cancel', []],
    ['POST', '/v1/verifications/ver_1/review', ['outcome' => 'approved', 'note' => 'Checked by hand.']],
    ['POST', '/v1/screenings', ['name' => 'Sam Test Sanctioned', 'date_of_birth' => '1965']],
    ['POST', '/v1/phone/check', ['phone' => '+14155550100', 'session_id' => 's_1']],
    ['POST', '/v1/url/check', ['url' => 'https://example.com/a']],
    ['POST', '/v1/url/check/batch', ['urls' => ['https://example.com/a', 'https://example.com/b']]],
    ['POST', '/v1/url/report', ['url' => 'https://example.com/bad', 'malicious' => true]],
    ['POST', '/v1/bank/verify', ['routing_number' => '011000015', 'account_number' => '12345678', 'account_holder_name' => 'Ada Lovelace']],
    ['POST', '/v1/bank/links', ['iban' => 'GB82WEST12345698765432', 'account_id' => 'u1']],
    ['GET', '/v1/bank/links/bl_1', null],
    ['POST', '/v1/bank/links/bl_1/confirm', ['amounts_cents' => [12, 34]]],
    ['DELETE', '/v1/bank/links/bl_1', null],
    ['POST', '/v1/customers', ['reference' => 'u1', 'first_name' => 'Ada', 'last_name' => 'Lovelace']],
    ['PUT', '/v1/customers/u%201', ['email' => 'ada@example.com']],
    ['GET', '/v1/customers/cus_1', null],
    ['PATCH', '/v1/customers/cus_1', ['country' => 'GB']],
    ['GET', '/v1/customers?kyc_status=verified&due_for_review=true', null],
    ['DELETE', '/v1/customers/cus_1', null],
    ['POST', '/v1/customers/cus_1/status', ['status' => 'suspended', 'reason' => 'Asked us to pause.']],
    ['POST', '/v1/customers/cus_1/verifications', ['checks' => ['document']]],
    ['POST', '/v1/customers/cus_1/screen', []],
    ['GET', '/v1/customers/cus_1/events?limit=10', null],
    ['GET', '/v1/customers/cus_1/notes', null],
    ['POST', '/v1/customers/cus_1/notes', ['text' => 'Called back.']],
    ['GET', '/v1/customers/cus_b/relationships', null],
    ['POST', '/v1/customers/cus_b/relationships', ['person' => 'cus_1', 'role' => 'director', 'ownership_percent' => 30]],
    ['DELETE', '/v1/customers/cus_b/relationships/rel_1', null],
    ['POST', '/v1/transactions', ['external_id' => 'o1', 'customer' => 'u1', 'amount' => 25, 'currency' => 'USD']],
    ['POST', '/v1/transactions/batch', ['transactions' => [['external_id' => 'o2', 'customer' => 'u1', 'amount' => 5]], 'backfill' => true]],
    ['GET', '/v1/transactions/txn_1', null],
    ['GET', '/v1/transactions?customer=u1&has_alert=true', null],
    ['POST', '/v1/transactions/txn_1/status', ['status' => 'charged_back']],
];
foreach ($want as $i => $w) {
    check('new methods: ' . $w[0] . ' ' . $w[1], ($sent[$i] ?? null) === $w);
}
check('new methods: no more calls', count($sent) === count($want));
foreach (['review outcome' => fn() => $more->reviewVerification('ver_1', 'maybe'), 'customer id' => fn() => $more->customer(''), 'two amounts' => fn() => $more->confirmBankLink('bl_1', [12])] as $what => $call) {
    try {
        $call();
        check('new methods: refuses a bad ' . $what, false);
    } catch (InvalidArgumentException $e) {
        check('new methods: refuses a bad ' . $what, true);
    }
}

// An update keeps null, which clears a field; a create leaves it out.
$sent = [];
$more->updateCustomer('cus_1', ['email' => null, 'address' => ['postal_code' => null]]);
$more->upsertCustomer('u1', ['phone' => null]);
$more->createCustomer(['reference' => 'u1', 'email' => null]);
check('update keeps null', array_slice($sent, -3) === [
    ['PATCH', '/v1/customers/cus_1', ['email' => null, 'address' => ['postal_code' => null]]],
    ['PUT', '/v1/customers/u1', ['phone' => null]],
    ['POST', '/v1/customers', ['reference' => 'u1']],
]);

// An error carries the request id and the field it is about.
$failing = new Client('sk_test_x', 'https://api.example', null, 8.0, fn() => [400, '{"error":"invalid_request","message":"amount must be a number.","param":"amount","request_id":"req_body"}', ['X-Request-Id' => 'req_header']]);
try {
    $failing->createTransaction(['external_id' => 'o1', 'customer' => 'u1', 'amount' => 'x']);
    check('error: thrown', false);
} catch (SignetException $e) {
    check('error: request id and param from the body', $e->status === 400 && $e->requestId === 'req_body' && $e->param === 'amount');
}
$bare = new Client('sk_test_x', 'https://api.example', null, 8.0, fn() => [502, '', ['X-Request-Id' => 'req_header']], 0);
try {
    $bare->customer('cus_1');
    check('error: thrown without a body', false);
} catch (SignetException $e) {
    check('error: request id from the header', $e->errorCode === 'http_502' && $e->requestId === 'req_header' && $e->param === null);
}

// Retries: what is safe, with one Idempotency-Key per call, and nothing else.
$seen = [];
$answers = [];
$transport = function (string $method, string $url, array $headers, ?string $payload) use (&$seen, &$answers): array {
    $key = null;
    foreach ($headers as $h) {
        if (stripos($h, 'Idempotency-Key: ') === 0) {
            $key = substr($h, strlen('Idempotency-Key: '));
        }
    }
    $seen[] = [$method, $key];
    $next = array_shift($answers);
    if ($next === 'down') {
        throw new SignetException(0, 'network_error', 'connection refused');
    }
    return $next;
};
$retrying = new Client('sk_test_x', 'https://api.example', null, 8.0, $transport, 2, 0.0);
$answers = ['down', [503, ''], [201, '{"id":"ver_1"}']];
check('retry: no answer, then 503, then the answer', ($retrying->createVerification(['reference' => 'r'])['id'] ?? null) === 'ver_1' && count($seen) === 3);
check('retry: one key, a UUID, on every try', preg_match('/^[0-9a-f-]{36}$/', (string)$seen[0][1]) === 1 && $seen[1][1] === $seen[0][1] && $seen[2][1] === $seen[0][1]);
$seen = [];
$answers = [[500, ''], [502, ''], [503, '{"error":"busy","message":"Busy."}']];
try {
    $retrying->createVerification();
    check('retry: two at most', false);
} catch (SignetException $e) {
    check('retry: two at most, then the error', $e->status === 503 && $e->errorCode === 'busy' && count($seen) === 3);
}
// A 402 (allowance used up) is never tried again, even with a short Retry-After.
foreach ([[400, []], [402, []], [402, ['Retry-After' => '1']], [404, []], [409, []], [429, []], [429, ['Retry-After' => '3600']]] as [$status, $hdrs]) {
    $seen = [];
    $answers = [[$status, '{"error":"no","message":"No."}', $hdrs]];
    try {
        $retrying->createVerification();
    } catch (SignetException $e) {
    }
    check('retry: not after ' . $status . ($hdrs ? ' with a long Retry-After' : ''), count($seen) === 1);
}
$seen = [];
$answers = [[429, '', ['Retry-After' => '0']], [200, '{"id":"ver_2"}']];
check('retry: a 429 that says when', ($retrying->createVerification()['id'] ?? null) === 'ver_2' && count($seen) === 2);
$seen = [];
$answers = [[409, '{"error":"idempotency_in_progress","message":"Still running."}'], [201, '{"id":"ver_3"}']];
check('retry: the first try still running', ($retrying->createVerification()['id'] ?? null) === 'ver_3' && $seen[0][1] === $seen[1][1]);
$seen = [];
$answers = [[502, ''], [200, '{}']];
$retrying->verification('ver_1');
check('retry: a GET too, without a key', $seen === [['GET', null], ['GET', null]]);
$seen = [];
$answers = [[201, '{}'], [201, '{}']];
$retrying->createVerification();
$retrying->createVerification();
check('retry: a new call gets a new key', $seen[0][1] !== $seen[1][1]);
$seen = [];
$answers = [[500, ''], [201, '{}']];
$retrying->withIdempotencyKey('order-1001')->createVerification();
check('retry: your own key wins', $seen === [['POST', 'order-1001'], ['POST', 'order-1001']]);
$seen = [];
$answers = [[503, '']];
try {
    (new Client('sk_test_x', 'https://api.example', null, 8.0, $transport, 0))->createVerification();
} catch (SignetException $e) {
}
check('retry: 0 turns it off', count($seen) === 1);

// Booleans in queries are true/false, and an empty value of an object field is {}.
$sent = [];
$plain = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$sent): array {
    $sent[] = [$method, $url, $payload];
    return [200, '{}'];
}, 0);
$plain->workflowSessions(['test' => true, 'limit' => 5]);
check('query: booleans are true/false', $sent[0][1] === 'https://api.example/v1/workflow-sessions?test=true&limit=5');
$plain->workflowResults('wf_1', ['days' => 7]);
check('query: workflow results', $sent[1][1] === 'https://api.example/v1/workflows/wf_1/results?days=7');
$plain->createPasskey('u1', 's_1', ['id' => 'x', 'response' => []]);
check('body: an empty object field is {}', $sent[2][2] === '{"session_id":"s_1","credential":{"id":"x","response":{}}}');
$plain->createTransaction(['external_id' => 't1', 'customer' => 'c1', 'amount' => 1, 'metadata' => [], 'tags' => []]);
check('body: an empty list stays []', strpos($sent[3][2], '"metadata":{}') !== false && strpos($sent[3][2], '"tags":[]') !== false);

// Coverage: every call in sdks/server/operations.json, with the HTTP method and path it lists, and nothing else public.
$manifest = json_decode((string)file_get_contents(__DIR__ . '/../../operations.json'), true);
$id = 'x 1/2'; // must go out as one encoded segment: x%201%2F2
$args = [
    'removeAllTrustedDevices' => [$id], 'trustedDevices' => [$id], 'trustDevice' => [$id, 's_1', 'Laptop'], 'checkTrustedDevice' => [$id, 's_1'],
    'removeTrustedDevice' => [$id, $id], 'removeAllPasskeys' => [$id], 'passkeys' => [$id], 'createPasskey' => [$id, 's_1', ['id' => 'AQ']],
    'checkPasskey' => [$id, 's_1', ['id' => 'AQ']], 'passkeyOptions' => [$id, 's_1', 'create'], 'removePasskey' => [$id, $id],
    'assess' => ['s_1'], 'createBankLink' => [['iban' => 'GB82WEST12345698765432']], 'deleteBankLink' => [$id], 'bankLink' => [$id],
    'confirmBankLink' => [$id, [12, 34]], 'bankVerify' => [['iban' => 'GB82WEST12345698765432']], 'customers' => [['limit' => 5]],
    'createCustomer' => [['reference' => 'u1']], 'customerScenarios' => [], 'deleteCustomer' => [$id], 'customer' => [$id],
    'updateCustomer' => [$id, ['country' => 'GB']], 'upsertCustomer' => [$id, ['first_name' => 'Ada']], 'customerEvents' => [$id],
    'customerNotes' => [$id], 'addCustomerNote' => [$id, 'Called.'], 'customerRelationships' => [$id], 'addCustomerRelationship' => [$id, 'cus_1', 'director'],
    'removeCustomerRelationship' => [$id, $id], 'screenCustomer' => [$id], 'setCustomerStatus' => [$id, 'active'], 'createCustomerVerification' => [$id],
    'decoys' => [], 'createDecoy' => ['promo_code'], 'removeDecoy' => [$id], 'disputeEvidence' => [['transaction_id' => 'txn_1']],
    'domains' => [], 'addDomain' => ['verify.example.com'], 'removeDomain' => [$id], 'domain' => [$id], 'verifyDomain' => [$id],
    'emailCheck' => ['a@example.com'], 'emailCheckBatch' => [['a@example.com']], 'events' => [['type' => 'assessment.deny']], 'feedback' => ['s_1', 'fraud'],
    'logCheckpoints' => [['from' => 20261201]], 'logKeys' => [], 'logProof' => [['assessment_id' => 1]], 'phoneCheck' => ['+14155550100'],
    'photoProofs' => [['status' => 'completed']], 'createPhotoProof' => [], 'photoProofScenarios' => [], 'deletePhotoProof' => [$id], 'photoProof' => [$id],
    'photoProofManifest' => [$id], 'photoProofShot' => [$id, 1], 'simulatePhotoProof' => [$id, 'genuine'], 'promoCheck' => ['spring'], 'promoUndo' => [7],
    'receiptForOrder' => ['order-1'], 'receipt' => [$id], 'receiptProof' => [$id], 'recoveries' => [['days' => 30]], 'createRecovery' => ['s_1'],
    'recovery' => [$id], 'reports' => [], 'reportOptions' => [], 'weeklyReport' => [], 'report' => [$id, ['range' => '7d']], 'reportTable' => [$id, $id],
    'reportTableCsv' => [$id, $id, ['compare' => true]], 'risk.create' => [[['type' => 'session', 'id' => 's_1']]], 'screenName' => ['Ada Lovelace'],
    'session' => [$id], 'assessSession' => [$id, ['event' => 'login']], 'shieldVerify' => ['s_1'], 'transactions' => [],
    'createTransaction' => [['external_id' => 'o1']], 'createTransactions' => [[['external_id' => 'o1']]], 'transactionScenarios' => [],
    'transaction' => [$id], 'setTransactionStatus' => [$id, 'completed'], 'urlCheck' => ['https://example.com'], 'urlCheckBatch' => [['https://example.com']],
    'reportUrl' => ['https://example.com'], 'usage' => [['days' => 7]], 'verifications' => [], 'createVerification' => [], 'eraseVerification' => [$id],
    'verification' => [$id], 'cancelVerification' => [$id], 'overrideVerificationCheck' => [$id, $id, 'Seen in person.'], 'labelVerification' => [$id, 'fraud'],
    'recheckVerification' => [$id], 'retryVerification' => [$id, ['selfie']], 'reviewVerification' => [$id, 'approved'], 'simulateVerification' => [$id, 'approved'],
    'deleteVisitor' => [$id], 'visitor' => [$id], 'deleteWebhook' => [], 'webhook' => [], 'setWebhook' => ['https://example.com/h', ['events' => ['deny']]],
    'testWebhook' => [], 'webhookEndpoints' => [], 'createWebhookEndpoint' => ['https://example.com/h'], 'deleteWebhookEndpoint' => [$id],
    'webhookEndpoint' => [$id], 'updateWebhookEndpoint' => [$id, ['enabled' => false]], 'webhookDeliveries' => [$id], 'retryWebhookDelivery' => [$id, $id],
    'replaceWebhookEndpointSecret' => [$id], 'testWebhookEndpoint' => [$id], 'workflowSessions' => [], 'workflowSession' => [$id],
    'cancelWorkflowSession' => [$id], 'workflowThemes' => [], 'createWorkflowTheme' => ['Shop'], 'deleteWorkflowTheme' => [$id], 'workflowTheme' => [$id],
    'updateWorkflowTheme' => [$id, ['name' => 'Shop 2']], 'workflows' => [], 'createWorkflow' => ['KYC', ['template' => 'signup']], 'deleteWorkflow' => [$id],
    'workflow' => [$id], 'updateWorkflow' => [$id, ['name' => 'KYC 2']], 'workflowLinks' => [$id], 'createWorkflowLink' => [$id], 'deleteWorkflowLink' => [$id, $id],
    'updateWorkflowLink' => [$id, $id, ['active' => false]], 'replaceWorkflowLinkSecret' => [$id, $id], 'publishWorkflow' => [$id], 'workflowResults' => [$id],
    'workflowSample' => [$id, ['language' => 'php']], 'workflowSampleLinks' => [$id], 'createWorkflowSampleLink' => [$id], 'deleteWorkflowSampleLink' => [$id, $id],
    'workflowRuns' => [$id], 'startWorkflow' => [$id], 'workflowRun' => [$id, $id], 'cancelWorkflowRun' => [$id, $id], 'publishWorkflowVersion' => [$id, 2],
    'account' => [], 'cameraKeys' => [$id], 'checkCameraKey' => [$id], 'removeAllCameraKeys' => [$id], 'removeCameraKey' => [$id, $id],
    'imprint' => [$id], 'deleteImprint' => [$id], 'enrollImprint' => [$id, ['session_id' => 's_1']], 'checkImprint' => [$id], 'imprintCheck' => [$id, $id],
    'removeImprintFactor' => [$id, $id],
    'bankPayments' => [['status' => 'open']], 'bankPayment' => [$id], 'confirmBankPayment' => [$id, 'Seen in the account.'],
    'cancelBankPayment' => [$id], 'resolveBankPayment' => [$id, 'received', 'The rest arrived.'], 'bankCredits' => [], 'assignBankCredit' => [$id, 'Memo names the order.', ['payment_id' => 'bp_1']],
    'bankReceivingAccount' => [], 'setBankReceivingAccount' => [['dedicated' => true]], 'testBankReceivingAccount' => [], 'removeBankConnector' => [],
];
$listed = [];
foreach (array_merge($manifest['operations'], $manifest['unpublished']) as $o) {
    $listed[$o['method']] = $o['op'];
}
check('coverage: an argument row for every listed call, and no other', count(array_diff(array_keys($listed), array_keys($args))) === 0 && count(array_diff(array_keys($args), array_keys($listed))) === 0);
$sentNow = [];
$cov = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$sentNow): array {
    $sentNow[] = [$method, (string)parse_url($url, PHP_URL_PATH)];
    return [200, strpos($url, '/shots/') !== false ? "\xFF\xD8\xFF" : (substr((string)parse_url($url, PHP_URL_PATH), -4) === '.csv' ? "a,b\n1,2\n" : '{}')];
}, 0);
$covered = 0;
foreach ($listed as $name => $op) {
    [$verb, $template] = explode(' ', $op, 2);
    $pattern = '#^' . preg_replace('#\\\\\{[A-Za-z]+\\\\\}#', '[^/?]+', preg_quote($template, '#')) . '$#';
    $sentNow = [];
    try {
        $name === 'risk.create' ? $cov->risk->create(...$args[$name]) : $cov->{$name}(...($args[$name] ?? []));
    } catch (\Throwable $e) {
        check("coverage: $name runs (" . get_class($e) . ': ' . $e->getMessage() . ')', false);
        continue;
    }
    $ok = count($sentNow) === 1 && $sentNow[0][0] === $verb && preg_match($pattern, $sentNow[0][1]) === 1;
    if (!$ok) {
        check("coverage: $name sends $op (sent " . json_encode($sentNow) . ')', false);
    } else {
        $covered++;
    }
}
check('coverage: every listed call sends its method and path (' . $covered . ' of ' . count($listed) . ')', $covered === count($listed));
check('coverage: an id goes out as one encoded segment', (function () use ($cov, &$sentNow): bool {
    $sentNow = [];
    $cov->workflowRun('wf 1/a', 'ws/2');
    return $sentNow[0][1] === '/v1/workflows/wf%201%2Fa/sessions/ws%2F2';
})());
$public = [];
foreach ((new \ReflectionClass(Client::class))->getMethods(\ReflectionMethod::IS_PUBLIC) as $m) {
    if ($m->getName() !== '__construct') {
        $public[] = $m->getName();
    }
}
$expected = array_merge(array_diff(array_keys($listed), ['risk.create']), ['withIdempotencyKey', 'signWorkflowLink']);
sort($public);
sort($expected);
check('coverage: the public methods are the listed calls and the helpers', $public === $expected);
if ($public !== $expected) {
    echo '     missing: ' . implode(', ', array_diff($expected, $public)) . '; extra: ' . implode(', ', array_diff($public, $expected)) . PHP_EOL;
}
check('coverage: risk.create is the risk property', (new \ReflectionProperty(Client::class, 'risk'))->isPublic() && method_exists(\Signet\Risk::class, 'create'));

// Field guard: every call with every option it takes, and every query parameter and top-level body field it sends declared by the
// API reference for that operation (sdks/server/spec-fields.json; a body of null there takes any field).
$specFields = json_decode((string)file_get_contents(__DIR__ . '/../../spec-fields.json'), true)['operations'];
$opPatterns = [];
foreach (array_keys($specFields) as $op) {
    [$verb, $template] = explode(' ', $op, 2);
    $literal = strlen((string)preg_replace('#\{[A-Za-z]+\}#', '', $template));
    $opPatterns[] = [$literal, $verb, '#^' . preg_replace('#\\\\\{[A-Za-z]+\\\\\}#', '[^/?]+', preg_quote($template, '#')) . '$#', $op];
}
rsort($opPatterns);
/** The operation a request is for: the matching template with the most literal text. */
$opOf = static function (string $method, string $path) use ($opPatterns): ?string {
    foreach ($opPatterns as [, $verb, $pattern, $op]) {
        if ($verb === $method && preg_match($pattern, $path) === 1) {
            return $op;
        }
    }
    return null;
};
/** Every field the reference declares for a method's options: the query of a GET or DELETE, the body of the others. */
$every = static function (string $op) use ($specFields): array {
    [$verb] = explode(' ', $op, 2);
    $names = in_array($verb, ['GET', 'DELETE'], true) ? $specFields[$op]['query'] : ($specFields[$op]['body'] ?? []);
    return array_fill_keys($names, 'x');
};
$w = 'x1';
$full = [
    'removeAllTrustedDevices' => fn($c, $o) => $c->removeAllTrustedDevices($w), 'trustedDevices' => fn($c, $o) => $c->trustedDevices($w),
    'trustDevice' => fn($c, $o) => $c->trustDevice($w, 's_1', 'Laptop'), 'checkTrustedDevice' => fn($c, $o) => $c->checkTrustedDevice($w, 's_1'),
    'removeTrustedDevice' => fn($c, $o) => $c->removeTrustedDevice($w, $w), 'removeAllPasskeys' => fn($c, $o) => $c->removeAllPasskeys($w),
    'passkeys' => fn($c, $o) => $c->passkeys($w), 'createPasskey' => fn($c, $o) => $c->createPasskey($w, 's_1', ['id' => 'AQ'], 'Laptop'),
    'checkPasskey' => fn($c, $o) => $c->checkPasskey($w, 's_1', ['id' => 'AQ']), 'passkeyOptions' => fn($c, $o) => $c->passkeyOptions($w, 's_1', 'create', 'ada'),
    'removePasskey' => fn($c, $o) => $c->removePasskey($w, $w), 'assess' => fn($c, $o) => [$c->assess('s_1', $o), $c->assess('s_1')],
    'createBankLink' => fn($c, $o) => $c->createBankLink($o), 'deleteBankLink' => fn($c, $o) => $c->deleteBankLink($w), 'bankLink' => fn($c, $o) => $c->bankLink($w),
    'confirmBankLink' => fn($c, $o) => $c->confirmBankLink($w, [1, 2]), 'bankVerify' => fn($c, $o) => $c->bankVerify($o), 'customers' => fn($c, $o) => $c->customers($o),
    'createCustomer' => fn($c, $o) => $c->createCustomer($o), 'customerScenarios' => fn($c, $o) => $c->customerScenarios(), 'deleteCustomer' => fn($c, $o) => $c->deleteCustomer($w),
    'customer' => fn($c, $o) => $c->customer($w), 'updateCustomer' => fn($c, $o) => $c->updateCustomer($w, $o), 'upsertCustomer' => fn($c, $o) => $c->upsertCustomer($w, $o),
    'customerEvents' => fn($c, $o) => $c->customerEvents($w, $o), 'customerNotes' => fn($c, $o) => $c->customerNotes($w, $o), 'addCustomerNote' => fn($c, $o) => $c->addCustomerNote($w, 'Called.'),
    'customerRelationships' => fn($c, $o) => $c->customerRelationships($w), 'addCustomerRelationship' => fn($c, $o) => $c->addCustomerRelationship($w, 'cus_1', 'director', $o),
    'removeCustomerRelationship' => fn($c, $o) => $c->removeCustomerRelationship($w, $w), 'screenCustomer' => fn($c, $o) => $c->screenCustomer($w),
    'setCustomerStatus' => fn($c, $o) => $c->setCustomerStatus($w, 'suspended', 'Asked us to.'), 'createCustomerVerification' => fn($c, $o) => $c->createCustomerVerification($w, $o),
    'decoys' => fn($c, $o) => $c->decoys(), 'createDecoy' => fn($c, $o) => $c->createDecoy('promo_code', $o), 'removeDecoy' => fn($c, $o) => $c->removeDecoy($w),
    'disputeEvidence' => fn($c, $o) => $c->disputeEvidence($o + ['transaction_id' => 't']), 'domains' => fn($c, $o) => $c->domains(), 'addDomain' => fn($c, $o) => $c->addDomain('a.example.com'),
    'removeDomain' => fn($c, $o) => $c->removeDomain($w), 'domain' => fn($c, $o) => $c->domain($w), 'verifyDomain' => fn($c, $o) => $c->verifyDomain($w),
    'emailCheck' => fn($c, $o) => $c->emailCheck('a@example.com', $o), 'emailCheckBatch' => fn($c, $o) => $c->emailCheckBatch(['a@example.com'], $o),
    'events' => fn($c, $o) => $c->events($o),
    'feedback' => fn($c, $o) => [$c->feedback('s_1', 'fraud', 'Chargeback.'), $c->feedback(['visitor_id' => 'v_1'], 'legit', 'ok'),
        $c->feedback(['workflow_session_id' => 'ws_1'], 'confirmed_fraud', 'ok'), $c->feedback(['session_id' => 's_1'], 'fraud'), $c->feedback(['workflow_session_id' => 'ws_1'], 'chargeback')],
    'logCheckpoints' => fn($c, $o) => $c->logCheckpoints($o), 'logKeys' => fn($c, $o) => $c->logKeys(),
    'logProof' => fn($c, $o) => [$c->logProof(['workflow_session_id' => 'ws_1']), $c->logProof(['verification_id' => 'v_1']), $c->logProof(['assessment_id' => 1]), $c->logProof(['session_id' => 's_1'])],
    'phoneCheck' => fn($c, $o) => $c->phoneCheck('+14155550100', $o), 'photoProofs' => fn($c, $o) => $c->photoProofs($o), 'createPhotoProof' => fn($c, $o) => $c->createPhotoProof($o),
    'photoProofScenarios' => fn($c, $o) => $c->photoProofScenarios(), 'deletePhotoProof' => fn($c, $o) => $c->deletePhotoProof($w), 'photoProof' => fn($c, $o) => $c->photoProof($w),
    'photoProofManifest' => fn($c, $o) => $c->photoProofManifest($w), 'photoProofShot' => fn($c, $o) => $c->photoProofShot($w, 1), 'simulatePhotoProof' => fn($c, $o) => $c->simulatePhotoProof($w, 'genuine'),
    'promoCheck' => fn($c, $o) => $c->promoCheck('spring', $o), 'promoUndo' => fn($c, $o) => $c->promoUndo(7), 'receiptForOrder' => fn($c, $o) => $c->receiptForOrder('o-1'),
    'receipt' => fn($c, $o) => $c->receipt($w), 'receiptProof' => fn($c, $o) => $c->receiptProof($w), 'recoveries' => fn($c, $o) => $c->recoveries($o),
    'createRecovery' => fn($c, $o) => $c->createRecovery('s_1', $o), 'recovery' => fn($c, $o) => $c->recovery($w), 'reports' => fn($c, $o) => $c->reports(),
    'reportOptions' => fn($c, $o) => $c->reportOptions(), 'weeklyReport' => fn($c, $o) => $c->weeklyReport(), 'report' => fn($c, $o) => $c->report($w, $o),
    'reportTable' => fn($c, $o) => $c->reportTable($w, $w, $o), 'reportTableCsv' => fn($c, $o) => $c->reportTableCsv($w, $w, $o),
    'risk.create' => fn($c, $o) => $c->risk->create([['type' => 'session', 'id' => 's_1']], ['base' => 0.3, 'emphasis' => ['email' => 'low']]),
    'screenName' => fn($c, $o) => $c->screenName('Ada Lovelace', $o), 'session' => fn($c, $o) => $c->session($w),
    'assessSession' => fn($c, $o) => [$c->assessSession($w, $o), $c->assessSession($w)], 'shieldVerify' => fn($c, $o) => $c->shieldVerify('s_1', $o),
    'transactions' => fn($c, $o) => $c->transactions($o), 'createTransaction' => fn($c, $o) => $c->createTransaction($o), 'createTransactions' => fn($c, $o) => $c->createTransactions([['external_id' => 'o1']], $o),
    'transactionScenarios' => fn($c, $o) => $c->transactionScenarios(), 'transaction' => fn($c, $o) => $c->transaction($w), 'setTransactionStatus' => fn($c, $o) => $c->setTransactionStatus($w, 'completed'),
    'urlCheck' => fn($c, $o) => $c->urlCheck('https://example.com', $o), 'urlCheckBatch' => fn($c, $o) => $c->urlCheckBatch(['https://example.com'], $o),
    'reportUrl' => fn($c, $o) => $c->reportUrl('https://example.com', $o), 'usage' => fn($c, $o) => $c->usage($o), 'verifications' => fn($c, $o) => $c->verifications($o),
    'createVerification' => fn($c, $o) => $c->createVerification($o), 'eraseVerification' => fn($c, $o) => $c->eraseVerification($w), 'verification' => fn($c, $o) => $c->verification($w),
    'cancelVerification' => fn($c, $o) => $c->cancelVerification($w), 'overrideVerificationCheck' => fn($c, $o) => $c->overrideVerificationCheck($w, 'watchlist', 'Checked by hand.'),
    'labelVerification' => fn($c, $o) => $c->labelVerification($w, 'fraud', 'Learned later.'), 'recheckVerification' => fn($c, $o) => $c->recheckVerification($w, $o),
    'retryVerification' => fn($c, $o) => $c->retryVerification($w, ['selfie']), 'reviewVerification' => fn($c, $o) => $c->reviewVerification($w, 'approved', 'Checked.'),
    'simulateVerification' => fn($c, $o) => $c->simulateVerification($w, 'approved'), 'deleteVisitor' => fn($c, $o) => $c->deleteVisitor($w), 'visitor' => fn($c, $o) => $c->visitor($w),
    'deleteWebhook' => fn($c, $o) => $c->deleteWebhook(), 'webhook' => fn($c, $o) => $c->webhook(), 'setWebhook' => fn($c, $o) => $c->setWebhook('https://example.com/h', $o),
    'testWebhook' => fn($c, $o) => $c->testWebhook(), 'webhookEndpoints' => fn($c, $o) => $c->webhookEndpoints($o), 'createWebhookEndpoint' => fn($c, $o) => $c->createWebhookEndpoint('https://example.com/h', $o),
    'deleteWebhookEndpoint' => fn($c, $o) => $c->deleteWebhookEndpoint($w), 'webhookEndpoint' => fn($c, $o) => $c->webhookEndpoint($w), 'updateWebhookEndpoint' => fn($c, $o) => $c->updateWebhookEndpoint($w, $o),
    'webhookDeliveries' => fn($c, $o) => $c->webhookDeliveries($w, $o), 'retryWebhookDelivery' => fn($c, $o) => $c->retryWebhookDelivery($w, $w),
    'replaceWebhookEndpointSecret' => fn($c, $o) => $c->replaceWebhookEndpointSecret($w, $o), 'testWebhookEndpoint' => fn($c, $o) => $c->testWebhookEndpoint($w),
    'workflowSessions' => fn($c, $o) => $c->workflowSessions($o), 'workflowSession' => fn($c, $o) => [$c->workflowSession($w), $c->workflowSession($w, $w)],
    'cancelWorkflowSession' => fn($c, $o) => [$c->cancelWorkflowSession($w), $c->cancelWorkflowSession($w, $w)], 'workflowThemes' => fn($c, $o) => $c->workflowThemes(),
    'createWorkflowTheme' => fn($c, $o) => [$c->createWorkflowTheme('Shop', ['primary' => '#112233']), $c->createWorkflowTheme('Shop')], 'deleteWorkflowTheme' => fn($c, $o) => $c->deleteWorkflowTheme($w),
    'workflowTheme' => fn($c, $o) => $c->workflowTheme($w), 'updateWorkflowTheme' => fn($c, $o) => $c->updateWorkflowTheme($w, $o), 'workflows' => fn($c, $o) => $c->workflows(),
    'createWorkflow' => fn($c, $o) => $c->createWorkflow('KYC', $o), 'deleteWorkflow' => fn($c, $o) => $c->deleteWorkflow($w), 'workflow' => fn($c, $o) => $c->workflow($w),
    'updateWorkflow' => fn($c, $o) => $c->updateWorkflow($w, $o), 'workflowLinks' => fn($c, $o) => $c->workflowLinks($w), 'createWorkflowLink' => fn($c, $o) => $c->createWorkflowLink($w, $o),
    'deleteWorkflowLink' => fn($c, $o) => $c->deleteWorkflowLink($w, $w), 'updateWorkflowLink' => fn($c, $o) => $c->updateWorkflowLink($w, $w, $o),
    'replaceWorkflowLinkSecret' => fn($c, $o) => $c->replaceWorkflowLinkSecret($w, $w), 'publishWorkflow' => fn($c, $o) => $c->publishWorkflow($w, $o),
    'workflowResults' => fn($c, $o) => $c->workflowResults($w, $o), 'workflowSample' => fn($c, $o) => [$c->workflowSample($w, $o), $c->workflowSample($w, ['format' => 'zip'] + $o), $c->workflowSample($w)],
    'workflowSampleLinks' => fn($c, $o) => $c->workflowSampleLinks($w), 'createWorkflowSampleLink' => fn($c, $o) => $c->createWorkflowSampleLink($w, $o),
    'deleteWorkflowSampleLink' => fn($c, $o) => $c->deleteWorkflowSampleLink($w, $w), 'workflowRuns' => fn($c, $o) => $c->workflowRuns($w, $o),
    'startWorkflow' => fn($c, $o) => [$c->startWorkflow($w, $o + ['draft' => true]), $c->startWorkflow($w)], 'workflowRun' => fn($c, $o) => $c->workflowRun($w, $w),
    'cancelWorkflowRun' => fn($c, $o) => $c->cancelWorkflowRun($w, $w), 'publishWorkflowVersion' => fn($c, $o) => $c->publishWorkflowVersion($w, 2, $o),
    'account' => fn($c, $o) => $c->account(), 'cameraKeys' => fn($c, $o) => $c->cameraKeys($w), 'checkCameraKey' => fn($c, $o) => $c->checkCameraKey($w, $o),
    'removeAllCameraKeys' => fn($c, $o) => $c->removeAllCameraKeys($w), 'removeCameraKey' => fn($c, $o) => $c->removeCameraKey($w, $w),
    'imprint' => fn($c, $o) => $c->imprint($w), 'deleteImprint' => fn($c, $o) => $c->deleteImprint($w), 'enrollImprint' => fn($c, $o) => $c->enrollImprint($w, $o),
    'checkImprint' => fn($c, $o) => $c->checkImprint($w, $o), 'imprintCheck' => fn($c, $o) => $c->imprintCheck($w, $w), 'removeImprintFactor' => fn($c, $o) => $c->removeImprintFactor($w, $w),
    'bankPayments' => fn($c, $o) => $c->bankPayments($o), 'bankPayment' => fn($c, $o) => $c->bankPayment($w), 'confirmBankPayment' => fn($c, $o) => $c->confirmBankPayment($w, 'Seen.', $o),
    'cancelBankPayment' => fn($c, $o) => $c->cancelBankPayment($w), 'resolveBankPayment' => fn($c, $o) => $c->resolveBankPayment($w, 'received', 'Arrived.', $o),
    'bankCredits' => fn($c, $o) => $c->bankCredits($o), 'assignBankCredit' => fn($c, $o) => $c->assignBankCredit($w, 'Memo.', $o), 'bankReceivingAccount' => fn($c, $o) => $c->bankReceivingAccount(),
    'setBankReceivingAccount' => fn($c, $o) => $c->setBankReceivingAccount($o), 'testBankReceivingAccount' => fn($c, $o) => $c->testBankReceivingAccount(),
    'removeBankConnector' => fn($c, $o) => $c->removeBankConnector(),
];
check('fields: a full-arguments row for every listed call, and no other', count(array_diff(array_keys($listed), array_keys($full))) === 0 && count(array_diff(array_keys($full), array_keys($listed))) === 0);
$fieldSent = [];
$fieldClient = new Client('sk_test_x', 'https://api.example', 'default', 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$fieldSent): array {
    $fieldSent[] = [$method, $url, $payload];
    $path = (string)parse_url($url, PHP_URL_PATH);
    return [200, strpos($path, '/shots/') !== false ? "\xFF\xD8\xFF" : (substr($path, -4) === '.csv' ? "a\n" : (strpos($url, 'format=zip') !== false ? 'PK' : '{}'))];
}, 0);
$fieldProblems = [];
$fieldCalls = 0;
foreach ($listed as $name => $op) {
    $fieldSent = [];
    try {
        ($full[$name] ?? static function () {})($fieldClient, isset($specFields[$op]) ? $every($op) : []);
    } catch (\Throwable $e) {
        $fieldProblems[] = "$name threw " . get_class($e) . ': ' . $e->getMessage();
        continue;
    }
    if ($fieldSent === []) {
        $fieldProblems[] = "$name sent nothing";
    }
    foreach ($fieldSent as [$method, $url, $payload]) {
        $fieldCalls++;
        $path = (string)parse_url($url, PHP_URL_PATH);
        $sentOp = $opOf($method, $path);
        if ($sentOp === null) {
            if (!isset($specFields[$op])) {
                continue; // a call the reference does not show (it is behind a feature of the account)
            }
            $fieldProblems[] = "$name: $method $path is no operation of the reference";
            continue;
        }
        parse_str((string)parse_url($url, PHP_URL_QUERY), $query);
        foreach (array_keys($query) as $q) {
            if (!in_array($q, $specFields[$sentOp]['query'], true)) {
                $fieldProblems[] = "$name: query parameter '$q' is not declared for $sentOp";
            }
        }
        $body = $payload === null ? null : json_decode($payload, true);
        if (is_array($body) && $specFields[$sentOp]['body'] !== null) {
            foreach (array_keys($body) as $k) {
                if (!in_array($k, $specFields[$sentOp]['body'], true)) {
                    $fieldProblems[] = "$name: body field '$k' is not declared for $sentOp";
                }
            }
        }
    }
}
foreach ($fieldProblems as $problem) {
    echo '     ' . $problem . PHP_EOL;
}
check('fields: every query parameter and body field sent is declared (' . $fieldCalls . ' requests)', $fieldProblems === [] && $fieldCalls >= count($listed));

// The two answers that are not JSON: a picture's bytes and a CSV file's text, as they came; an error is still a SignetException.
$raw = [];
$jpeg = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\xFF\xD9";
$bytes = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$raw, $jpeg): array {
    $raw[] = [$method, substr($url, strlen('https://api.example')), $payload, $headers];
    if (strpos($url, 'pp_gone') !== false) {
        return [404, '{"error":"not_found","message":"No such photo proof.","request_id":"req_1"}'];
    }
    return strpos($url, '/shots/') !== false ? [200, $jpeg, ['Content-Type' => 'image/jpeg']] : [200, "time,count\n2026-12-01T00:00:00Z,3\n", ['Content-Type' => 'text/csv']];
}, 0);
check('raw: a picture comes back as its bytes', $bytes->photoProofShot('pp_1', 2) === $jpeg);
check('raw: picture request', $raw[0][0] === 'GET' && $raw[0][1] === '/v1/photo-proofs/pp_1/shots/2' && $raw[0][2] === null && in_array('Accept: image/jpeg, image/png', $raw[0][3], true));
check('raw: a CSV table comes back as text', $bytes->reportTableCsv('summary', 'top_reasons', ['range' => '7d', 'compare' => true]) === "time,count\n2026-12-01T00:00:00Z,3\n");
check('raw: CSV request', $raw[1][1] === '/v1/reports/summary/top_reasons.csv?range=7d&compare=true' && in_array('Accept: text/csv', $raw[1][3], true));
try {
    $bytes->photoProofShot('pp_gone', 1);
    check('raw: an error is still thrown', false);
} catch (SignetException $e) {
    check('raw: an error is still thrown', $e->status === 404 && $e->errorCode === 'not_found' && $e->requestId === 'req_1');
}
check('raw: JSON calls still ask for JSON', (function () use ($bytes, &$raw): bool {
    $raw = [];
    $bytes->reports();
    return in_array('Accept: application/json', $raw[0][3], true);
})());

// A few bodies and queries of the newer calls.
$sent = [];
$newer = new Client('sk_test_x', 'https://api.example', 'strict', 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$sent): array {
    $sent[] = [$method, substr($url, strlen('https://api.example')), $payload];
    return [200, '{}'];
}, 0);
$sent = [];
$newer->simulateVerification('ver_1');
$newer->simulatePhotoProof('pp_1', ' ');
$newer->feedback('s_1', ' Fraud ');
check('simulate without a scenario sends none; a label is read as the API reads it',
    array_column($sent, 2) === ['{}', '{}', '{"session_id":"s_1","label":"fraud"}']);
$sent = [];
$newer->assessSession('s_1', ['event' => 'checkout', 'amount' => 20, 'ip' => null]);
$newer->shieldVerify('s_2', ['ip' => '203.0.113.5', 'max_age_seconds' => 60]);
$newer->createWorkflowTheme('Shop');
$newer->createWorkflow('KYC', ['definition' => ['steps' => []]]);
$newer->workflowSample('wf_1', ['language' => 'php', 'include_key' => true]);
$newer->overrideVerificationCheck('ver_1', 'face_match', 'Seen in person.');
$newer->retryVerification('ver_1', ['document', 'selfie']);
$newer->replaceWebhookEndpointSecret('we_1');
$newer->trustDevice('u 1', 's_1');
$newer->resolveBankPayment('bp_1', 'received', 'Arrived.', ['amount' => 10.5]);
$newer->confirmBankPayment('bp_1', 'Seen in the account.');
$newer->assignBankCredit('bc_1', 'Memo names the order.', ['payment_id' => 'bp_1']);
$newer->setWebhook('https://example.com/h', ['events' => ['deny'], 'rotate_secret' => null]);
$newer->workflows();
check('newer calls: bodies and queries', $sent === [
    ['POST', '/v1/sessions/s_1', '{"event":"checkout","amount":20,"profile":"strict"}'],
    ['POST', '/v1/shield/verify', '{"token":"s_2","ip":"203.0.113.5","max_age_seconds":60}'],
    ['POST', '/v1/workflow-themes', '{"name":"Shop","look":{}}'],
    ['POST', '/v1/workflows', '{"name":"KYC","definition":{"steps":[]}}'],
    ['GET', '/v1/workflows/wf_1/sample?format=json&language=php&include_key=true', null],
    ['POST', '/v1/verifications/ver_1/checks/face_match/override', '{"reason":"Seen in person."}'],
    ['POST', '/v1/verifications/ver_1/retry', '{"steps":["document","selfie"]}'],
    ['POST', '/v1/webhooks/we_1/secret', '{}'],
    ['POST', '/v1/accounts/u%201/devices', '{"session_id":"s_1"}'],
    ['POST', '/v1/bank-payments/bp_1/resolve', '{"status":"received","reason":"Arrived.","amount":10.5}'],
    ['POST', '/v1/bank-payments/bp_1/confirm', '{"reason":"Seen in the account."}'],
    ['POST', '/v1/bank-payments/credits/bc_1/assign', '{"reason":"Memo names the order.","payment_id":"bp_1"}'],
    ['PUT', '/v1/webhook', '{"url":"https://example.com/h","events":["deny"]}'],
    ['GET', '/v1/workflows', null],
]);
$sent = [];
foreach (['confirm, an empty reason' => fn() => $newer->confirmBankPayment('bp_1', ' '), 'resolve, an empty reason' => fn() => $newer->resolveBankPayment('bp_1', 'received', ''),
          'assign, an empty reason' => fn() => $newer->assignBankCredit('bc_1', ''), 'confirm, a reason under 3 characters' => fn() => $newer->confirmBankPayment('bp_1', 'ok'),
          'resolve, a reason under 3 characters' => fn() => $newer->resolveBankPayment('bp_1', 'received', ' ab '), 'assign, a reason under 3 characters' => fn() => $newer->assignBankCredit('bc_1', 'no'),
          'override, an empty reason' => fn() => $newer->overrideVerificationCheck('ver_1', 'watchlist', ''),
          'feedback, two targets' => fn() => $newer->feedback(['visitor_id' => 'v', 'session_id' => 's'], 'fraud'),
          'feedback, a blank session id' => fn() => $newer->feedback('  ', 'fraud'),
          'feedback, an unknown target' => fn() => $newer->feedback(['account_id' => 'a'], 'fraud'), 'feedback, an empty id' => fn() => $newer->feedback(['visitor_id' => ''], 'fraud'),
          'feedback, an unknown label' => fn() => $newer->feedback('s_1', 'maybe'), 'feedback, chargeback for a session' => fn() => $newer->feedback('s_1', 'chargeback'),
          'feedback, confirmed_fraud for a visitor' => fn() => $newer->feedback(['visitor_id' => 'v_1'], 'confirmed_fraud')] as $what => $call) {
    try {
        $call();
        check("refused before sending: $what", false);
    } catch (InvalidArgumentException $e) {
        check("refused before sending: $what", true);
    }
}
check('refused before sending: nothing sent', $sent === []);
$newer->feedback(['visitor_id' => 'v_1'], 'legit', 'Known.');
$newer->feedback(['workflow_session_id' => 'ws_1'], 'chargeback');
$newer->feedback(['workflow_session_id' => 'ws_1'], 'confirmed_fraud');
$newer->startWorkflow('wf_1', ['draft' => true, 'reference' => 'r1']);
$newer->startWorkflow('wf_1', ['draft' => false]);
$newer->simulateVerification('ver_1', 'approved');
check('feedback targets and labels, and a draft run', $sent === [
    ['POST', '/v1/feedback', '{"visitor_id":"v_1","label":"legit","note":"Known."}'],
    ['POST', '/v1/feedback', '{"workflow_session_id":"ws_1","label":"chargeback"}'],
    ['POST', '/v1/feedback', '{"workflow_session_id":"ws_1","label":"confirmed_fraud"}'],
    ['POST', '/v1/workflows/wf_1/sessions?draft=true', '{"reference":"r1"}'],
    ['POST', '/v1/workflows/wf_1/sessions?draft=false', '{}'],
    ['POST', '/v1/verifications/ver_1/simulate', '{"scenario":"approved"}'],
]);

// A sample app as JSON by default, or as the bytes of its zip file.
$zipBytes = "PK\x03\x04\x14\x00\x00\x00\x08\x00\xFF\x00";
$zipSent = [];
$sample = new Client('sk_test_x', 'https://api.example', null, 8.0, function (string $method, string $url, array $headers, ?string $payload) use (&$zipSent, $zipBytes): array {
    $zipSent[] = [$method, substr($url, strlen('https://api.example')), $headers];
    return strpos($url, 'format=zip') !== false ? [200, $zipBytes, ['Content-Type' => 'application/zip']] : [200, '{"object":"workflow_sample","files":[]}'];
}, 0);
check('workflow sample: JSON by default', $sample->workflowSample('wf_1')['object'] === 'workflow_sample' && $zipSent[0][1] === '/v1/workflows/wf_1/sample?format=json');
check('workflow sample: the zip as bytes', $sample->workflowSample('wf_1', ['format' => 'zip', 'language' => 'php']) === $zipBytes
    && $zipSent[1][1] === '/v1/workflows/wf_1/sample?format=zip&language=php' && in_array('Accept: application/zip', $zipSent[1][2], true));
check('workflow sample: format json asked for', $sample->workflowSample('wf_1', ['format' => 'json'])['object'] === 'workflow_sample' && $zipSent[2][1] === '/v1/workflows/wf_1/sample?format=json');
check('version: 1.4.1', Client::VERSION === '1.4.1');

// Both transports (cURL, and PHP streams with cURL turned off) against a local server.
$router = tempnam(sys_get_temp_dir(), 'signet-php-test');
file_put_contents($router, <<<'ROUTER'
<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (strpos($path, 'slow') !== false) {
    usleep(1500000);
}
if (substr($path, -8) === '/missing') {
    http_response_code(404);
    header('X-Request-Id: req_t');
    header('Content-Type: application/json');
    echo '{"error":"not_found","message":"No such customer."}';
    return true;
}
if (substr($path, -4) === '.csv') {
    header('Content-Type: text/csv');
    echo "a,b\n1,2\n";
    return true;
}
header('Content-Type: application/json');
echo json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'path' => $_SERVER['REQUEST_URI'], 'body' => file_get_contents('php://input'),
    'authorization' => $_SERVER['HTTP_AUTHORIZATION'] ?? null, 'content_type' => $_SERVER['CONTENT_TYPE'] ?? null,
    'idempotency_key' => $_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? null, 'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? null]);
return true;
ROUTER
);
/** A local server for one transport's checks (one each: a server answers one request at a time). Returns [process, port] or null. */
function testServer(string $router): ?array
{
    for ($try = 0; $try < 20; $try++) {
        $port = random_int(20000, 60000);
        $probe = @stream_socket_server('tcp://127.0.0.1:' . $port);
        if ($probe === false) {
            continue;
        }
        fclose($probe);
        $server = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $router], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        for ($wait = 0; $wait < 50; $wait++) {
            usleep(100000);
            $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
            if ($sock !== false) {
                fclose($sock);
                return [$server, $port];
            }
        }
        proc_terminate($server);
        proc_close($server);
    }
    return null;
}
$servers = [testServer($router), testServer($router)];
check('transport: the local test servers started', $servers[0] !== null && $servers[1] !== null);
if ($servers[0] !== null && $servers[1] !== null) {
    $child = proc_open([PHP_BINARY, '-d', 'disable_functions=curl_init', __FILE__, '--transport', (string)$servers[1][1]], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $childPipes);
    $mine = transportChecks($servers[0][1]);
    foreach ($mine as $what => $ok) {
        check('transport (' . (function_exists('curl_init') ? 'curl' : 'streams') . '): ' . $what, $ok);
    }
    $out = stream_get_contents($childPipes[1]);
    $err = stream_get_contents($childPipes[2]);
    proc_close($child);
    $streams = json_decode((string)$out, true);
    check('transport (streams): ran' . ($err !== '' ? ' (' . trim($err) . ')' : ''), is_array($streams) && count($streams) === count($mine) && $err === '');
    foreach (is_array($streams) ? $streams : [] as $what => $ok) {
        check('transport (streams): ' . $what, $ok === true);
    }
}
foreach ($servers as $server) {
    if ($server !== null) {
        proc_terminate($server[0]);
        proc_close($server[0]);
    }
}
@unlink($router);

exit($failures === 0 ? 0 : 1);
