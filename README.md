# signetsentry/signet

The Signet server library for PHP 7.4+: a method for every call of the [Signet API](https://signetsentry.com/docs), and webhook
verification. Uses cURL when it is installed, otherwise PHP's streams. Keep your secret key (`sk_live_...`) on the server.

```sh
composer require signetsentry/signet
```

```php
$signet = new \Signet\Client(getenv('SIGNET_SECRET_KEY'));
$v = $signet->assess($_POST['signet_session_id'], ['event' => 'signup', 'ip' => $_SERVER['REMOTE_ADDR'], 'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? null]);
if ($v['decision'] === 'deny') { http_response_code(403); exit; }
```

Errors are `\Signet\SignetException` with `status`, `errorCode`, `param`, `requestId` and `retryable`. Calls that are safe to repeat are
retried twice by default, and every POST carries an idempotency key. Guides and the full list of calls: https://signetsentry.com/guide.

## Step up on review

Pass the workflow (a `wf_` id) as `$verifyWorkflow`, the constructor's last argument, and, instead of refusing a review, ask the customer
to verify. In the browser, send the request with `Signet.send` (same arguments as `fetch`): it opens the verification and sends the
request again with the proof.

```php
$proof = $_SERVER['HTTP_X_SIGNET_VERIFICATION'] ?? null;
if ($v['decision'] === 'review' && !$signet->checkStepUp($proof, $sessionId)) {
    http_response_code(403); header('Content-Type: application/problem+json'); header('Cache-Control: no-store');
    exit(json_encode($signet->stepUp($sessionId, $accountId)->toProblem()));
}
```

MIT License.
