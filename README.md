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

Two devices under one visitor ID: `splitSessions($sessionId, $otherSessionId)`; `undoSplit($sessionId)` takes it back.

## Keep the connection open

This option is new in 2.0.0.

```php
$signet = new \Signet\Client(getenv('SIGNET_SECRET_KEY'), reuseConnections: true);   // PHP 7.4: it is the constructor's ninth argument
```

A call then uses the HTTPS connection the call before it opened, which saves the round trips of opening one. It is off by default in this
release and will be on by default in the next. It needs cURL, and has no effect with your own `$transport`. Keep one client and pass it
around instead of making one per call. A proxy or gateway that changes the `X-Request-Id` header costs only the speed: the connection
is then not kept.

What you gain depends on how long your process lives. Under PHP-FPM, or any setup that starts afresh for each web request, the connection
ends with the request: only the second and later calls of one request are faster, and a request that makes one call gains nothing. A
long-running process (a queue worker, a command, RoadRunner, Swoole) keeps it from one job or request to the next. If you fork, make the
client after the fork, or call `$signet->close()` before it: a child that holds a copy of the connection can end it under the parent.

## The person passed your own check

```php
$signet->feedback(['session_id' => $sessionId, 'verified' => true, 'verified_on' => $appSessionId]);   // the label is optional
```

`verified_on` is the session of the device they used for the check. The answer's `verified` says whether it counted.

## Step up on review

Pass the workflow (a `wf_` id) as `$verifyWorkflow`, the constructor's last argument, and, instead of refusing a review, ask the customer
to verify. In the browser, send the request with `Signet.send` (same arguments as `fetch`): it opens the verification and sends the
request again with the proof.

```php
$proof = $_SERVER['HTTP_X_SIGNET_VERIFICATION'] ?? null;
if ($v['decision'] === 'review' && !$signet->checkStepUp($proof, $sessionId)) {
    http_response_code(403); header('Content-Type: application/problem+json'); header('Cache-Control: no-store');
    exit(json_encode($signet->stepUp($sessionId, $userId)->toProblem()));
}
```
What `Signet.getResult()` returns on the page opens with `\Signet\SealedResult::open($sealed, getenv('SIGNET_RESULT_KEY'), $sessionId)`:
the same answer as `assess`, or `null` when the key, the session or its age (two minutes at most) does not match. Accept each session id once on your side: a result opens for two minutes and nothing else stops it being posted twice.

MIT License.
