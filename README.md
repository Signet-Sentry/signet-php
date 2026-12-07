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

MIT License.
