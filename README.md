# signetsentry/signet

The Signet server library for PHP 7.4+: a method for every call of the [Signet API](https://signetsentry.com/docs), and webhook
verification. Uses cURL when it is installed, otherwise PHP's streams. Keep your secret key (`sk_live_...`) on the server.

```sh
composer require signetsentry/signet
```

```php
$signet = new \Signet\Client(getenv('SIGNET_SECRET_KEY'));

$v = $signet->check(['event' => 'signup', 'user_id' => $userId, 'email' => $email]);
if ($v['decision'] === 'deny') { http_response_code(403); exit; }
```

`check` (new in 2.2.0) reads the session ID, IP and User-Agent from `$_SERVER` and `$_POST`, waits about 5 seconds at most and never throws.
A request without a session ID, or with one Signet does not know, is judged by what is left of it
([No session ID?](https://signetsentry.com/guide/integration#no-session)). With no answer, `decision` is `'allow'` or the `fallback` you pass, `checked` is `false`, `error` says why and PHP's error log
gets a line. A session ID from a JSON body goes in as `session_id`, and behind a CDN the visitor's address as `ip`. Under Octane, Swoole or
RoadRunner pass both and `user_agent`: PHP's own variables are empty there. `assess($sessionId, [...])` asks the same and throws when there is no answer.

Errors are `\Signet\SignetException` with `status`, `errorCode`, `param`, `requestId` and `retryable`. Calls that are safe to repeat are
retried twice by default, and every POST carries an idempotency key. Guides and the full list of calls: https://signetsentry.com/guide.

Two devices under one visitor ID: `splitSessions($sessionId, $otherSessionId)`; `undoSplit($sessionId)` takes it back.

## New in 2.7.0

**A verification asks for the customer you name.** If you set `$verifyWorkflow`, give `check` the customer's `user_id`, `email`, `phone` and `name` as your records have them, never as
the request says: a code is then mailed to that address, and an ID has to be in that name. Without them, somebody who took over an account passes with an address or an ID of
their own. `stepUp($sessionId, $userId, ['email' => ..., 'phone' => ..., 'name' => ...])` takes them too, and `checkStepUp($proof, $sessionId, $userId)` accepts the verification of
that user alone. A verification counts once without APCu too. [Step-up](https://signetsentry.com/guide/step-up)

| | Starts with |
|---|---|
| [Safe amount](https://signetsentry.com/guide/safe-amount): how much may this account use now? | `checkAmount($userId, ['session_id' => ...])` |
| [Company report](https://signetsentry.com/guide/company-report): find the company by its EIN | `companyReport(['ein' => ...])` |
| [Find by photo](https://signetsentry.com/guide/verify#face-search): also from a photo of the ID, and at companies in the fraud network that share theirs | `findVerificationsByFace($reason, document: $photo, network: true)` |

A zero byte in a text, which a script can put into a form, no longer makes the call fail.

## New in 2.6.0

| | Starts with |
|---|---|
| [Requests without a session](https://signetsentry.com/guide/integration#no-session): a decision when a blocker or a script left the session out | `checkRequest(['event' => ..., 'ip' => ...])` |
| [ID pictures from your own app](https://signetsentry.com/guide/verify#pictures): send them yourself instead of opening our page | `sendVerificationPictures($id, [...])` |
| [Notes on a check](https://signetsentry.com/guide/reports#metadata): your own names and words on a check, and find checks by them | `setMetadata($checkId, ['branch' => 'north'])`, `findByMetadata($key)` |
| [Keep a company](https://signetsentry.com/guide/company-report#keep): a company the US search found becomes a business customer | `keepUsCompany($companyId)` |
| [Disputes](https://signetsentry.com/guide/dispute-evidence#disputes): what Stripe, PayPal or Shopify sends you in one list, and evidence in Stripe's own fields | `recordDispute($event)`, `disputes(['status' => ...])` |
| Check records: the PDF of a transaction, and a PDF with the answer of five other checks | `transactionRecord($id)`, `'include_pdf' => true` |
| [Bank statements](https://signetsentry.com/guide/bank-verification#statements): several months at once, and photos of a page | `checkBankStatement(['files' => [...]])` |

`check` asks about a request without a session by itself now, which uses one assessment; before, it let the request pass. Screening takes an ID number, with a name or alone, and Business Verification a registration number and a person.

## New in 2.5.0

| | Starts with |
|---|---|
| [Signed PDFs](https://signetsentry.com/guide/signed-pdfs): sign a PDF with a digital certificate, and check if one was changed | `signPdf($file, $name, $signers)` |
| [Negative news](https://signetsentry.com/guide/verify#news): news articles that accuse a person or a company of something | `searchNews($name, ['country' => ...])` |
| [US company search](https://signetsentry.com/guide/company-report#search): is this business in the official lists? | `searchUsCompanies(['name' => ..., 'state' => ...])` |
| [Company report](https://signetsentry.com/guide/company-report): what public records say about a US company | `companyReport(['name' => ..., 'state' => ...])` |
| [Business Verification](https://signetsentry.com/guide/customers#verify-business): a business against registries and watchlists | `verifyBusiness(['name' => ..., 'country' => ..., 'state' => ...])` |
| [Bank statements](https://signetsentry.com/guide/bank-verification#statements): read and check the file a customer downloaded from their bank | `checkBankStatement(['file' => ...])` |
| [Find by photo](https://signetsentry.com/guide/verify#face-search): a person's past ID checks in your account | `findVerificationsByFace($reason, $image)` |
| [Leaked passwords](https://signetsentry.com/guide/trusted-devices#leaked-passwords): your server sends 5 characters of the password's hash, never the password | `checkPassword($password)` |

`searchCompanies`, `company` and `matchCompany` find a company in a registry and link a customer to it. `logDateProof($day)` proves by when a day
of the decision log existed.

## New in 2.4.0

[IP address checks](https://signetsentry.com/guide/network#ip-check): `checkIp($ip)` answers what is known about an address without a visit from it,
and `checkIps($ips)` takes up to 100.

## New in 2.3.0

| | Starts with |
|---|---|
| [Session Lock](https://signetsentry.com/guide/trusted-devices#session-lock): a stolen session cookie is no use in another browser | `lockSession($userId, $sessionId)` |
| [Caller Check](https://signetsentry.com/guide/caller-check): is the person on the phone your customer? | `createCallerCheck($userId, ['topic' => ...])` |
| [Seller Check](https://signetsentry.com/guide/seller-check): what a marketplace has to have on file about a seller | `createSeller($reference, $email)` |
| [In-store pickup](https://signetsentry.com/guide/store-checks#pickups): does the ID shown have the name on the order? | `createPickup($orderId, $name)` |

`sendWorkflowEvent($workflowId, $runId, $event)` tells a run that waits for your server to go on, and `scenarios('verification')` lists the
outcomes a test ID check can simulate.

## Keep the connection open

This option is new in 2.0.0.

```php
$signet = new \Signet\Client(getenv('SIGNET_SECRET_KEY'), reuseConnections: true);   // PHP 7.4: it is the constructor's ninth argument
```

A call then uses the HTTPS connection the call before it opened, which saves the round trips of opening one. It is off by default. It
needs cURL, and has no effect with your own `$transport`. Keep one client and pass it around instead of making one per call. A proxy or
gateway that changes the `X-Request-Id` header costs only the speed: the connection is then not kept.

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

Pass the workflow (a `wf_` id) as `verifyWorkflow` (`new \Signet\Client($key, verifyWorkflow: 'wf_...')`; in PHP 7.4 it is the constructor's
eighth argument) and, instead of refusing a review, ask the customer to verify. In the browser, send the request with `Signet.send` (same arguments as `fetch`): it opens the verification and sends the
request again with the proof.

```php
$v = $signet->check(['event' => 'checkout', 'user_id' => $user->id, 'email' => $user->email, 'name' => $user->name]);
if ($v['step_up']) {   // ask the customer to verify; the next request is 'allow', with 'verified' => true
    http_response_code(403); header('Content-Type: application/json');
    exit(json_encode($v['step_up']));
}
```

Give the `email` and `name` (and `phone`) as your records have them: a code is then mailed to that address, and an ID has to be in that name.
Without them anybody passes with an address or an ID of their own. The proof counts for that `user_id` alone.
A review whose `step_up` is `null` is one nobody could verify. `stepUp` and `checkStepUp` are the two halves, for a flow of your own.

What `Signet.getResult()` returns on the page opens with `\Signet\SealedResult::open($sealed, getenv('SIGNET_RESULT_KEY'), $sessionId)`:
the same answer as `assess`, or `null` when the key, the session or its age (two minutes at most) does not match. Accept each session id once on your side: a result opens for two minutes and nothing else stops it being posted twice.

MIT License.
