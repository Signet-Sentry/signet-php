<?php
// Signet server helper for PHP 7.4+ (no dependencies; uses cURL when installed, otherwise PHP streams).
// Keep your secret key on the server; never send it to a browser.
//
//   require 'Signet.php';
//   $signet = new \Signet\Client(getenv('SIGNET_SECRET_KEY'));
//   $v = $signet->assess($_POST['signet_session_id'], ['event' => 'checkout', 'ip' => $_SERVER['REMOTE_ADDR'], 'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? null]);
//   if ($v['decision'] === 'deny') { http_response_code(403); exit; }
declare(strict_types=1);

namespace Signet;

/**
 * An API error. status: the HTTP status (0 when no answer came). errorCode: the API's stable error code. param: the request field it is about,
 * when there is one. requestId: the request's id (X-Request-Id), to quote to support.
 * retryable: whether sending the same request again later can succeed. A 402 (quota_exceeded, spend_cap_reached, no plan) never is:
 * it waits on a plan or the monthly reset, not on time. 429, 5xx, a timeout or a network error are.
 */
final class SignetException extends \RuntimeException
{
    public int $status;
    public string $errorCode;
    public ?string $requestId;
    public ?string $param;
    public bool $retryable;
    /** For a 429: the seconds the API asked to wait (Retry-After), when it said. */
    public ?int $retryAfter = null;

    public function __construct(int $status, string $errorCode, string $message, ?string $requestId = null, ?string $param = null)
    {
        parent::__construct($message, $status);
        $this->status = $status;
        $this->errorCode = $errorCode;
        $this->requestId = $requestId;
        $this->param = $param;
        $this->retryable = self::isRetryable($status, $errorCode);
    }

    public static function isRetryable(int $status, string $errorCode): bool
    {
        return $status === 0 || $status === 429 || $status >= 500 || ($status === 409 && $errorCode === 'idempotency_in_progress');
    }
}

/** The overall score: $signet->risk->create([...]). */
final class Risk
{
    /** @var callable */
    private $send;

    public function __construct(callable $send)
    {
        $this->send = $send;
    }

    /**
     * One overall score from 0 to 100 over the results of the services you called. Name the results Signet keeps (['type' => 'session', 'id' => ...],
     * also verification, photo_proof, transaction, bank_link, recovery, run, and trusted_device with user_id) and send back the
     * others (['type' => 'email', 'decision' => ..., 'risk_score' => ...], also shield, phone, link, promo, bank). $settings: base (0.15 to 0.5)
     * and emphasis (['email' => 'low']). Returns ['risk_score' => ..., 'risk_level' => ..., 'range' => [...], 'contributions' => [...], ...].
     */
    public function create(array $evidence, array $settings = []): array
    {
        if ($evidence === []) {
            throw new \InvalidArgumentException('Signet: evidence must not be empty');
        }
        $body = ['evidence' => array_values($evidence)];
        foreach (['base', 'emphasis'] as $name) {
            if (!empty($settings[$name])) {
                $body[$name] = $settings[$name];
            }
        }
        return ($this->send)($body);
    }
}

final class Client
{
    public const VERSION = '2.7.0';
    public Risk $risk;
    private string $secretKey;
    private string $baseUrl;
    private ?string $profile;
    private float $timeout;
    /** @var callable|null fn(string $method, string $url, array $headers, ?string $body): array{0:int,1:string,2?:array<string,string>} (status, body, headers by lower-case name) */
    private $transport;

    private int $maxRetries;
    private float $retryDelay;
    private ?string $idempotencyKey = null;
    /** How long one call may take with its retries, in seconds: check() sets it. */
    private float $all = INF;
    private ?string $verifyWorkflow;
    /** How long a passed verification counts, in seconds: it opens one request in that time. */
    private const PROOF_LIFE = 600;
    /** The kept connection ($reuseConnections), shared with the clones withIdempotencyKey makes; null when off. */
    private ?\stdClass $kept;
    /** How long an idle connection is kept, in seconds: less than the other side keeps it open. */
    private const KEPT_SECONDS = 90;

    /**
     * $maxRetries: how many times a call is tried again when that is safe (no answer, 5xx, 429 with Retry-After); 0 for never.
     * $retryDelay: the first wait before trying again, in seconds; it doubles each time.
     * $verifyWorkflow: the workflow (wf_...) a customer completes when you ask for verification on a review (stepUp, checkStepUp).
     * $reuseConnections: true keeps the HTTPS connection open for the next call (off by default; needs cURL; no effect with your own
     * $transport). Keep one client; close() closes what it holds. If you fork, make the client after the fork, or call close() before it:
     * a child that holds a copy of the connection can end it under the parent.
     */
    public function __construct(string $secretKey, string $baseUrl = 'https://signetsentry.com', ?string $profile = null, float $timeout = 8.0, ?callable $transport = null, int $maxRetries = 2, float $retryDelay = 0.5, ?string $verifyWorkflow = null, bool $reuseConnections = false)
    {
        if ($secretKey === '') {
            throw new \InvalidArgumentException('Signet: secret key is required (sk_live_... or sk_test_...)');
        }
        $this->secretKey = $secretKey;
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->profile = $profile;
        $this->timeout = $timeout;
        $this->transport = $transport;
        $this->maxRetries = $maxRetries;
        $this->retryDelay = $retryDelay;
        $this->verifyWorkflow = $verifyWorkflow;
        $this->kept = $reuseConnections ? (object)['share' => null, 'pid' => 0, 'since' => 0] : null;
        $this->risk = $this->riskOfCopy();
    }

    /**
     * risk, sending with a copy of this client: a closure that held the client itself would be a cycle, and a dropped client would keep
     * its connection until PHP collects cycles.
     */
    private function riskOfCopy(): Risk
    {
        $sender = clone $this;
        unset($sender->risk);
        return new Risk(static fn(array $body): array => $sender->send('POST', '/v1/risk', $body));
    }

    /**
     * The same client, sending your own Idempotency-Key on its POSTs instead of one it makes up: use it to retry a create yourself later
     * (after a restart, say) and get the first answer back instead of a second record. Keys are kept 24 hours.
     */
    public function withIdempotencyKey(string $key): self
    {
        if ($key === '') {
            throw new \InvalidArgumentException('Signet: key is required');
        }
        $other = clone $this;
        $other->idempotencyKey = $key;
        $other->risk = $other->riskOfCopy();
        return $other;
    }

    /** Closes the connection $reuseConnections kept. The client still works: a later call opens a new one. */
    public function close(): void
    {
        if ($this->kept !== null) {
            $this->forget();
        }
    }

    /**
     * Ask for a verdict on a session (POST /v1/sessions/{sessionId}) and keep the answer, which session() then reads. $options: event, ip,
     * user_agent, user_id, email, amount, currency, profile, payment_hash, transaction_id, receipt_id, charge_id, product_description, fields (facts of your own), shipping_address (line1, city, region, postal_code, country). Pass the end user's ip and
     * user_agent as your server saw them. With email and no user_id, the answer's user_id is the one derived from it.
     * Returns ['decision' => 'allow'|'review'|'deny', 'risk_score' => ..., ...].
     */
    public function assess(string $sessionId, array $options = []): array
    {
        $body = self::given($options);
        if (!isset($body['profile']) && $this->profile !== null) {
            $body['profile'] = $this->profile;
        }
        return $this->send('POST', self::idPath('/v1/sessions', $sessionId), $body);
    }

    /**
     * The whole server step in one call, for the request this script answers. The session ID (Signet.send's header, else the form's
     * signet_session_id), the IP and the User-Agent are read from PHP's $_SERVER and $_POST. $details: what assess() takes; a session_id,
     * ip or user_agent there is used instead (a session ID in a JSON body, the visitor's address behind a CDN). It never throws and waits
     * about 5 seconds at most for an answer. Returns the assessment with 'checked' => true. A request with no session ID, or one Signet does
     * not know, is asked about too (checkRequest), and 'error' then says what was wrong with the session. With no answer, 'checked' is false
     * and 'error' says why. The 'fallback' in $details ('allow' when there is none) is the decision when there is no answer, and the least one
     * for a request without a session. PHP's error log gets a line in both cases.
     * With $verifyWorkflow set, a review has 'step_up': answer the request with it (status 403, as JSON) and Signet.send in the browser
     * asks the customer to verify, then sends the request again. That one is answered 'allow' with 'verified' => true. A review whose
     * 'step_up' is null is one nobody could verify. Give the customer's 'user_id', 'email' and 'name' as your records have them ('name' and
     * 'phone' are for the verification alone): it then asks for that person (see stepUp).
     */
    public function check(array $details = []): array
    {
        $text = static fn($value): string => is_string($value) ? $value : '';
        $sessionId = $text($details['session_id'] ?? null) ?: $text($_SERVER['HTTP_X_SIGNET_SESSION'] ?? null) ?: $text($_POST['signet_session_id'] ?? null);
        $answer = ['decision' => $details['fallback'] ?? 'allow', 'checked' => false, 'error' => null, 'verified' => false, 'step_up' => null];
        $customer = $details;
        unset($details['session_id'], $details['fallback'], $details['phone'], $details['name']);
        $quick = $this->quick();
        $until = microtime(true) + $quick->all;
        $known = ['ip' => ($details['ip'] ?? null) ?: $_SERVER['REMOTE_ADDR'] ?? null,
            'user_agent' => ($details['user_agent'] ?? null) ?: $_SERVER['HTTP_USER_AGENT'] ?? null] + $details;
        try {
            $missing = $sessionId === '' ? 'no_session' : null;
            if ($missing === null) {
                try {
                    $answer = ['checked' => true] + self::decided($quick->assess($sessionId, $known)) + $answer;
                } catch (SignetException $e) {
                    if (!in_array($e->errorCode, ['session_not_found', 'session_expired'], true)) {
                        throw $e;
                    }
                    $missing = $e->errorCode;
                }
            }
            if ($missing !== null) {
                $quick->all = $until - microtime(true);
                $said = self::decided($quick->checkRequest($known));
                error_log('Signet: ' . ($said['message'] ?? '') . ' (' . $missing . ')');
                $least = max(array_search($said['decision'], self::DECISIONS, true), (int) array_search($answer['decision'], self::DECISIONS, true));
                return ['decision' => self::DECISIONS[$least], 'checked' => true, 'error' => $missing] + $said + $answer;
            }
            if ($answer['decision'] === 'review' && $this->verifyWorkflow !== null && $this->verifyWorkflow !== '') {
                $userId = (string)($details['user_id'] ?? '');
                $userId = $userId !== '' ? $userId : (string)($answer['user_id'] ?? '');   // the answer has the one derived from an email
                if ($quick->checkStepUp($text($_SERVER['HTTP_X_SIGNET_VERIFICATION'] ?? null), $sessionId, $userId)) {
                    $answer = ['decision' => 'allow', 'verified' => true] + $answer;
                } else {
                    $answer['step_up'] = $quick->stepUp($sessionId, $userId === '' ? null : $userId, $customer)->toProblem();
                }
            }
        } catch (\Throwable $e) {
            $answer['error'] = $sessionId === '' ? 'no_session' : ($e instanceof SignetException ? $e->errorCode : 'error');
            error_log('Signet: ' . ($answer['checked'] ? 'the customer could not be asked to verify' : 'not checked, so the decision is "' . $answer['decision'] . '"')
                . ' (' . $answer['error'] . '): ' . $e->getMessage());
        }
        return $answer;
    }

    private const DECISIONS = ['allow', 'review', 'deny'];

    /** The answer, when there is a decision in it. */
    private static function decided(array $answer): array
    {
        if (!in_array($answer['decision'] ?? null, self::DECISIONS, true)) {
            throw new SignetException(200, 'invalid_response', 'Signet: the answer had no decision');
        }
        return $answer;
    }

    /** The same client for a call a visitor waits for: 5 seconds at most, with its retries. */
    private function quick(): self
    {
        $quick = clone $this;
        [$quick->timeout, $quick->all] = [min($this->timeout, 3.0), 5.0];
        return $quick;
    }

    /**
     * Report the outcome: 'fraud' (chargeback, abuse) or 'legit'; a completed workflow session also takes 'chargeback' and 'confirmed_fraud'.
     * Powers accuracy reports and suggested scores. $about: a session id, or ['visitor_id' => ...] or ['run_id' => ...]
     * (or ['session_id' => ...]). ['session_id' => ..., 'verified' => true, 'verified_on' => ...] says the person passed your own check, on
     * the device of the session verified_on; the label is then optional. $fraudKind, with 'fraud' only: 'account_takeover',
     * 'payment_fraud', 'promo_abuse' or 'fake_account'.
     *
     * @param string|array $about
     */
    public function feedback($about, ?string $label = null, ?string $note = null, ?string $fraudKind = null): array
    {
        $label = strtolower(trim((string)$label));   // as the API reads it
        $verify = is_array($about) ? self::given(array_intersect_key($about, ['verified' => 1, 'verified_on' => 1])) : [];
        if (is_array($about)) $about = array_diff_key($about, $verify);
        if ($verify && (($verify['verified'] ?? null) !== true || !isset($about['session_id']))) {
            throw new \InvalidArgumentException('Signet: verified is true, with a session_id');
        }
        if (!in_array($label, ['fraud', 'legit', 'chargeback', 'confirmed_fraud'], true) && !($verify && $label === '')) {
            throw new \InvalidArgumentException("Signet: label must be 'fraud', 'legit', 'chargeback' or 'confirmed_fraud'");
        }
        $target = is_string($about) ? ['session_id' => $about] : (is_array($about) ? self::given($about) : []);
        if (count($target) !== 1 || !in_array(key($target), ['session_id', 'visitor_id', 'run_id'], true) || trim((string)reset($target)) === '') {
            throw new \InvalidArgumentException('Signet: give one of session_id, visitor_id or run_id');
        }
        if (($label === 'chargeback' || $label === 'confirmed_fraud') && key($target) !== 'run_id') {
            throw new \InvalidArgumentException("Signet: '$label' is for a workflow session (run_id); a session or visitor takes 'fraud' or 'legit'");
        }
        return $this->send('POST', '/v1/feedback', array_filter($target + $verify + ['label' => $label === '' ? null : $label, 'note' => $note, 'fraud_kind' => $fraudKind], static fn($v) => $v !== null));
    }

    /**
     * A visitor as your dashboard shows it: first_seen_at, last_seen_at, visits, answer, confidence_level, recognized_by, device and the last 20 sessions
     * (recent, newest first, each with what changed since the one before). No score and no decision: use assess. Uses none of your allowance.
     */
    public function visitor(string $visitorId): array
    {
        if ($visitorId === '') {
            throw new \InvalidArgumentException('Signet: visitorId is required');
        }
        return $this->send('GET', '/v1/visitors/' . rawurlencode($visitorId), null);
    }

    /**
     * Say that two sessions with one visitor ID are two devices. The device the ID was made for keeps it; the other device's sessions move
     * to a new ID and visitor.split is sent. Returns old, new and session_ids. Live secret key only.
     */
    public function splitSessions(string $sessionId, string $otherSessionId): array
    {
        self::required($otherSessionId, 'other session id');
        return $this->send('POST', self::idPath('/v1/sessions', $sessionId) . '/split', ['other_session_id' => $otherSessionId]);
    }

    /** Take a split back: $sessionId is a session that has the new ID. Both IDs stay and count together. */
    public function undoSplit(string $sessionId): array
    {
        return $this->send('DELETE', self::idPath('/v1/sessions', $sessionId) . '/split', null);
    }

    /**
     * Signet Email Risk: is this address a real person's inbox? Options: session_id, check_dns, remember.
     * Returns ['valid' => ..., 'risk_score' => ..., 'decision' => 'allow'|'review'|'deny', 'summary' => ..., 'reason_codes' => [...], ...].
     */
    public function checkEmail(string $email, array $options = []): array
    {
        if ($email === '') {
            throw new \InvalidArgumentException('Signet: email is required');
        }
        return $this->send('POST', '/v1/checks/email', array_filter(array_merge(['email' => $email], $options), static fn($v) => $v !== null));
    }

    /** Check up to 100 addresses in one call. Options: session_id, check_dns, remember. Returns ['data' => [one result for each address, in order]]. */
    public function checkEmails(array $emails, array $options = []): array
    {
        if ($emails === []) {
            throw new \InvalidArgumentException('Signet: emails must not be empty');
        }
        $items = array_map(static fn($email) => array_filter(array_merge(['email' => $email], $options), static fn($v) => $v !== null), array_values($emails));
        return $this->send('POST', '/v1/checks/email', ['items' => $items]);
    }

    /**
     * Signet Promo Guard: has this person already used this promotion? Options: code (what the person typed), session_id, user_id, email, payment_hash, limit,
     * redeem (true records the use), value, phone, country, referrer_id, shipping_address. Returns ['eligible' => ..., 'decision' => 'allow'|'review'|'deny', ...].
     */
    public function checkPromo(string $campaign, array $options = []): array
    {
        if ($campaign === '') {
            throw new \InvalidArgumentException('Signet: campaign is required');
        }
        return $this->send('POST', '/v1/checks/promo', array_filter(array_merge(['campaign' => $campaign], $options), static fn($v) => $v !== null));
    }

    /**
     * Signet Safe amount: how much may this account use now? $userId is your ID of the customer's account. Options: session_id (the visit it was
     * made in), email, phone (with country when it has no country code), payment_hash. Ask when an account is made, and again before it uses more.
     * Returns ['amount' => ..., 'currency' => ..., 'amount_with_id_check' => ..., 'summary' => ..., 'reason_codes' => [...]]: amount is the most the account
     * should have open with you at one time.
     */
    public function checkAmount(string $userId, array $options = []): array
    {
        if ($userId === '') {
            throw new \InvalidArgumentException('Signet: userId is required');
        }
        return $this->send('POST', '/v1/checks/amount', array_filter(array_merge(['user_id' => $userId], $options), static fn($v) => $v !== null));
    }

    /** Undo a recorded redemption (the order was cancelled or refunded). */
    public function promoUndo(int $redemptionId): array
    {
        return $this->send('DELETE', '/v1/promo/redemptions/' . $redemptionId, null);
    }

    /**
     * Signet Recovery: give a customer who was denied or sent to review a second chance. Send them to url when eligible is true.
     * Options: user_id, amount, currency, return_url, steps, reference, metadata, expected (last_name and first_name or date_of_birth).
     */
    public function createRecovery(string $sessionId, array $options = []): array
    {
        if ($sessionId === '') {
            throw new \InvalidArgumentException('Signet: session id is required');
        }
        return $this->send('POST', '/v1/recoveries', array_filter(array_merge(['session_id' => $sessionId], $options), static fn($v) => $v !== null));
    }

    /** A recovery. Check status here when the customer returns: the ?recovery= in the address is not proof. */
    public function recovery(string $recoveryId): array
    {
        return $this->send('GET', '/v1/recoveries/' . rawurlencode($recoveryId), null);
    }

    /**
     * In-store pickup: tell your store who will collect an order. Staff look $orderId up on their phone; $name is the first and last name of who
     * collects it. Options: user_id, minimum_age (13 to 99), metadata. Sending the same order again changes it.
     */
    public function createPickup(string $orderId, string $name, array $options = []): array
    {
        self::required($orderId, 'order id');
        return $this->send('POST', '/v1/pickups', ['order_id' => $orderId, 'name' => $name] + self::given($options));
    }

    /** Pickups, newest first. Filters: order_id, limit, starting_after. */
    public function pickups(array $filters = []): array
    {
        return $this->send('GET', '/v1/pickups' . self::query($filters), null);
    }

    /** A pickup: whether it was collected, and what was said of the ID. */
    public function pickup(string $pickupId): array
    {
        return $this->send('GET', self::idPath('/v1/pickups', $pickupId), null);
    }

    /** Cancel a pickup. The order leaves the phones at once, and its name is deleted. */
    public function cancelPickup(string $pickupId): array
    {
        return $this->send('POST', self::idPath('/v1/pickups', $pickupId) . '/cancel', []);
    }

    /**
     * Sign a PDF with Signet's digital certificate, so that any later change shows. $file: its bytes (file_get_contents), up to 10 MB. $name: what
     * the document is called. $signers: 1 to 10 arrays with name, and optionally email, sent_at, viewed_at, signed_at (ISO 8601), ip_address,
     * device, reason, consent_text and consent_version. Options: user_id, metadata. A page that says who signed, when and how is always added
     * (certificate_page is not read any more). The answer's file is the signed PDF in base64: save base64_decode($answer['file']), because Signet
     * does not keep it.
     */
    public function signPdf(string $file, string $name, array $signers, array $options = []): array
    {
        self::required($file, 'file');
        self::required($name, 'name');
        if ($signers === []) {
            throw new \InvalidArgumentException('Signet: signers must be a non-empty list');
        }
        return $this->send('POST', '/v1/signed-pdfs', ['file' => base64_encode($file), 'name' => $name, 'signers' => array_values($signers)] + self::given($options));
    }

    /**
     * Your own notes on any check that is kept: an ID check, a workflow run, a photo proof, a signed PDF, a recovery, a bank link or a transaction.
     * $metadata: up to 20 names with a text of up to 200 characters each. They take the place of what was there, and [] removes them.
     */
    public function setMetadata(string $checkId, array $metadata): array
    {
        return $this->send('PUT', self::idPath('/v1/metadata', $checkId), ['metadata' => $metadata]);
    }

    /** Your notes on a check. */
    public function metadata(string $checkId): array
    {
        return $this->send('GET', self::idPath('/v1/metadata', $checkId), null);
    }

    /** The checks with a note, of every kind, newest first. $key: its name. Filters: value (its whole text), type (one kind, such as run), limit, starting_after. */
    public function findByMetadata(string $key, array $filters = []): array
    {
        self::required($key, 'key');
        return $this->send('GET', '/v1/metadata' . self::query(['key' => $key] + $filters), null);
    }

    /** Signed PDFs, newest first, without the files. Filters: user_id, run_id, limit, starting_after. */
    public function listSignedPdfs(array $filters = []): array
    {
        return $this->send('GET', '/v1/signed-pdfs' . self::query($filters), null);
    }

    /** What is kept about a signed PDF, with its proof of date once there is one. */
    public function getSignedPdf(string $signedPdfId): array
    {
        return $this->send('GET', self::idPath('/v1/signed-pdfs', $signedPdfId), null);
    }

    /** Take a signed PDF back: whoever checks it with Signet is told so. It cannot be undone. */
    public function cancelSignedPdf(string $signedPdfId): array
    {
        return $this->send('POST', self::idPath('/v1/signed-pdfs', $signedPdfId) . '/cancel', []);
    }

    /** Erase the names and details kept with a signed PDF. The PDF itself still checks as genuine. */
    public function eraseSignedPdf(string $signedPdfId): array
    {
        return $this->send('DELETE', self::idPath('/v1/signed-pdfs', $signedPdfId), null);
    }

    /** Is this PDF as Signet signed it? $file: its bytes, up to 11 MB. status: genuine, changed, canceled, other_signer or not_signed. */
    public function checkPdf(string $file): array
    {
        self::required($file, 'file');
        return $this->send('POST', '/v1/checks/pdf', ['file' => base64_encode($file)]);
    }

    /**
     * Signet ID Verification: make a link and send the customer to url. Options: assurance_level or checks, reference, return_url, session_id,
     * document_type, min_age, expected, scenario (test keys), and any other field the API reference lists. With customer_id (a Signet
     * Customers id or your reference) the verification is the customer's: what it reads is checked against their record, and with no
     * checks or assurance_level it asks for what they still need.
     */
    public function createVerification(array $options = []): array
    {
        return $this->send('POST', '/v1/verifications', self::given($options));
    }

    /** A verification: status, decision, reason codes. Read it when the customer returns or on verification.completed. */
    public function verification(string $verificationId): array
    {
        return $this->send('GET', '/v1/verifications/' . rawurlencode($verificationId), null);
    }

    /** Verifications, newest first. Filters: status, decision, reference, limit, starting_after. */
    public function verifications(array $filters = []): array
    {
        return $this->send('GET', '/v1/verifications' . self::query($filters), null);
    }

    /** Cancel a verification the person has not finished: the link stops working. */
    public function cancelVerification(string $verificationId): array
    {
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/cancel', []);
    }

    /** Your team's decision on a verification in review: outcome 'approved' or 'declined', with an optional note. Sends verification.reviewed. */
    public function reviewVerification(string $verificationId, string $outcome, ?string $note = null): array
    {
        if ($outcome !== 'approved' && $outcome !== 'declined') {
            throw new \InvalidArgumentException("Signet: outcome must be 'approved' or 'declined'");
        }
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/review', self::given(['outcome' => $outcome, 'note' => $note]));
    }

    /**
     * Screen a name against the sanctions lists. Options: date_of_birth ('yyyy-mm-dd' or a year), include_entities, categories, nationality, id_number (a
     * passport, tax, company or ship number, or a crypto address), id_number_country and include_pdf
     * (the answer has pdf too: the same as a PDF, in base64). With an id_number the name may be null. A match is
     * a lead for a person to check. To screen a Signet Customers customer and keep the result as their evidence, pass null for the name and
     * customer_id in $options.
     */
    public function screenName(?string $name, array $options = []): array
    {
        if ($name === null) {
            self::required((string) ($options['id_number'] ?? $options['customer_id'] ?? ''), 'customer_id');
            return $this->send('POST', '/v1/screenings', self::given($options));
        }
        self::required($name, 'name');
        return $this->send('POST', '/v1/screenings', ['name' => $name] + self::given($options));
    }

    /**
     * Search the news for accusations against a person or company. Options: type ('individual' or 'business'), date_of_birth ('yyyy-mm-dd' or a
     * year), country, region, topics, from ('yyyy-mm-dd'), limit, include_pdf. An article may be about somebody else of the same name, so a person should
     * read it. To search for a Signet Customers customer, pass null for the name and customer_id in $options.
     */
    public function searchNews(?string $name, array $options = []): array
    {
        if ($name === null) {
            self::required((string) ($options['customer_id'] ?? ''), 'customer_id');
            return $this->send('POST', '/v1/news-searches', self::given($options));
        }
        self::required($name, 'name');
        return $this->send('POST', '/v1/news-searches', ['name' => $name] + self::given($options));
    }

    /**
     * Find a US company in the official lists Signet holds. Input: name, officer (first and last name), ein, or registration_number with its
     * state; state and active_only narrow the answer, limit is 1 to 100 (25 when left out). Returns data, has_more, searched, not_searched,
     * coverage and test. Not every state's register is held: coverage says which were searched, and finding nothing does not mean that a
     * company does not exist. Not a consumer report: do not use it to decide on a person's credit, insurance, job or housing.
     */
    public function searchUsCompanies(array $input): array
    {
        return $this->send('POST', '/v1/us-companies/search', self::given($input));
    }

    /** One company searchUsCompanies found, by its id, with its officers' names compared with sanctions and export lists. A match is a lead for a person to check. */
    public function usCompany(string $companyId): array
    {
        return $this->send('GET', self::idPath('/v1/us-companies', $companyId), null);
    }

    /**
     * Keep a company searchUsCompanies found as a business customer, with the people its list names as linked customers. Options: reference (your
     * own id; without one it is the company's id, and keeping it again only reads its record anew), officers (false leaves the people out).
     */
    public function keepUsCompany(string $companyId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/us-companies', $companyId) . '/keep', self::given($options));
    }

    /** Which states' registers and which lists searchUsCompanies covers: states and sources. */
    public function usCompanyCoverage(): array
    {
        return $this->send('GET', '/v1/us-companies/coverage', null);
    }

    /** Signet Phone Risk. Options: country (when the number has no +code), session_id, user_id. */
    public function checkPhone(string $phone, array $options = []): array
    {
        self::required($phone, 'phone');
        return $this->send('POST', '/v1/checks/phone', ['phone' => $phone] + self::given($options));
    }

    /**
     * Check a request that brought no session, by what your server knows of it: event, user_id or email, ip, user_agent, amount, payment_hash
     * and profile. Where your requests of this kind normally have a session, the answer is review at least. Returns decision, risk_score,
     * reason_codes, session_expected, message (for your log) and more. check() does this by itself. Uses one assessment.
     */
    public function checkRequest(array $input = []): array
    {
        $body = self::given($input);
        if (!isset($body['profile']) && $this->profile !== null) {
            $body['profile'] = $this->profile;
        }
        return $this->send('POST', '/v1/checks/request', $body);
    }

    /** What is known about an IP address, without a visit from it: decision, vpn, proxy, tor, ip_info and what it did on your account. */
    public function checkIp(string $ip): array
    {
        self::required($ip, 'ip');
        return $this->send('POST', '/v1/checks/ip', ['ip' => $ip]);
    }

    /** Check up to 100 IP addresses in one call. Returns ['data' => [one result for each address, in order], 'assessments_used', 'flagged']. */
    public function checkIps(array $ips): array
    {
        if ($ips === []) {
            throw new \InvalidArgumentException('Signet: ips must be a non-empty list');
        }
        return $this->send('POST', '/v1/checks/ip', ['items' => array_map(static fn($ip) => ['ip' => $ip], array_values($ips))]);
    }

    /**
     * Whether a new password is in a list of leaked ones: ['leaked', 'available', 'test']. Only the first 5 characters of its SHA-1 hash
     * leave your server. 'available' is false when the list does not answer: let the password through then. Free.
     */
    public function checkPassword(string $password): array
    {
        self::required($password, 'password');
        $hash = strtoupper(sha1($password));
        $r = $this->send('POST', '/v1/checks/password', ['hash_prefix' => substr($hash, 0, 5)]);
        return ['leaked' => in_array(substr($hash, 5), $r['hash_suffixes'] ?? [], true), 'available' => ($r['available'] ?? false) === true, 'test' => ($r['test'] ?? false) === true];
    }

    /** Find a company by name in public registries. Options: state, sources ('sec', 'gleif', 'irs', 'companies_house'). */
    public function searchCompanies(string $name, array $options = []): array
    {
        self::required($name, 'name');
        return $this->send('POST', '/v1/companies/search', ['name' => $name] + self::given($options));
    }

    /** One company's record in a registry. $source: 'sec', 'gleif', 'irs' or 'companies_house'; $companyId: its number there. */
    public function company(string $source, string $companyId): array
    {
        return $this->send('GET', self::idPath(self::idPath('/v1/companies', $source), $companyId), null);
    }

    /** Check a business against public registries and watchlists. Fields: name, country, state, city, cik, lei, registration_number, person, company_number, ein, vat_number, categories, include_pdf. */
    public function verifyBusiness(array $fields): array
    {
        if (self::given($fields) === []) {
            throw new \InvalidArgumentException('Signet: name or a registry number is required');
        }
        return $this->send('POST', '/v1/businesses/verify', self::given($fields));
    }

    /** What public records say about one US company. Fields: name, state, city, postal_code, registration_number, ein. */
    public function companyReport(array $fields): array
    {
        return $this->send('POST', '/v1/company-reports', self::companyFields($fields));
    }

    /** The same report as a PDF, as its bytes. */
    public function companyReportPdf(array $fields): string
    {
        return $this->sendRaw('/v1/company-reports?format=pdf', 'application/pdf', 'POST', self::companyFields($fields));
    }

    private static function companyFields(array $fields): array
    {
        if (empty($fields['name']) && empty($fields['registration_number']) && empty($fields['ein'])) {
            throw new \InvalidArgumentException('Signet: name, registration_number or ein is required');
        }
        return self::given($fields);
    }

    /** Signet Link Risk: is this link safe to show or follow? Options: session_id. */
    public function checkLink(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('POST', '/v1/checks/link', ['url' => $url] + self::given($options));
    }

    /** Check up to 100 links in one call. Options: session_id. Returns ['data' => [one result for each link, in order]]. */
    public function checkLinks(array $urls, array $options = []): array
    {
        if ($urls === []) {
            throw new \InvalidArgumentException('Signet: urls must be a non-empty list');
        }
        return $this->send('POST', '/v1/checks/link', ['items' => array_map(static fn($url) => ['url' => $url] + self::given($options), array_values($urls))]);
    }

    /** Report a link as malicious (or not: malicious false), for your account or, on Growth and Scale with the network on, everyone (scope). */
    public function reportLink(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('POST', '/v1/links/report', ['url' => $url] + self::given($options));
    }

    /** Signet Bank Verification: check an account before you pay into it. routing_number and account_number, or iban (and bic); account_holder_name, session_id, user_id, verification_id, include_pdf. */
    public function checkBank(array $account): array
    {
        return $this->send('POST', '/v1/checks/bank', self::given($account));
    }

    /** Check an account and open a micro-deposit challenge: you send the two deposits, the holder reads them back. Same fields as checkBank. */
    public function createBankLink(array $account): array
    {
        return $this->send('POST', '/v1/bank/links', self::given($account));
    }

    /** A micro-deposit link (the deposit amounts are only in the answer that created it). */
    public function bankLink(string $linkId): array
    {
        return $this->send('GET', self::idPath('/v1/bank/links', $linkId), null);
    }

    /** The two amounts the holder read from their statement, in major units (0.32). */
    public function confirmBankLink(string $linkId, array $amounts): array
    {
        if (count($amounts) !== 2) {
            throw new \InvalidArgumentException('Signet: amounts must be the two amounts');
        }
        return $this->send('POST', self::idPath('/v1/bank/links', $linkId) . '/confirm', ['amounts' => array_values($amounts)]);
    }

    /** Delete a micro-deposit link. */
    public function deleteBankLink(string $linkId): array
    {
        return $this->send('DELETE', self::idPath('/v1/bank/links', $linkId), null);
    }

    /** A payment to or from a checked account came back. Fields: fingerprint (from its check) or link_id; code: R02, R03, R04, R05, R16, R20 or R29; returned_at. Free. */
    public function reportBankReturn(array $return): array
    {
        return $this->send('POST', '/v1/bank/returns', self::given($return));
    }

    /**
     * Read and check the statement a customer downloaded from their bank. Fields: file (base64_encode of the PDF, photo, OFX or QFX file)
     * or files (up to 12 of them, such as the last three months); account_holder_name,
     * verification_id, account_number, link_id, user_id, newer_than_days, include_pdf. Nothing of it is kept: use the answer you get.
     */
    public function checkBankStatement(array $statement): array
    {
        return $this->send('POST', '/v1/bank/statements', self::given($statement));
    }

    /**
     * Signet Customers: create a customer. Fields: type ('individual' or 'business'), reference (your id), and the profile fields (first_name,
     * last_name, date_of_birth, email, phone, country, address, ...). The answer is the whole customer.
     */
    public function createCustomer(array $fields): array
    {
        return $this->send('POST', '/v1/customers', self::given($fields));
    }

    /** A customer, by Signet id (cus_...) or your reference. */
    public function customer(string $customerId): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId), null);
    }

    /** Change some fields of a customer. What is left out stays as it is; a field sent as null is cleared. */
    public function updateCustomer(string $customerId, array $fields): array
    {
        return $this->send('PATCH', self::idPath('/v1/customers', $customerId), $fields);
    }

    /** Customers, newest first. Filters: status, kyc_status, risk_rating, type, country, tag, due_for_review, edd, q, sort, limit, starting_after. */
    public function customers(array $filters = []): array
    {
        return $this->send('GET', '/v1/customers' . self::query($filters), null);
    }

    /** Erase a customer and the personal data of everything linked to it. */
    public function deleteCustomer(string $customerId): array
    {
        return $this->send('DELETE', self::idPath('/v1/customers', $customerId), null);
    }

    /** Set the status: 'active', 'suspended' or 'closed' (a reason is required to suspend or close). */
    public function setCustomerStatus(string $customerId, string $status, ?string $reason = null): array
    {
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/status', self::given(['status' => $status, 'reason' => $reason]));
    }

    /** Link a business customer to its registry record. Fields: cik, lei, ein, company_number or us_company_id (a company in a state's register that searchUsCompanies found); an empty string removes it. */
    public function matchCompany(string $customerId, array $fields): array
    {
        if (self::given($fields) === []) {
            throw new \InvalidArgumentException('Signet: cik, lei, ein, company_number or us_company_id is required');
        }
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/company-match', self::given($fields));
    }

    /** The customer's audit trail, newest first. Filters: limit. */
    public function customerAudit(string $customerId, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId) . '/audit' . self::query($filters), null);
    }

    /** Notes on a customer, newest first. Filters: limit. */
    public function customerNotes(string $customerId, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId) . '/notes' . self::query($filters), null);
    }

    /** Add a note (up to 4,000 characters). Notes are kept encrypted and cannot be changed. */
    public function addCustomerNote(string $customerId, string $text): array
    {
        self::required($text, 'text');
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/notes', ['text' => $text]);
    }

    /** A business's people, or the businesses a person is linked to. */
    public function customerRelationships(string $customerId): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId) . '/relationships', null);
    }

    /** Link a person to a business. person: an id, a reference, or an array of a new person's details. Options: ownership_percent. */
    public function addCustomerRelationship(string $customerId, $person, string $role, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/relationships', ['person' => $person, 'role' => $role] + self::given($options));
    }

    /** Remove a link between a person and a business. */
    public function removeCustomerRelationship(string $customerId, string $relationId): array
    {
        return $this->send('DELETE', self::idPath(self::idPath('/v1/customers', $customerId) . '/relationships', $relationId), null);
    }

    /** Confirm ('satisfy') or 'waive' a KYC requirement by hand, or 'reset' it to what the evidence says. The note (what you checked, or why) is required except for reset. */
    public function setCustomerRequirement(string $customerId, string $key, string $action, ?string $note = null): array
    {
        self::required($action, 'action');
        return $this->send('POST', self::idPath(self::idPath('/v1/customers', $customerId) . '/requirements', $key), self::given(['action' => $action, 'note' => $note]));
    }

    /** Tick off (done true) or reopen an item of the enhanced due diligence checklist. */
    public function setCustomerEddItem(string $customerId, string $item, bool $done, ?string $note = null): array
    {
        return $this->send('PUT', self::idPath(self::idPath('/v1/customers', $customerId) . '/edd', $item), self::given(['done' => $done, 'note' => $note]));
    }

    /** The customer's completed periodic reviews, newest first. */
    public function customerReviews(string $customerId): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId) . '/reviews', null);
    }

    /** Record a completed periodic review. Outcome: no_change, updated, escalated or exit_relationship; the note says what was reviewed. */
    public function completeCustomerReview(string $customerId, string $outcome, string $note): array
    {
        self::required($note, 'note');
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/reviews', ['outcome' => $outcome !== '' ? $outcome : 'no_change', 'note' => $note]);
    }

    /** The customer risk model in force: points per factor, rating thresholds and the country lists. */
    public function customerRiskModel(): array
    {
        return $this->send('GET', '/v1/customers/risk-model', null);
    }

    /** Replace the customer risk model with the whole model (Growth and Scale): send customerRiskModel()'s model back, changed. A null is sent as null. */
    public function setCustomerRiskModel(array $model): array
    {
        return $this->send('PUT', '/v1/customers/risk-model', $model);
    }

    /** Go back to the built-in risk model. */
    public function resetCustomerRiskModel(): array
    {
        return $this->send('DELETE', '/v1/customers/risk-model', null);
    }

    /** Correct a kept BSA record (kind: transaction, customer or alert): the correction is kept beside it. Changes: the corrected values. */
    public function correctRecord(string $kind, string $id, string $reason, array $changes): array
    {
        self::required($kind, 'kind');
        self::required($id, 'id');
        self::required($reason, 'reason');
        return $this->send('POST', '/v1/records/corrections', ['kind' => $kind, 'id' => $id, 'reason' => $reason, 'changes' => $changes]);
    }

    /**
     * Seller Check: a marketplace adds a seller, who is asked for their ID, tax number, bank account and contact details, and again each year.
     * $reference: your own id for them. Options: workflow_id. The answer's request.url is the seller's own link: pass it on to them alone.
     */
    public function createSeller(string $reference, string $email, array $options = []): array
    {
        self::required($reference, 'reference');
        self::required($email, 'email');
        return $this->send('POST', '/v1/sellers', ['reference' => $reference, 'email' => $email] + self::given($options));
    }

    /** A seller: where each part stands, what is on file (the numbers by their last four digits) and the last request. */
    public function seller(string $sellerId): array
    {
        return $this->send('GET', self::idPath('/v1/sellers', $sellerId), null);
    }

    /** Your sellers, newest first. Filters: status, reference, limit, starting_after. */
    public function sellers(array $filters = []): array
    {
        return $this->send('GET', '/v1/sellers' . self::query($filters), null);
    }

    /**
     * Change a seller. Fields: email, or status 'closed' when they do not sell with you any more.
     */
    public function updateSeller(string $sellerId, array $fields): array
    {
        return $this->send('PATCH', self::idPath('/v1/sellers', $sellerId), self::given($fields));
    }

    /** Ask a seller again now. Options: parts (what to ask for even if it is on file), workflow_id. */
    public function recheckSeller(string $sellerId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/sellers', $sellerId) . '/recheck', self::given($options));
    }

    /** A person of yours looked at a part of the record. $outcome: 'approved' or 'declined', with an optional note. */
    public function reviewSeller(string $sellerId, string $part, string $outcome, ?string $note = null): array
    {
        self::required($part, 'part');
        if ($outcome !== 'approved' && $outcome !== 'declined') {
            throw new \InvalidArgumentException("Signet: outcome must be 'approved' or 'declined'");
        }
        return $this->send('POST', self::idPath('/v1/sellers', $sellerId) . '/review', self::given(['part' => $part, 'outcome' => $outcome, 'note' => $note]));
    }

    /** What happened to a seller's record, oldest first. */
    public function sellerAudit(string $sellerId): array
    {
        return $this->send('GET', self::idPath('/v1/sellers', $sellerId) . '/audit', null);
    }

    /** Delete a seller's record, its audit trail and the last run at once. */
    public function deleteSeller(string $sellerId): array
    {
        return $this->send('DELETE', self::idPath('/v1/sellers', $sellerId), null);
    }

    /**
     * Signet Transaction Monitoring: send a transaction and get its decision. Fields: external_id (yours; sending it again updates it), customer,
     * amount, currency, type, direction, status, method, occurred_at, instrument, counterparty, session_id, ip, country, shipping_address, billing_address, metadata.
     */
    public function createTransaction(array $fields): array
    {
        return $this->send('POST', '/v1/transactions', self::given($fields));
    }

    /** Up to 500 transactions in one call (arrays with the fields of createTransaction). Options: backfill (history, no alerts). */
    public function createTransactions(array $transactions, array $options = []): array
    {
        if ($transactions === []) {
            throw new \InvalidArgumentException('Signet: transactions must be a non-empty list');
        }
        return $this->send('POST', '/v1/transactions/batch', ['transactions' => array_values($transactions)] + self::given($options));
    }

    /** A transaction, by Signet id or your external_id. */
    public function transaction(string $transactionId): array
    {
        return $this->send('GET', self::idPath('/v1/transactions', $transactionId), null);
    }

    /** Transactions, newest first. Filters: customer, decision, status, type, has_alert, from, to, instrument, counterparty, limit, starting_after. */
    public function transactions(array $filters = []): array
    {
        return $this->send('GET', '/v1/transactions' . self::query($filters), null);
    }

    /** Signet Photo Proof: ask for live photos of an item and send the customer to url. Options: reference, customer, prompt, shots (1 to 6), return_url, scenario (test keys). */
    public function createPhotoProof(array $options = []): array
    {
        return $this->send('POST', '/v1/photo-proofs', self::given($options));
    }

    /** A photo proof: status, verdict ('genuine' | 'review' | 'suspect'), risk_score, reasons and each photo's finding. */
    public function photoProof(string $proofId): array
    {
        return $this->send('GET', '/v1/photo-proofs/' . rawurlencode($proofId), null);
    }

    /** The signed statement of a finished proof: each photo's SHA-256, when it was taken and the verdict. */
    public function photoProofManifest(string $proofId): array
    {
        return $this->send('GET', '/v1/photo-proofs/' . rawurlencode($proofId) . '/manifest', null);
    }

    /** Delete a proof's photos and findings. */
    public function deletePhotoProof(string $proofId): array
    {
        return $this->send('DELETE', '/v1/photo-proofs/' . rawurlencode($proofId), null);
    }

    /**
     * Signet Workflows: start a session of a published workflow and send the customer to url. Options: reference, user_id, session_id,
     * email, phone, name, date_of_birth, url, campaign, amount, currency, description (what the customer confirms), locale, return_url, payee, new_payee,
     * and draft (true, with a test key: run the unpublished draft instead).
     */
    public function startWorkflow(string $workflowId, array $options = []): array
    {
        if ($workflowId === '') {
            throw new \InvalidArgumentException('Signet: workflow id is required');
        }
        $draft = $options['draft'] ?? null;
        unset($options['draft']);
        return $this->send('POST', '/v1/workflows/' . rawurlencode($workflowId) . '/runs' . self::query(['draft' => $draft]), self::given($options));
    }

    /** Find workflow sessions, newest first. Filters: reference, user_id, workflow, status, decision, link, limit, starting_after. */
    public function runs(array $filters = []): array
    {
        return $this->send('GET', '/v1/runs' . self::query($filters), null);
    }

    /**
     * A start link's address with values nobody can change. Values: reference, email, amount, currency, user_id (what the link allows).
     * Call it on your server only: the secret must not reach a browser.
     */
    public static function signWorkflowLink(string $url, array $values, string $secret, int $expiresIn = 3600, ?int $now = null): string
    {
        if ($secret === '') {
            throw new \InvalidArgumentException('Signet: the link secret is required');
        }
        $all = self::given($values);
        $all['exp'] = ($now ?? time()) + $expiresIn;
        ksort($all, SORT_STRING);
        $parts = [];
        foreach ($all as $name => $value) {
            $parts[] = $name . '=' . rawurlencode((string) $value);
        }
        $query = implode('&', $parts);
        return $url . '?' . $query . '&sig=' . hash_hmac('sha256', $query, $secret);
    }

    private static function workflowPath(string $workflowId): string
    {
        if ($workflowId === '') {
            throw new \InvalidArgumentException('Signet: workflow id is required');
        }
        return '/v1/workflows/' . rawurlencode($workflowId);
    }

    /**
     * Where offered: ask a customer to confirm it is them, with the phone they enrolled.
     * Options: return_url, reason (shown to the customer), scenario (test keys). Then read verification($id)['camera_key']['confirmed'].
     */
    public function checkCameraKey(string $userId, array $options = []): array
    {
        return $this->send('POST', self::cameraKeyPath($userId) . '/check', self::given($options));
    }

    /** Where offered: an account's keys, newest first. */
    public function cameraKeys(string $userId): array
    {
        return $this->send('GET', self::cameraKeyPath($userId), null);
    }

    /** Where offered: delete one key. */
    public function removeCameraKey(string $userId, string $keyId): array
    {
        if ($keyId === '') {
            throw new \InvalidArgumentException('Signet: key id is required');
        }
        return $this->send('DELETE', self::cameraKeyPath($userId) . '/' . rawurlencode($keyId), null);
    }

    /** Where offered: delete every key of the account. */
    public function removeAllCameraKeys(string $userId): array
    {
        return $this->send('DELETE', self::cameraKeyPath($userId), null);
    }

    /**
     * Trusted Devices: what a page needs to show the passkey prompt. $purpose is 'create' (after the person has proved who they are) or 'get'
     * (when they return). Give the answer to Signet.passkey.create or Signet.passkey.get in the page.
     */
    public function passkeyOptions(string $userId, string $sessionId, string $purpose, ?string $userName = null): array
    {
        if ($sessionId === '' || $purpose === '') {
            throw new \InvalidArgumentException('Signet: session id and purpose are required');
        }
        return $this->send('POST', self::passkeyPath($userId) . '/options', self::given(['session_id' => $sessionId, 'purpose' => $purpose, 'user_name' => $userName]));
    }

    /** Trusted Devices: store a new passkey and trust the browser it was made in. $credential is what Signet.passkey.create gave the page. */
    public function createPasskey(string $userId, string $sessionId, array $credential, ?string $label = null): array
    {
        if ($sessionId === '' || $credential === []) {
            throw new \InvalidArgumentException('Signet: session id and credential are required');
        }
        return $this->send('POST', self::passkeyPath($userId), self::given(['session_id' => $sessionId, 'credential' => $credential, 'label' => $label]));
    }

    /** Trusted Devices: did the person use a passkey of this account? Read verified, then binding: 'key' is this device, 'passkey_synced' is the person. */
    public function checkPasskey(string $userId, string $sessionId, array $credential): array
    {
        if ($sessionId === '' || $credential === []) {
            throw new \InvalidArgumentException('Signet: session id and credential are required');
        }
        return $this->send('POST', self::passkeyPath($userId) . '/check', ['session_id' => $sessionId, 'credential' => $credential]);
    }

    /** Trusted Devices: an account's passkeys, most recently used first. */
    public function passkeys(string $userId): array
    {
        return $this->send('GET', self::passkeyPath($userId), null);
    }

    /** Trusted Devices: revoke one passkey. */
    public function removePasskey(string $userId, string $passkeyId): array
    {
        if ($passkeyId === '') {
            throw new \InvalidArgumentException('Signet: passkey id is required');
        }
        return $this->send('DELETE', self::passkeyPath($userId) . '/' . rawurlencode($passkeyId), null);
    }

    /** Trusted Devices: revoke every passkey of the account. */
    public function removeAllPasskeys(string $userId): array
    {
        return $this->send('DELETE', self::passkeyPath($userId), null);
    }

    private static function passkeyPath(string $userId): string
    {
        if ($userId === '') {
            throw new \InvalidArgumentException('Signet: user id is required');
        }
        return '/v1/users/' . rawurlencode($userId) . '/passkeys';
    }

    private static function cameraKeyPath(string $userId): string
    {
        if ($userId === '') {
            throw new \InvalidArgumentException('Signet: user id is required');
        }
        return '/v1/users/' . rawurlencode($userId) . '/camera-keys';
    }

    private static function given(array $options): array
    {
        return array_filter($options, static fn($v) => $v !== null);
    }

    private static function required(string $value, string $name): void
    {
        if ($value === '') {
            throw new \InvalidArgumentException('Signet: ' . $name . ' is required');
        }
    }

    /** A reason kept with a payment: at least 3 characters. */
    private static function reason(string $reason): void
    {
        if (strlen(trim($reason)) < 3) {
            throw new \InvalidArgumentException('Signet: reason is required (at least 3 characters)');
        }
    }

    /** A text that must hold more than spaces. */
    private static function requiredText(string $value, string $name): void
    {
        if (trim($value) === '') {
            throw new \InvalidArgumentException('Signet: ' . $name . ' is required');
        }
    }

    /** $base . '/' . the id, which must be given. */
    private static function idPath(string $base, string $id): string
    {
        self::required($id, 'id');
        return $base . '/' . rawurlencode($id);
    }

    /** '?a=1&b=true' from the filters that are given, or ''. */
    private static function query(array $filters): string
    {
        $given = array_map(static fn($v) => is_bool($v) ? ($v ? 'true' : 'false') : $v, self::given($filters));
        $q = http_build_query($given, '', '&', PHP_QUERY_RFC3986);
        return $q === '' ? '' : '?' . $q;
    }

    /** Signet Decoys: create a decoy code (kind promo_code) or watch a username (kind account). Options: value, like, label. The value comes back once. */
    public function createDecoy(string $kind, array $options = []): array
    {
        if ($kind === '') {
            throw new \InvalidArgumentException('Signet: kind is required');
        }
        return $this->send('POST', '/v1/decoys', array_filter(array_merge(['kind' => $kind], $options), static fn($v) => $v !== null));
    }

    /** Your decoys and how often each was touched. */
    public function decoys(): array
    {
        return $this->send('GET', '/v1/decoys', null);
    }

    /** Turn a decoy off. */
    public function removeDecoy(string $decoyId): array
    {
        return $this->send('DELETE', '/v1/decoys/' . rawurlencode($decoyId), null);
    }

    /**
     * Record a dispute, or what is new about one: what your payment processor sent you, as it is (a Stripe charge.dispute.* event, a PayPal
     * CUSTOMER.DISPUTE.* webhook, a Shopify dispute), or your own fields: transaction_id or charge_id, processor_id, amount, currency, reason,
     * network, status, opened_at, due_at, sent_at. $transactionId names the order when the processor's IDs do not.
     */
    public function recordDispute(array $dispute, ?string $transactionId = null): array
    {
        return $this->send('POST', '/v1/disputes' . self::query(['transaction_id' => $transactionId]), $dispute);
    }

    /** Your disputes, newest first. Filters: status (needs_response, under_review, won, lost, closed), transaction_id, limit, starting_after. */
    public function disputes(array $filters = []): array
    {
        return $this->send('GET', '/v1/disputes' . self::query($filters), null);
    }

    /** One dispute: its order, amount, reason, until when to answer and how it ended. */
    public function dispute(string $disputeId): array
    {
        return $this->send('GET', self::idPath('/v1/disputes', $disputeId), null);
    }

    /** What a processor's events don't say. Changes, any of: status, due_at, sent_at, transaction_id, reason, network. */
    public function updateDispute(string $disputeId, array $changes): array
    {
        return $this->send('PATCH', self::idPath('/v1/disputes', $disputeId), self::given($changes));
    }

    /** How many were won and lost, by reason and by how strong the evidence was. data is empty until as many are decided as needed says. */
    public function disputeOutcomes(): array
    {
        return $this->send('GET', '/v1/disputes/outcomes', null);
    }

    /**
     * Signet Dispute Evidence: the earlier undisputed payments that link a customer to a disputed one, the Visa Compelling Evidence 3.0
     * check and a narrative for the dispute response. Pass transaction_id, session_id or dispute_id; optional disputed_at, reason, network, mark_disputed,
     * and for the answer's stripe fields product_description, merchandise_or_services, shipping_address and email.
     */
    public function disputeEvidence(array $input): array
    {
        if (empty($input['transaction_id']) && empty($input['session_id']) && empty($input['dispute_id'])) {
            throw new \InvalidArgumentException('Signet: transaction_id, session_id or dispute_id is required');
        }
        return $this->send('POST', '/v1/disputes/evidence', array_filter($input, static fn($v) => $v !== null));
    }

    /** The receipt the customer's browser signed for an order (Signet.receipt on the checkout page), or null. */
    public function receiptForOrder(string $orderId): ?array
    {
        if ($orderId === '') {
            throw new \InvalidArgumentException('Signet: orderId is required');
        }
        $r = $this->send('GET', '/v1/receipts?order_id=' . rawurlencode($orderId), null);
        return $r['data'][0] ?? null;
    }

    /** One signed receipt by its id. */
    public function receipt(string $receiptId): array
    {
        return $this->send('GET', '/v1/receipts/' . rawurlencode($receiptId), null);
    }

    /** The signed message, signature and public key of a receipt, with the OpenSSL commands that check them. */
    public function receiptProof(string $receiptId): array
    {
        return $this->send('GET', '/v1/receipts/' . rawurlencode($receiptId) . '/proof', null);
    }

    /**
     * Proof that a decision is in the decision log and unchanged. Pass assessment_id, session_id (its newest assessment),
     * verification_id or run_id. Save the answer and check it offline with logverify/verify.py.
     */
    public function logProof(array $input): array
    {
        if (!empty($input['run_id'])) {
            $q = ['kind' => 'workflow', 'id' => $input['run_id']];
        } elseif (!empty($input['verification_id'])) {
            $q = ['kind' => 'verification', 'id' => $input['verification_id']];
        } elseif (!empty($input['assessment_id'])) {
            $q = ['kind' => 'assessment', 'id' => $input['assessment_id']];
        } elseif (!empty($input['session_id'])) {
            $q = ['kind' => 'assessment', 'session_id' => $input['session_id']];
        } else {
            throw new \InvalidArgumentException('Signet: assessment_id, session_id, verification_id or run_id is required');
        }
        return $this->send('GET', '/v1/log/proof?' . http_build_query($q, '', '&', PHP_QUERY_RFC3986), null);
    }

    /**
     * Erase a data subject (GDPR art. 17 / CCPA deletion): give at least one of visitor_id, session_id, user_id or client_token. Answers
     * what was erased; with BSA record keeping on, kept_for_bsa is true and the account's regulated records are kept. A legal hold is 409 legal_hold.
     */
    public function erasePerson(array $identifiers): array
    {
        $body = self::given($identifiers);
        if (empty($body['visitor_id']) && empty($body['session_id']) && empty($body['user_id']) && empty($body['client_token'])) {
            throw new \InvalidArgumentException('Signet: visitor_id, session_id, user_id or client_token is required');
        }
        return $this->send('POST', '/v1/privacy/erase', $body);
    }

    /** The personal data stored about a device or account (GDPR art. 15 / CCPA access): give at least one of visitor_id, user_id or session_id. */
    public function exportPerson(array $identifiers): array
    {
        if (empty($identifiers['visitor_id']) && empty($identifiers['user_id']) && empty($identifiers['session_id'])) {
            throw new \InvalidArgumentException('Signet: visitor_id, user_id or session_id is required');
        }
        return $this->send('GET', '/v1/privacy/export' . self::query($identifiers), null);
    }

    /** A session's last assessment, as assess answered it, without scoring it again. Uses none of your allowance. */
    public function session(string $sessionId): array
    {
        return $this->send('GET', self::idPath('/v1/sessions', $sessionId), null);
    }

    /**
     * Add what you learned to a session. Changes: user_id and tags (null clears either), suspect (true or false, counted as feedback),
     * and for a payment charge_id (your processor's ID of the charge) and product_description. What is left out stays as it is. Returns the session as searchSessions lists it.
     */
    public function updateSession(string $sessionId, array $changes): array
    {
        if (($changes['tags'] ?? null) === []) {
            $changes['tags'] = new \stdClass();
        }
        return $this->send('PATCH', self::idPath('/v1/sessions', $sessionId), $changes);
    }

    /**
     * Set the two flags Apple keeps for the iPhone of a session; a flag left null stays as it is. Needs your Apple key in the dashboard
     * and a live secret key. Returns session_id and device_flags.
     */
    public function setDeviceFlags(string $sessionId, ?bool $first = null, ?bool $second = null): array
    {
        $path = self::idPath('/v1/sessions', $sessionId) . '/device-flags';
        if ($first === null && $second === null) {
            throw new \InvalidArgumentException('Signet: give first or second');
        }
        return $this->send('POST', $path, self::given(['first' => $first, 'second' => $second]));
    }

    /**
     * Your account's sessions, newest first, inside your retention period: data, has_more and test. Filters (all optional): visitor_id,
     * user_id, ip (an address or a range such as 203.0.113.0/24), asn, country, platform, app_id, origin, proximity_id, decision, min_risk_score,
     * reason_code, from, to, test, limit (1 to 100), starting_after, and each smart signal by its key ('vpn' => true, 'bot' => 'ai_agent'). While has_more
     * is true, pass the last session_id as starting_after with the same filters. Uses none of your allowance.
     */
    public function searchSessions(array $filters = []): array
    {
        return $this->send('GET', '/v1/sessions' . self::query($filters), null);
    }

    /** The reason codes your answers can carry, each once: code, description and effect (raises_risk, lowers_risk, or none for a code noted beside the score). */
    public function reasonCodes(): array
    {
        return $this->send('GET', '/v1/reason-codes', null);
    }

    /** One reason code (any case) as reasonCodes() lists it. 404 not_found for a code your answers cannot carry. */
    public function reasonCode(string $code): array
    {
        return $this->send('GET', self::idPath('/v1/reason-codes', $code), null);
    }

    /**
     * Signet Shield: was this form filled in by a person's browser? $token is the signet_session_id the browser tag put in your form.
     * Options: ip, user_agent, max_age_seconds. Read success, then verdict ('human', 'suspicious', 'bot').
     */
    public function shieldVerify(string $token, array $options = []): array
    {
        self::required($token, 'token');
        return $this->send('POST', '/v1/shield/verify', ['token' => $token] + self::given($options));
    }

    /** This month's allowance, overage and estimated overage charge, with usage per day. Filters: days. */
    public function usage(array $filters = []): array
    {
        return $this->send('GET', '/v1/usage' . self::query($filters), null);
    }

    /** A new sandbox key pair (pk_test_ / sk_test_) beside the ones you have. Needs your live secret key; the secret key is shown only in this answer. */
    public function createTestKeys(): array
    {
        return $this->send('POST', '/v1/test-keys', []);
    }

    /** Recent webhook events, newest first, with how each was delivered. Filters: type, endpoint_id, limit, starting_after. */
    public function events(array $filters = []): array
    {
        return $this->send('GET', '/v1/events' . self::query($filters), null);
    }

    /** Recoveries, newest first. Filters: status, limit, starting_after, days (adds totals for that period). */
    public function recoveries(array $filters = []): array
    {
        return $this->send('GET', '/v1/recoveries' . self::query($filters), null);
    }

    /** Daily checkpoints of the decision log, oldest first. Filters: from, to (yyyymmdd). Keep your own copy. */
    public function logCheckpoints(array $filters = []): array
    {
        return $this->send('GET', '/v1/log/checkpoints' . self::query($filters), null);
    }

    /** The public keys that sign the decision log's checkpoints, current and retired. */
    public function logKeys(): array
    {
        return $this->send('GET', '/v1/log/keys', null);
    }

    /** Proof that a day's checkpoint existed by a date: an OpenTimestamps file (base64) you can check without us. $day: yyyymmdd. */
    public function logDateProof(string $day): array
    {
        return $this->send('GET', self::idPath('/v1/log/checkpoints', $day) . '/date-proof', null);
    }

    /**
     * Test keys: the sandbox scenarios you can ask for. $product: 'customer' (the sandbox customers a test key can read, and what a test upsert can ask for),
     * 'transaction' (send customer test_<id>), 'photo_proof' or 'verification' (the outcomes a test photo proof or verification can simulate),
     * 'cast' (the people and companies every check knows, with what each answers).
     */
    public function scenarios(string $product): array
    {
        self::required($product, 'product');
        return $this->send('GET', '/v1/scenarios' . self::query(['product' => $product]), null);
    }

    // ID verifications: after the decision.

    /** Erase a verification's images and personal data. Its decision, reason codes and audit trail are kept. */
    public function eraseVerification(string $verificationId): array
    {
        return $this->send('DELETE', self::idPath('/v1/verifications', $verificationId), null);
    }

    /**
     * Pass one failed check by hand: $check is 'document', 'face_match', 'liveness' or 'watchlist', $reason what you saw (10 to 1,000 characters).
     * The verification is decided again from the findings left, so it can still be declined or stay in review.
     */
    public function overrideVerificationCheck(string $verificationId, string $check, string $reason): array
    {
        self::requiredText($reason, 'reason');
        return $this->send('POST', self::idPath(self::idPath('/v1/verifications', $verificationId) . '/checks', $check) . '/override', ['reason' => $reason]);
    }

    /** Mark a decided verification as 'fraud' or 'genuine', as you later learned, with an optional note. The decision does not change. */
    public function labelVerification(string $verificationId, string $label, ?string $note = null): array
    {
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/label', self::given(['label' => $label, 'note' => $note]));
    }

    /** A verification's audit trail, oldest first, including every time an image was viewed. */
    public function verificationAudit(string $verificationId): array
    {
        return $this->send('GET', self::idPath('/v1/verifications', $verificationId) . '/audit', null);
    }

    /** Which images are still stored for a verification (document_front, document_back, selfie), and when they will be deleted. */
    public function verificationImages(string $verificationId): array
    {
        return $this->send('GET', self::idPath('/v1/verifications', $verificationId) . '/images', null);
    }

    /** A stored image ($kind: document_front, document_back or selfie), as the bytes of a JPEG (or PNG) image. Every download is written to the audit trail. */
    public function verificationImage(string $verificationId, string $kind): string
    {
        self::required($kind, 'kind');
        return $this->sendRaw(self::idPath('/v1/verifications', $verificationId) . '/images/' . rawurlencode($kind), 'image/jpeg, image/png');
    }

    /** A verification's check record: a PDF for your files, as its bytes. Every download is written to the audit trail. Once the personal data was erased it answers 410. */
    public function verificationRecord(string $verificationId): string
    {
        return $this->sendRaw(self::idPath('/v1/verifications', $verificationId) . '/record', 'application/pdf');
    }

    /** A customer's check record: a PDF for your files, as its bytes. Every download is written to the audit trail. */
    public function customerRecord(string $customerId): string
    {
        return $this->sendRaw(self::idPath('/v1/customers', $customerId) . '/record', 'application/pdf');
    }

    /** A workflow run's check record: a PDF for your files, as its bytes. */
    public function workflowRunRecord(string $workflowId, string $runId): string
    {
        return $this->sendRaw(self::idPath(self::idPath('/v1/workflows', $workflowId) . '/runs', $runId) . '/record', 'application/pdf');
    }

    /** A bank link's check record: a PDF for your files, as its bytes. */
    public function bankLinkRecord(string $linkId): string
    {
        return $this->sendRaw(self::idPath('/v1/bank/links', $linkId) . '/record', 'application/pdf');
    }

    /** A transaction's check record: a PDF for your files, as its bytes. */
    public function transactionRecord(string $transactionId): string
    {
        return $this->sendRaw(self::idPath('/v1/transactions', $transactionId) . '/record', 'application/pdf');
    }

    /**
     * Check an approved person again later with a live selfie: the answer is a new verification with its url. Options: reason, return_url.
     * Works where it is offered, for a person who agreed to it.
     */
    public function recheckVerification(string $verificationId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/recheck', self::given($options));
    }

    /**
     * Find a person's past verifications, in your own account. Turn on face_search in your ID Verification settings first; only people who
     * agreed to it are searched. Give $image (the bytes of a JPEG, PNG or WebP with one clear face), $document (a photo of the back of an ID card
     * or of a passport's photo page) or both, or $verificationId alone; and $reason, which your audit log keeps. $network also looks at the
     * companies in the fraud network that share their verifications, once network_search is on. A match is a lead for a person to check, never a decision.
     */
    public function findVerificationsByFace(string $reason, ?string $image = null, ?string $verificationId = null, ?string $document = null, bool $network = false): array
    {
        if (trim($reason) === '') {
            throw new \InvalidArgumentException('Signet: reason is required');
        }
        $photos = array_map('base64_encode', array_filter(['image' => $image ?? '', 'document' => $document ?? ''], static fn ($p) => $p !== ''));
        if (($photos === []) xor ($verificationId ?? '') !== '') {
            throw new \InvalidArgumentException('Signet: give an image, a document or both, or a verification id alone');
        }
        return $this->send('POST', '/v1/verifications/face-searches', ($photos ?: ['verification_id' => $verificationId]) + ['reason' => $reason] + ($network ? ['network' => true] : []));
    }

    /**
     * Send ID pictures your own app took, instead of opening the verification's url. $pictures: front, back and selfie (the bytes of a JPEG, PNG
     * or WebP), together or one at a time. Ask the person in your app first and give the option consent => true; also document_type and keep. The
     * answer says what is wrong with each picture and what is still needed, and has the verification. They are marked as not captured live, and
     * a sent selfie ends in review at best.
     */
    public function sendVerificationPictures(string $verificationId, array $pictures, array $options = []): array
    {
        $sent = array_filter(array_intersect_key($pictures, ['front' => 1, 'back' => 1, 'selfie' => 1]), static fn($bytes) => ($bytes ?? '') !== '');
        if ($sent === [] && empty($options['keep'])) {
            throw new \InvalidArgumentException('Signet: give front, back or selfie');
        }
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/pictures', array_map('base64_encode', $sent) + self::given($options));
    }

    /** Ask the person again for some steps of a decided verification ($steps: 'document', 'selfie' or both). The answer is a new verification with its url. */
    public function retryVerification(string $verificationId, array $steps): array
    {
        if ($steps === []) {
            throw new \InvalidArgumentException('Signet: steps must be a non-empty list');
        }
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/retry', ['steps' => array_values($steps)]);
    }

    /** Test keys: complete a test verification with a scenario (such as 'approved' or 'review_watchlist'), without opening its page. Without one, the scenario it was made with (or the default). */
    public function simulateVerification(string $verificationId, ?string $scenario = null): array
    {
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/simulate', trim($scenario ?? '') === '' ? [] : ['scenario' => $scenario]);
    }

    // Photo Proof: lists, pictures and the sandbox.

    /** Photo proofs, newest first: live ones with a live key, test ones with a test key. Filters: status, verdict, reference, customer, limit, starting_after. */
    public function photoProofs(array $filters = []): array
    {
        return $this->send('GET', '/v1/photo-proofs' . self::query($filters), null);
    }

    /** One picture of a proof ($n from 1), as the bytes of a JPEG (or PNG) image. Every download is written to the proof's audit trail. */
    public function photoProofShot(string $proofId, int $n): string
    {
        return $this->sendRaw(self::idPath('/v1/photo-proofs', $proofId) . '/shots/' . $n, 'image/jpeg, image/png');
    }

    /** A photo proof's audit trail, oldest first, including every time a picture was viewed. */
    public function photoProofAudit(string $proofId): array
    {
        return $this->send('GET', self::idPath('/v1/photo-proofs', $proofId) . '/audit', null);
    }

    /** Test keys: complete a test photo proof with a scenario (see scenarios('photo_proof')). Without one, the scenario it was made with (or the default). */
    public function simulatePhotoProof(string $proofId, ?string $scenario = null): array
    {
        return $this->send('POST', self::idPath('/v1/photo-proofs', $proofId) . '/simulate', trim($scenario ?? '') === '' ? [] : ['scenario' => $scenario]);
    }

    // Reports.

    /** The reports you can pull, the tables in each, and the values their filters take on your account. */
    public function reports(): array
    {
        return $this->send('GET', '/v1/reports', null);
    }

    /** The weekly summary: last full week (Monday to Sunday, UTC) against the week before. */
    public function weeklyReport(): array
    {
        return $this->send('GET', '/v1/reports/weekly', null);
    }

    /**
     * One report (summary, risk, devices, network, accounts, review, quality, verification, age, capture, workflows or usage) with its numbers, insights
     * and tables. Filters: range ('24h', '7d', '30d', '90d') or from and to, compare, granularity, tz_offset, event_type, profile, decision,
     * country (workflow_id and link instead for the workflows report); table (that table only).
     */
    public function report(string $report, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/reports', $report) . self::query($filters), null);
    }

    /** One table of a report as CSV text, for spreadsheets (Growth and Scale). Same filters as report. */
    public function reportCsv(string $report, string $table, array $filters = []): string
    {
        return $this->sendRaw(self::idPath('/v1/reports', $report) . self::query(['table' => $table, 'format' => 'csv'] + $filters), 'text/csv');
    }

    // Webhooks.

    /** Your webhook endpoints. Filters: limit, starting_after. */
    public function webhookEndpoints(array $filters = []): array
    {
        return $this->send('GET', '/v1/webhooks' . self::query($filters), null);
    }

    /** Add a webhook endpoint (a public https URL). Options: events, enabled, mode ('live', 'test' or 'both'). The answer has signing_secret, here only. */
    public function createWebhookEndpoint(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('POST', '/v1/webhooks', ['url' => $url] + self::given($options));
    }

    /** One webhook endpoint. */
    public function webhookEndpoint(string $endpointId): array
    {
        return $this->send('GET', self::idPath('/v1/webhooks', $endpointId), null);
    }

    /** Change a webhook endpoint: any of url, events, enabled, mode. What is left out stays as it is. */
    public function updateWebhookEndpoint(string $endpointId, array $fields): array
    {
        return $this->send('PUT', self::idPath('/v1/webhooks', $endpointId), self::given($fields));
    }

    /** Remove a webhook endpoint. Deliveries still waiting for it are not sent. */
    public function deleteWebhookEndpoint(string $endpointId): array
    {
        return $this->send('DELETE', self::idPath('/v1/webhooks', $endpointId), null);
    }

    /** An endpoint's deliveries of the last 30 days, newest first. Filters: limit, starting_after. */
    public function webhookDeliveries(string $endpointId, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/webhooks', $endpointId) . '/deliveries' . self::query($filters), null);
    }

    /** Send a delivery again now, once, with a new timestamp and signature. */
    public function retryWebhookDelivery(string $endpointId, string $deliveryId): array
    {
        return $this->send('POST', self::idPath(self::idPath('/v1/webhooks', $endpointId) . '/deliveries', $deliveryId) . '/retry', []);
    }

    /**
     * A new signing secret for an endpoint, in the answer only; for 24 hours deliveries are signed with both. Options: previous_expires ('now'
     * ends the previous secret at once, without a new one).
     */
    public function replaceWebhookEndpointSecret(string $endpointId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/webhooks', $endpointId) . '/secret', self::given($options));
    }

    /** Send a signed sample event to one endpoint, marked test. */
    public function testWebhookEndpoint(string $endpointId): array
    {
        return $this->send('POST', self::idPath('/v1/webhooks', $endpointId) . '/test', []);
    }

    // Trusted Devices.

    /** Trusted Devices: trust the browser of a session for an account, after the person has proved who they are on it. */
    public function trustDevice(string $userId, string $sessionId, ?string $label = null): array
    {
        self::required($sessionId, 'session id');
        return $this->send('POST', self::userPath($userId, 'devices'), self::given(['session_id' => $sessionId, 'label' => $label]));
    }

    /** Trusted Devices: is the browser of this session one the account trusts? Read trusted and next_step ('allow', 'step_up', 'enroll'). */
    public function checkTrustedDevice(string $userId, string $sessionId): array
    {
        self::required($sessionId, 'session id');
        return $this->send('POST', self::userPath($userId, 'devices') . '/check', ['session_id' => $sessionId]);
    }

    /** Trusted Devices: the devices an account trusts, and the ones it revoked. */
    public function trustedDevices(string $userId): array
    {
        return $this->send('GET', self::userPath($userId, 'devices'), null);
    }

    /** Trusted Devices: revoke one device. */
    public function removeTrustedDevice(string $userId, string $deviceId): array
    {
        return $this->send('DELETE', self::idPath(self::userPath($userId, 'devices'), $deviceId), null);
    }

    /** Trusted Devices: revoke every device of the account (after a password reset or a suspected takeover). */
    public function removeAllTrustedDevices(string $userId): array
    {
        return $this->send('DELETE', self::userPath($userId, 'devices'), null);
    }

    /**
     * Caller Check: someone on the phone says they are a customer of yours, $userId (your own id of that customer). Options: topic (what the
     * call is about: sign_in, contact_details, payment_details or order), page_url (a page of your own site to ask on). Send the answer's url
     * to your customer the way you always reach them, never to an address or number the caller gives you.
     */
    public function createCallerCheck(string $userId, array $options = []): array
    {
        self::required($userId, 'user id');
        return $this->send('POST', '/v1/caller-checks', ['user_id' => $userId] + self::given($options));
    }

    /** Caller checks, newest first. Filters: user_id, limit, starting_after. */
    public function callerChecks(array $filters = []): array
    {
        return $this->send('GET', '/v1/caller-checks' . self::query($filters), null);
    }

    /** A caller check. Go by the last answer until expires_at: your customer may say after all that they did not call. */
    public function callerCheck(string $callerCheckId): array
    {
        return $this->send('GET', self::idPath('/v1/caller-checks', $callerCheckId), null);
    }

    /** The number the caller read to you. status is confirmed when it is the one on your customer's screen. Never tell the caller the number. */
    public function confirmCallerCheck(string $callerCheckId, string $code): array
    {
        return $this->send('POST', self::idPath('/v1/caller-checks', $callerCheckId) . '/confirm', ['code' => $code]);
    }

    /** The cookie a browser with a key of its own renews by itself: its name, how long it lasts, and the attributes it is set with, always the same. */
    private const LOCK_COOKIE = '__Host-signet-lock';
    private const LOCK_SECONDS = 600;
    private const LOCK_ATTRIBUTES = 'Path=/; Secure; HttpOnly; SameSite=Lax';

    /**
     * Tie a sign-in of yours to the browser it was made in, so that its cookie is no use in another. $sessionId is that of the
     * page the person signed in on. Keep the answer's id in your own session, and send sessionLockHeaders($answer, $path) with your answer to
     * the sign-in. The error key_not_registered means that this browser holds no key: go on without a lock.
     */
    public function lockSession(string $userId, string $sessionId): array
    {
        self::required($sessionId, 'session id');
        return $this->send('POST', self::userPath($userId, 'session-locks'), ['session_id' => $sessionId]);
    }

    /** A user's locks, most recently used first. */
    public function sessionLocks(string $userId): array
    {
        return $this->send('GET', self::userPath($userId, 'session-locks'), null);
    }

    /** Where offered: a nonce for the page, which signs it with Signet.prove(nonce). Good once, for five minutes. */
    public function sessionLockNonce(string $userId, string $sessionLockId): array
    {
        return $this->send('POST', self::idPath(self::userPath($userId, 'session-locks'), $sessionLockId) . '/nonces', []);
    }

    /**
     * Is this request from the browser the sign-in was tied to? $proof is what Signet.prove(nonce) gave the page. Go on only
     * when verified is true, and refuse the request when this throws; reason says what was wrong.
     */
    public function verifySessionProof(string $userId, string $sessionLockId, ?string $proof): array
    {
        return $this->send('POST', self::idPath(self::userPath($userId, 'session-locks'), $sessionLockId) . '/check', ['proof' => $proof]);
    }

    /** End one lock. Call it when the person signs out. */
    public function removeSessionLock(string $userId, string $sessionLockId): array
    {
        return $this->send('DELETE', self::idPath(self::userPath($userId, 'session-locks'), $sessionLockId), null);
    }

    /** End every lock of a user. */
    public function removeAllSessionLocks(string $userId): array
    {
        return $this->send('DELETE', self::userPath($userId, 'session-locks'), null);
    }

    /**
     * The header that asks a browser with Device Bound Session Credentials to make a key of its own for this sign-in, as
     * [name => value]. $lock is what lockSession answered; $path is where your site answers with sessionLockRoute. Other browsers ignore it.
     */
    public function sessionLockHeaders(array $lock, string $path): array
    {
        self::required((string)($lock['nonce'] ?? ''), 'lock (what lockSession answered)');
        if (!preg_match('~^/[!#-\[\]-\~]*$~D', $path)) {
            throw new \InvalidArgumentException('Signet: path is required (the address of your route, such as /session-lock)');
        }
        return ['Secure-Session-Registration' => '(ES256 RS256);path="' . $path . '";challenge="' . $lock['nonce'] . '"'];
    }

    /**
     * The answer to the POST a browser sends by itself to the path of sessionLockHeaders, first to register its key and then
     * every few minutes to renew its cookie. $userId and $sessionLockId come from your own session; the request is read from $_SERVER. Send
     * status, headers and body as they are. When verified is true the browser has its key: note it in your session, and from then on take no
     * other request of that session without checkSessionLockCookie. When Signet can't be reached it answers 503 after a few seconds, which
     * the browser takes as "later".
     *
     * @return array{status:int,headers:array<string,string>,body:string,verified:bool}
     */
    public function sessionLockRoute(?string $userId, ?string $sessionLockId): array
    {
        $header = static fn(string $name): string => is_string($_SERVER[$name] ?? null) ? $_SERVER[$name] : '';
        [$proof, $asked] = [$header('HTTP_SECURE_SESSION_RESPONSE'), str_replace('"', '', $header('HTTP_SEC_SECURE_SESSION_ID'))];
        $answer = static fn(int $status, array $headers = [], array $body = []): array => ['status' => $status,
            'headers' => ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'] + $headers, 'body' => json_encode((object)$body, JSON_UNESCAPED_SLASHES), 'verified' => $status === 200];
        if ((string)$userId === '' || (string)$sessionLockId === '' || ($asked !== '' && $asked !== $sessionLockId)) {
            return $answer(401);   // not signed in any more, or signed in again
        }
        if ($proof === '' && $asked === '') {
            return $answer(400);
        }
        $quick = $this->quick();
        try {
            if ($proof !== '') {
                $check = $quick->verifySessionProof($userId, $sessionLockId, $proof);
                if ($check['verified'] && $check['binding'] === 'hardware_key') {
                    return $answer(200, ['Set-Cookie' => self::LOCK_COOKIE . '=' . $this->lockValue($sessionLockId) . '; ' . self::LOCK_ATTRIBUTES . '; Max-Age=' . self::LOCK_SECONDS],
                        ['session_identifier' => $sessionLockId, 'scope' => ['include_site' => false], 'credentials' => [['type' => 'cookie', 'name' => self::LOCK_COOKIE, 'attributes' => self::LOCK_ATTRIBUTES]]]);
                }
                if ($check['reason'] === 'lock_ended') {
                    return $answer(401);
                }
                if ($asked === '' || strpos($check['reason'], 'nonce_') !== 0) {
                    return $answer(400);
                }
            }
            return $answer(403, ['Secure-Session-Challenge' => '"' . $quick->sessionLockNonce($userId, $sessionLockId)['nonce'] . '";id="' . $sessionLockId . '"']);
        } catch (SignetException $e) {
            if ($e->status === 404) {
                return $answer(401);
            }
            error_log("Signet: a browser's session key could not be checked (" . $e->errorCode . '): ' . $e->getMessage());
            return $answer(503);
        }
    }

    /**
     * Does this request carry the cookie that only the browser of this lock can renew? It is read from $_COOKIE, and nothing is
     * asked of Signet. False: the person signs in again. The cookie lasts ten minutes, so a copy of it does too.
     */
    public function checkSessionLockCookie(?string $sessionLockId): bool
    {
        $sent = $_COOKIE[self::LOCK_COOKIE] ?? null;
        if ((string)$sessionLockId === '' || !is_string($sent) || !preg_match('/^(\d{10})\.([\w-]+)\.[0-9a-f]{64}$/D', $sent, $m) || (int)$m[1] + 60 < time()) {
            return false;
        }
        return hash_equals($this->lockValue($sessionLockId, $m[1], $m[2]), $sent);
    }

    /** The cookie's value: when it ends, a random part so that no two are the same, and their HMAC with your secret key. */
    private function lockValue(string $sessionLockId, ?string $expires = null, ?string $salt = null): string
    {
        [$expires, $salt] = [$expires ?? (string)(time() + self::LOCK_SECONDS), $salt ?? bin2hex(random_bytes(6))];
        return $expires . '.' . $salt . '.' . hash_hmac('sha256', "signet-session-cookie:v1\n$sessionLockId\n$expires\n$salt", $this->secretKey);
    }

    // Where offered.

    /** Where offered: what is kept for an account: its factors and its last checks. */
    public function imprint(string $userId): array
    {
        return $this->send('GET', self::userPath($userId, 'imprint'), null);
    }

    /**
     * Where offered: enroll what can be read without asking the customer, right after they proved who they are.
     * Options: session_id, verification_id, bank_link_id, email, phone, factors, under_18.
     */
    public function enrollImprint(string $userId, array $options): array
    {
        return $this->send('POST', self::userPath($userId, 'imprint') . '/enroll', self::given($options));
    }

    /**
     * Where offered: is this the same person as before? Options: level (1 to 3), session_id, factors, email, phone, bank_link_id,
     * capture, return_url, reason, scenario (test keys). When status is pending, send the customer to url and read imprintCheck later.
     */
    public function checkImprint(string $userId, array $options = []): array
    {
        return $this->send('POST', self::userPath($userId, 'imprint') . '/check', self::given($options));
    }

    /** Where offered: one check, with what each factor said. */
    public function imprintCheck(string $userId, string $checkId): array
    {
        return $this->send('GET', self::idPath(self::userPath($userId, 'imprint') . '/checks', $checkId), null);
    }

    /** Where offered: delete one factor. The rest stays. */
    public function removeImprintFactor(string $userId, string $factor): array
    {
        return $this->send('DELETE', self::idPath(self::userPath($userId, 'imprint') . '/factors', $factor), null);
    }

    /** Where offered: delete what is kept for an account and every check of it. */
    public function deleteImprint(string $userId): array
    {
        return $this->send('DELETE', self::userPath($userId, 'imprint'), null);
    }

    /** '/v1/users/{userId}/' . $what, with the account id required. */
    private static function userPath(string $userId, string $what): string
    {
        if ($userId === '') {
            throw new \InvalidArgumentException('Signet: user id is required');
        }
        return '/v1/users/' . rawurlencode($userId) . '/' . $what;
    }

    // Workflows: read and run. Build them in the dashboard.

    /** Your workflows, newest change first, with their last 30 days. */
    public function workflows(): array
    {
        return $this->send('GET', '/v1/workflows', null);
    }

    /** A workflow, with the draft being edited. */
    public function workflow(string $workflowId): array
    {
        return $this->send('GET', self::workflowPath($workflowId), null);
    }

    /** A workflow's runs, newest first: live ones with a live key, test ones with a test key. Filters: reference, user_id, status, decision, link, limit, starting_after. */
    public function workflowRuns(string $workflowId, array $filters = []): array
    {
        return $this->send('GET', self::workflowPath($workflowId) . '/runs' . self::query($filters), null);
    }

    /** One run of a workflow: status, decision, risk_score, reason_codes, steps and inputs. */
    public function workflowRun(string $workflowId, string $runId): array
    {
        return $this->send('GET', self::idPath(self::workflowPath($workflowId) . '/runs', $runId), null);
    }

    /**
     * Ask the customer to complete the $verifyWorkflow workflow, bound to this device session and user (the proof is only good for them).
     * $customer: ['email' => ..., 'phone' => ..., 'name' => ...] as your records have them, not as this request says. A code is then mailed
     * to that address, and an ID has to be in that name; without them anybody passes with an address or an ID of their own.
     * Answer the request with the result's toProblem(): see StepUp.
     */
    public function stepUp(string $sessionId, ?string $userId = null, array $customer = []): StepUp
    {
        self::required($sessionId, 'session id');
        $run = $this->startWorkflow($this->verifyWorkflow(), ['session_id' => $sessionId, 'user_id' => $userId, 'email' => $customer['email'] ?? null,
            'phone' => $customer['phone'] ?? null, 'name' => $customer['name'] ?? null, 'reference' => 'step_up']);
        return new StepUp((string)$run['client_token'], (string)$run['url']);
    }

    /**
     * True when $proof (the X-Signet-Verification header) is a verification of $verifyWorkflow that this device session completed and
     * passed in the last 10 minutes, and that this server has not accepted before. $userId: whom you gave stepUp; the proof of another
     * user is then none. Otherwise answer with a new stepUp.
     */
    public function checkStepUp(?string $proof, ?string $sessionId, ?string $userId = null): bool
    {
        if ($sessionId === null || $sessionId === '' || $proof === null || preg_match('/^ws_[A-Za-z0-9]{8,64}$/D', $proof) !== 1) {
            return false;
        }
        $workflow = $this->verifyWorkflow();
        try {
            $run = $this->workflowRun($workflow, $proof);
        } catch (SignetException $e) {
            if ($e->status === 400 || $e->status === 404) {
                return false;
            }
            throw $e;
        }
        if (($run['workflow_id'] ?? null) !== $workflow || ($run['status'] ?? null) !== 'completed' || ($run['decision'] ?? null) !== 'allow'
            || ($run['device_session_id'] ?? null) !== $sessionId || !is_string($run['completed_at'] ?? null)) {
            return false;
        }
        if ($userId !== null && $userId !== '') {
            preg_match('/^.{0,128}/us', trim((string)json_decode(self::json($userId))), $kept);   // as the API keeps it
            if (($run['user_id'] ?? '') !== $kept[0]) {
                return false;
            }
        }
        try {
            $at = (float)(new \DateTimeImmutable($run['completed_at'], new \DateTimeZone('UTC')))->format('U.u');
        } catch (\Exception $e) {
            return false;
        }
        $now = microtime(true);
        if ($now - $at > self::PROOF_LIFE) {
            return false;
        }
        return self::firstUse($proof, $at + self::PROOF_LIFE, $now);
    }

    /**
     * PHP forgets everything when a request ends: the workers of a server remember an accepted proof together with APCu, or without it
     * as an empty file in the temp folder, which only the first to take the proof can make.
     */
    private static function firstUse(string $proof, float $until, float $now): bool
    {
        if (function_exists('apcu_add') && function_exists('apcu_enabled') && apcu_enabled()) {
            return apcu_add('signet.step_up.' . $proof, 1, max(1, (int)ceil($until - $now)));
        }
        $files = sys_get_temp_dir() . '/signet-step-up-';
        foreach (glob($files . '*') ?: [] as $old) {
            if ((int)@filemtime($old) < $now - self::PROOF_LIFE) {
                @unlink($old);
            }
        }
        $mine = $files . hash('sha256', $proof);
        $made = @fopen($mine, 'x');
        if ($made === false) {
            if (@file_exists($mine)) {
                return false;
            }
            error_log('Signet: APCu is off and ' . sys_get_temp_dir() . ' cannot be written, so a verification is accepted again until its 10 minutes are over');
            return true;
        }
        fclose($made);
        return true;
    }

    private function verifyWorkflow(): string
    {
        if ($this->verifyWorkflow === null || trim($this->verifyWorkflow) === '') {
            throw new \InvalidArgumentException('Signet: set $verifyWorkflow to the workflow (wf_...) customers complete to verify');
        }
        return $this->verifyWorkflow;
    }

    /** Cancel a run of a workflow that the customer has not finished. The link stops working. */
    public function cancelWorkflowRun(string $workflowId, string $runId): array
    {
        return $this->send('POST', self::idPath(self::workflowPath($workflowId) . '/runs', $runId) . '/cancel', []);
    }

    /**
     * Tell a run that waits at the "Wait for your server" step that something happened. $event: the name in the step's settings, such as
     * payment_received. $decision: allow (when left out) or deny, which fails the step.
     */
    public function sendWorkflowEvent(string $workflowId, string $runId, string $event, ?string $decision = null): array
    {
        self::required($event, 'event');
        return $this->send('POST', self::idPath(self::workflowPath($workflowId) . '/runs', $runId) . '/events', self::given(['event' => $event, 'decision' => $decision]));
    }

    // Where offered.

    /** Where offered: payments, newest first: live ones with a live key, test ones with a test key. Filters: status, reference, user_id, run_id, limit, starting_after. */
    public function bankPayments(array $filters = []): array
    {
        return $this->send('GET', '/v1/bank-payments' . self::query($filters), null);
    }

    /** Where offered: one payment, with the payer's name as your bank reports it. */
    public function bankPayment(string $paymentId): array
    {
        return $this->send('GET', self::idPath('/v1/bank-payments', $paymentId), null);
    }

    /** Where offered: confirm a payment by hand, when you saw the money in your account. $reason: a few words, kept with the payment. Options: amount (when something else arrived). */
    public function confirmBankPayment(string $paymentId, string $reason, array $options = []): array
    {
        self::reason($reason);
        return $this->send('POST', self::idPath('/v1/bank-payments', $paymentId) . '/confirm', ['reason' => $reason] + self::given($options));
    }

    /** Where offered: cancel an open payment. Money that arrives anyway is reported as late; send it back from your bank. */
    public function cancelBankPayment(string $paymentId): array
    {
        return $this->send('POST', self::idPath('/v1/bank-payments', $paymentId) . '/cancel', []);
    }

    /** Where offered: decide a payment that needs a person. $status is 'received' or 'canceled'; $reason: a few words, kept with the payment. Options: amount. */
    public function resolveBankPayment(string $paymentId, string $status, string $reason, array $options = []): array
    {
        if (!in_array($status, ['received', 'canceled'], true)) {
            throw new \InvalidArgumentException("Signet: status must be 'received' or 'canceled'");
        }
        self::reason($reason);
        return $this->send('POST', self::idPath('/v1/bank-payments', $paymentId) . '/resolve', ['status' => $status, 'reason' => $reason] + self::given($options));
    }

    /** Where offered: money your bank reported that settled no payment. Filters: state, limit. */
    public function bankCredits(array $filters = []): array
    {
        return $this->send('GET', '/v1/bank-payments/credits' . self::query($filters), null);
    }

    /** Where offered: say which payment an incoming transaction is for. $reason: a few words, kept with the payment. Options: payment_id (left out, the transaction is set aside). */
    public function assignBankCredit(string $creditId, string $reason, array $options = []): array
    {
        self::reason($reason);
        return $this->send('POST', self::idPath('/v1/bank-payments/credits', $creditId) . '/assign', ['reason' => $reason] + self::given($options));
    }

    /** Where offered: your receiving account (last four digits only), its settings and the bank connection's state. */
    public function bankReceivingAccount(): array
    {
        return $this->send('GET', '/v1/bank-payments/account', null);
    }

    /**
     * Where offered: change how payments are taken. Settings: memo_prefix, dedicated, distinct_amounts, real_time_only, review_name_mismatch,
     * screen_payers, max_amount, other_way_url. The account itself is changed in the dashboard.
     */
    public function setBankReceivingAccount(array $settings): array
    {
        return $this->send('PUT', '/v1/bank-payments/account', self::given($settings));
    }

    /** Where offered: ask the connected bank now, to see that the connection works. */
    public function testBankReceivingAccount(): array
    {
        return $this->send('POST', '/v1/bank-payments/account/test', []);
    }

    /** Where offered: disconnect your bank (revoke its access at the bank too). Payments are then confirmed by hand. */
    public function removeBankConnector(): array
    {
        return $this->send('DELETE', '/v1/bank-payments/account/connector', null);
    }

    /** Plan, usage and quota for this key. */
    public function account(): array
    {
        return $this->send('GET', '/v1/account', null);
    }

    /**
     * One call, tried again ($maxRetries times, 2 by default) when that is safe: no answer, a 5xx, a 429 that says when to come back
     * (Retry-After, up to 30 seconds), or the 409 idempotency_in_progress of a first try still running. Never another 4xx. Every POST
     * carries an Idempotency-Key, the same on each try, so a create that reached the server is not made twice.
     */
    private function send(string $method, string $path, ?array $body): array
    {
        return $this->call($method, $path, $body, null);
    }

    /** A call whose answer is not JSON (a picture, a CSV file, a PDF): the bytes of the answer, as they came. Errors are the same as for any call. */
    private function sendRaw(string $path, string $accept, string $method = 'GET', ?array $body = null): string
    {
        return $this->call($method, $path, $body, $accept);
    }

    /** @return array|string the decoded JSON answer, or the answer's bytes when $accept names another type */
    private function call(string $method, string $path, ?array $body, ?string $accept)
    {
        // Such an id turns the delete of one item into the delete of all.
        if (preg_match('#/\.{0,2}(/|$)#D', explode('?', $path)[0]) === 1) {
            throw new \InvalidArgumentException('Signet: an id in the path is empty, "." or ".."');
        }
        $key = $method === 'POST' ? ($this->idempotencyKey ?? self::newKey()) : null;
        $until = microtime(true) + $this->all;
        // A scan is read page by page.
        $most = $path === '/v1/bank/statements' ? max($this->timeout, 60.0) : $this->timeout;
        for ($attempt = 0; ; $attempt++) {
            try {
                return $this->once($method, $path, $body, $key, $accept, min($most, max(0.05, $until - microtime(true))));
            } catch (SignetException $e) {
                $wait = $attempt < $this->maxRetries ? self::retryWait($e, $attempt, $this->retryDelay) : null;
                if ($wait === null || microtime(true) + $wait >= $until) {
                    throw $e;
                }
                usleep((int)round($wait * 1000000));
            }
        }
    }

    /** How long to wait before trying a failed call again, in seconds, or null when it must not be tried again. */
    private static function retryWait(SignetException $e, int $attempt, float $delay): ?float
    {
        $backoff = $delay * (2 ** $attempt) * (0.5 + mt_rand() / mt_getrandmax() / 2);
        if ($e->status === 0 || $e->status >= 500) {
            return $backoff;
        }
        if ($e->status === 409 && $e->errorCode === 'idempotency_in_progress') {
            return max($backoff, 2 * $delay);
        }
        if ($e->status === 429 && $e->retryAfter !== null && $e->retryAfter <= 30) {
            return max($backoff, (float)$e->retryAfter);
        }
        return null;
    }

    /** A random key in the form of a UUID. */
    private static function newKey(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    /** @return array|string */
    private function once(string $method, string $path, ?array $body, ?string $key, ?string $accept, float $timeout)
    {
        $headers = [
            'Authorization: Bearer ' . $this->secretKey,
            'Content-Type: application/json',
            'Accept: ' . ($accept ?? 'application/json'),
            'User-Agent: signet-php/' . self::VERSION,
        ];
        if ($key !== null) {
            $headers[] = 'Idempotency-Key: ' . $key;
        }
        // The answer says it back: how a kept connection's answer is told apart.
        $requestId = $this->kept !== null && !$this->transport ? 'req_' . bin2hex(random_bytes(16)) : null;
        if ($requestId !== null) {
            $headers[] = 'X-Request-Id: ' . $requestId;
        }
        // An empty body, and an empty value of a field that holds an object, has to be {}, not [].
        $payload = $body === null ? null : self::json($body === [] ? new \stdClass() : self::objects($body));
        $answer = $this->transport
            ? ($this->transport)($method, $this->baseUrl . $path, $headers, $payload)
            : $this->http($method, $this->baseUrl . $path, $headers, $payload, $timeout);
        [$status, $text] = $answer;
        $answered = isset($answer[2]) && is_array($answer[2]) ? array_change_key_case($answer[2], CASE_LOWER) : [];
        // Without this call's id nothing says the next answer on the connection is the next call's: such a one is not kept. A reused
        // connection may still hold an earlier answer; on a new one another id is a proxy's rewriting, and the answer is taken.
        if ($requestId !== null && !in_array($requestId, array_map('trim', explode(',', $answered['x-request-id'] ?? '')), true)) {
            if (isset($answered['x-request-id']) && !empty($answer[3])) {
                $this->refuse('request');
            }
            $this->forget();
        }
        if ($accept !== null && $status >= 200 && $status < 300) {
            return (string)$text;
        }
        $json = $text === '' ? [] : json_decode($text, true);
        if ($requestId !== null && self::otherSession($json, $path, $body)) {
            $this->refuse('session');
        }
        if ($status < 200 || $status >= 300) {
            $code = is_array($json) && isset($json['error']) ? (string)$json['error'] : 'http_' . $status;
            $msg = is_array($json) && isset($json['message']) ? (string)$json['message'] : $text;
            $requestId = is_array($json) && isset($json['request_id']) ? (string)$json['request_id'] : ($answered['x-request-id'] ?? null);
            $param = is_array($json) && isset($json['param']) ? (string)$json['param'] : null;
            $error = new SignetException($status, $code, $msg, $requestId, $param);
            $after = trim((string)($answered['retry-after'] ?? ''));
            $error->retryAfter = ctype_digit($after) ? (int)$after : null;
            throw $error;
        }
        return is_array($json) ? $json : [];
    }

    /** An answer that is not the one to this call: its connection is dropped, and the answer is never returned. */
    private function refuse(string $other): void
    {
        $this->forget();
        throw new SignetException(0, 'network_error', "Signet: the answer was for another $other");
    }

    /**
     * True when the answer names a session, and not the one the call is about: the one in its path, or the one feedback names. A test key
     * answers it in lower case.
     * @param mixed $json
     */
    private static function otherSession($json, string $path, ?array $body): bool
    {
        if (strncmp($path, '/v1/sessions/', 13) === 0) {
            $asked = rawurldecode(explode('/', explode('?', $path)[0])[3]);
        } else {
            $asked = $path === '/v1/feedback' ? ($body['session_id'] ?? null) : null;
        }
        $named = is_array($json) ? ($json['session_id'] ?? null) : null;
        return $asked !== null && is_string($named) && strcasecmp(trim($named), trim((string)$asked)) !== 0;
    }

    /** The fields whose value is a JSON object: an empty PHP array there is sent as {}. */
    private const OBJECT_FIELDS = ['metadata', 'expected', 'fixed', 'address', 'emphasis', 'credential', 'response', 'clientExtensionResults',
        'counterparty', 'instrument', 'settings', 'options', 'definition', 'look', 'thresholds', 'weights', 'custom_factors'];

    /** $body with an empty array under an object field turned into {}, at any depth. */
    private static function objects(array $body): array
    {
        foreach ($body as $k => $v) {
            if (is_array($v)) {
                $body[$k] = ($v === [] && is_string($k) && in_array($k, self::OBJECT_FIELDS, true)) ? new \stdClass() : self::objects($v);
            }
        }
        return $body;
    }

    /**
     * $value as JSON. A visitor writes the User-Agent and what is in a form, and may put bytes there that are not UTF-8, or a zero byte,
     * which is no text the API takes: they are replaced.
     */
    private static function json($value): string
    {
        $json = json_encode($value, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        return strpos($json, '\u0000') === false ? $json
            : (string)preg_replace_callback('/\\\\(?:u0000|.)/s', static fn(array $m): string => $m[0] === '\u0000' ? '\ufffd' : $m[0], $json);
    }

    /** curl_close does nothing from PHP 8.0 and is deprecated from 8.5; PHP 7.4 still needs it. */
    private static function closeCurl($ch): void
    {
        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }
    }

    /**
     * Where cURL keeps the open connection between calls: a share, not a handle, so each call still has a handle of its own and nothing
     * of one call is left for the next. A new one, with no connection, after KEPT_SECONDS idle or in a forked process.
     * @return \CurlShareHandle|resource
     */
    private function share()
    {
        $idle = $this->kept->since !== 0 && hrtime(true) - $this->kept->since > self::KEPT_SECONDS * 1000000000;
        if ($this->kept->share === null || $this->kept->pid !== getmypid() || $idle) {
            $this->forget();
            $this->kept->share = curl_share_init();
            $this->kept->pid = getmypid();
            curl_share_setopt($this->kept->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
        }
        return $this->kept->share;
    }

    /** Lets go of the share, which closes its connection. */
    private function forget(): void
    {
        $this->kept->share = null;
        $this->kept->since = 0;
    }

    /** @return array{0:int,1:string,2:array<string,string>} */
    private function http(string $method, string $url, array $headers, ?string $body, float $timeout): array
    {
        $received = [];
        if (function_exists('curl_init')) {
            // PUT, PATCH and DELETE carry no Idempotency-Key, and cURL itself repeats a request whose kept connection turns out to be
            // closed: they go on a connection of their own.
            $keeps = $this->kept !== null && ($method === 'GET' || $method === 'POST');
            $share = $keeps ? $this->share() : null;
            $again = $keeps && $this->kept->since !== 0;   // a connection may be waiting
            while (true) {
                $old = false;   // the answer is HTTP/1: HTTP/2 says itself where an answer ends
                $ch = curl_init($url);
                curl_setopt_array($ch, [
                    CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_TIMEOUT_MS => (int)($timeout * 1000), CURLOPT_CONNECTTIMEOUT_MS => (int)min(3000, $timeout * 1000),
                    CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$received, &$old): int {
                        if (strncmp($line, 'HTTP/', 5) === 0) {
                            $old = strncmp($line, 'HTTP/1', 6) === 0;
                        }
                        $i = strpos($line, ':');
                        if ($i !== false) {
                            $name = strtolower(trim(substr($line, 0, $i)));
                            $value = trim(substr($line, $i + 1));
                            // A proxy may add an X-Request-Id of its own beside the answer's: both are kept.
                            $received[$name] = $name === 'x-request-id' && isset($received[$name]) ? $received[$name] . ', ' . $value : $value;
                        }
                        return strlen($line);
                    },
                ]);
                if ($share !== null) {
                    curl_setopt($ch, CURLOPT_SHARE, $share);
                }
                if ($body !== null) {
                    curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
                }
                $text = curl_exec($ch);
                // cURL makes the one retry itself when a kept connection ends before an answer, on a new connection (NUM_CONNECTS counts
                // it). Where it gives up without that (a refused send, or 16, an HTTP/2 connection closed on it) the retry is made here,
                // so there is never more than one extra send.
                if ($text !== false || !$again || !in_array(curl_errno($ch), [CURLE_SEND_ERROR, 16], true)
                    || curl_getinfo($ch, CURLINFO_HEADER_SIZE) !== 0 || curl_getinfo($ch, CURLINFO_NUM_CONNECTS) !== 0) {
                    break;
                }
                self::closeCurl($ch);
                unset($ch);
                $this->forget();
                [$share, $again] = [$this->share(), false];
            }
            if ($text === false) {
                $err = curl_error($ch);
                $timedOut = curl_errno($ch) === CURLE_OPERATION_TIMEDOUT;
                self::closeCurl($ch);
                unset($ch);
                if ($keeps) {
                    $this->forget();   // a failed call's connection is never used again
                }
                throw new SignetException(0, $timedOut ? 'timeout' : 'network_error', $err);
            }
            $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $reused = curl_getinfo($ch, CURLINFO_NUM_CONNECTS) === 0;
            // An answer that came before the whole body was sent leaves the server waiting for the rest: not a connection to keep.
            $unsent = $body !== null && curl_getinfo($ch, CURLINFO_SIZE_UPLOAD) < strlen($body);
            self::closeCurl($ch);
            unset($ch);
            if ($old && self::cutOff($status, (string)$text, $received)) {
                if ($keeps) {
                    $this->forget();
                }
                throw new SignetException(0, 'network_error', 'Signet: the answer was cut off');
            }
            if ($keeps) {
                if ($status < 200 || $unsent) {
                    $this->forget();
                } else {
                    $this->kept->since = hrtime(true);
                }
            }
            return [$status, (string)$text, $received, $keeps && $reused];
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body ?? '', 'timeout' => $timeout, 'ignore_errors' => true,
            'follow_location' => 0,   // a redirect would take the secret key along
        ]]);
        $text = @file_get_contents($url, false, $ctx);
        if ($text === false) {
            throw new SignetException(0, 'network_error', 'Signet: request failed');
        }
        $status = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int)$m[1];
            } elseif (($i = strpos($h, ':')) !== false) {
                $received[strtolower(trim(substr($h, 0, $i)))] = trim(substr($h, $i + 1));
            }
        }
        if (self::cutOff($status, $text, $received)) {
            throw new SignetException(0, 'network_error', 'Signet: the answer was cut off');
        }
        return [$status, $text, $received];
    }

    /**
     * True for an empty success whose head never said it was empty: cURL and PHP streams take a connection closed inside the headers for
     * their end.
     */
    private static function cutOff(int $status, string $text, array $headers): bool
    {
        return $text === '' && $status >= 200 && $status < 300 && $status !== 204 && ($headers['content-length'] ?? '') !== '0'
            && stripos($headers['transfer-encoding'] ?? '', 'chunked') === false;
    }
}

/**
 * A verification the customer completes before the request goes on (Client::stepUp). Answer the request with status 403,
 * Content-Type application/problem+json, Cache-Control no-store and json_encode($stepUp->toProblem()). Signet.send in the browser opens it
 * and sends the request again with the proof in the X-Signet-Verification header (PROOF_HEADER): check it with Client::checkStepUp.
 */
final class StepUp
{
    /** The problem type of a "verification required" answer. */
    public const PROBLEM_TYPE = 'https://signetsentry.com/problems/verification-required';
    /** The request header that carries the proof when Signet.send sends a request again. */
    public const PROOF_HEADER = 'X-Signet-Verification';

    public string $token;
    public string $url;

    public function __construct(string $token, string $url)
    {
        $this->token = $token;
        $this->url = $url;
    }

    /** The body of the 403 answer: the problem type, a title and the verification. */
    public function toProblem(): array
    {
        return ['type' => self::PROBLEM_TYPE, 'title' => 'Verification required', 'status' => 403, 'verification_token' => $this->token, 'verification_url' => $this->url];
    }
}

final class SealedResult
{
    /**
     * Open what Signet.getResult() returned on the page: the session's assessment, as assess() answers it, decoded as an array.
     * $keys: your result key ("rk_live_..." or "rk_test_..."), or a list of them while a rotated one still counts. Null unless it was
     * sealed with one of them, for $sessionId, at most $maxAgeSeconds ago. Needs the openssl and zlib extensions.
     */
    public static function open(string $sealed, $keys, string $sessionId, int $maxAgeSeconds = 120, ?int $now = null): ?array
    {
        $raw = self::b64($sealed);
        if ($raw === null || strlen($raw) < 34 || ord($raw[0]) !== 1 || !function_exists('openssl_decrypt') || !function_exists('gzinflate')) {
            return null;
        }
        foreach (is_array($keys) ? $keys : [$keys] as $k) {
            $key = self::b64((string)preg_replace('/^rk_(live|test)_/', '', (string)$k));
            if ($key === null || strlen($key) !== 32 || substr(hash('sha256', $key, true), 0, 4) !== substr($raw, 1, 4)) {
                continue;
            }
            $plain = openssl_decrypt(substr($raw, 17, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 5, 12), substr($raw, -16), substr($raw, 0, 17));
            $json = $plain === false ? false : @gzinflate($plain);
            $body = $json === false ? null : json_decode($json, true);
            if (!is_array($body) || !isset($body['sealed_at'], $body['result']) || ($body['session_id'] ?? null) !== $sessionId) {
                return null;
            }
            $age = ($now ?? time()) - (int)$body['sealed_at'];
            return $age <= $maxAgeSeconds && $age >= -30 && is_array($body['result']) ? $body['result'] : null;
        }
        return null;
    }

    private static function b64(string $s): ?string
    {
        $d = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        return $d === false ? null : $d;
    }
}

final class Webhook
{
    /**
     * Check X-Signet-Signature ("t=<unix>,v1=<hex>") against the raw request body (file_get_contents('php://input'), exactly as
     * received; decode the JSON only after this passes). Rejects signatures older than $toleranceSeconds (default 300) to stop replays.
     */
    public static function verify(string $rawBody, ?string $signatureHeader, string $secret, int $toleranceSeconds = 300, ?int $now = null): bool
    {
        if ($signatureHeader === null || $signatureHeader === '' || $secret === '') {
            return false;
        }
        $t = null;
        $sigs = [];
        foreach (explode(',', $signatureHeader) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            if ($kv[0] === 't' && ctype_digit($kv[1])) {
                $t = (int)$kv[1];
            } elseif ($kv[0] === 'v1') {
                $sigs[] = strtolower(trim($kv[1]));
            }
        }
        $now = $now ?? time();
        if ($t === null || abs($now - $t) > $toleranceSeconds || $sigs === []) {
            return false;
        }
        $expected = hash_hmac('sha256', $t . '.' . $rawBody, $secret);
        foreach ($sigs as $s) {
            if (hash_equals($expected, $s)) {
                return true;
            }
        }
        return false;
    }
}
