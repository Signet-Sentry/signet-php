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

/** The overall risk score: $signet->risk->create([...]). */
final class Risk
{
    /** @var callable */
    private $send;

    public function __construct(callable $send)
    {
        $this->send = $send;
    }

    /**
     * One risk score from 0 to 100 over the results of the services you called. Name the results Signet keeps (['type' => 'session', 'id' => ...],
     * also verification, photo_proof, transaction, bank_link, recovery, workflow_session, and trusted_device with account_id) and send back the
     * others (['type' => 'email', 'decision' => ..., 'risk_score' => ...], also shield, phone, link, promo, bank). $settings: base (0.15 to 0.5)
     * and emphasis (['email' => 'low']). Returns ['score' => ..., 'level' => ..., 'range' => [...], 'contributions' => [...], ...].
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
    public const VERSION = '1.5.0';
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
    private ?string $verifyWorkflow;
    /** @var array<string,float> Proofs this process accepted, until they would be too old anyway: a proof opens one request. */
    private static array $usedProofs = [];
    private const PROOF_LIFE = 600;

    /**
     * $maxRetries: how many times a call is tried again when that is safe (no answer, 5xx, 429 with Retry-After); 0 for never.
     * $retryDelay: the first wait before trying again, in seconds; it doubles each time.
     * $verifyWorkflow: the workflow (wf_...) a customer completes when you ask for verification on a review (stepUp, checkStepUp).
     */
    public function __construct(string $secretKey, string $baseUrl = 'https://signetsentry.com', ?string $profile = null, float $timeout = 8.0, ?callable $transport = null, int $maxRetries = 2, float $retryDelay = 0.5, ?string $verifyWorkflow = null)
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
        $this->risk = new Risk(fn(array $body): array => $this->send('POST', '/v1/risk', $body));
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
        $other->risk = new Risk(fn(array $body): array => $other->send('POST', '/v1/risk', $body));
        return $other;
    }

    /**
     * Ask for a verdict. $options: event, ip, user_agent, account_id, email, amount, currency, profile, payment_hash.
     * Pass the end user's ip and user_agent as your server saw them. Returns ['decision' => 'allow'|'review'|'deny', 'risk_score' => ..., ...].
     */
    public function assess(string $sessionId, array $options = []): array
    {
        if ($sessionId === '') {
            throw new \InvalidArgumentException('Signet: session id is required');
        }
        $body = array_merge(['session_id' => $sessionId], $options);
        if (!isset($body['profile']) && $this->profile !== null) {
            $body['profile'] = $this->profile;
        }
        return $this->send('POST', '/v1/assess', array_filter($body, static fn($v) => $v !== null));
    }

    /**
     * Report the outcome: 'fraud' (chargeback, abuse) or 'legit'; a completed workflow session also takes 'chargeback' and 'confirmed_fraud'.
     * Powers accuracy reports and suggested scores. $about: a session id, or ['visitor_id' => ...] or ['workflow_session_id' => ...]
     * (or ['session_id' => ...]).
     *
     * @param string|array $about
     */
    public function feedback($about, string $label, ?string $note = null): array
    {
        $label = strtolower(trim($label));   // as the API reads it
        if (!in_array($label, ['fraud', 'legit', 'chargeback', 'confirmed_fraud'], true)) {
            throw new \InvalidArgumentException("Signet: label must be 'fraud', 'legit', 'chargeback' or 'confirmed_fraud'");
        }
        $target = is_string($about) ? ['session_id' => $about] : (is_array($about) ? self::given($about) : []);
        if (count($target) !== 1 || !in_array(key($target), ['session_id', 'visitor_id', 'workflow_session_id'], true) || trim((string)reset($target)) === '') {
            throw new \InvalidArgumentException('Signet: give one of session_id, visitor_id or workflow_session_id');
        }
        if (($label === 'chargeback' || $label === 'confirmed_fraud') && key($target) !== 'workflow_session_id') {
            throw new \InvalidArgumentException("Signet: '$label' is for a workflow session (workflow_session_id); a session or visitor takes 'fraud' or 'legit'");
        }
        return $this->send('POST', '/v1/feedback', array_filter($target + ['label' => $label, 'note' => $note], static fn($v) => $v !== null));
    }

    /**
     * A visitor as your dashboard shows it: first_seen, last_seen, visits, answer, confidence_level, recognized_by, device and the last 20 sessions
     * (recent, newest first, each with what changed since the one before). No score and no decision: use assess. Uses no credits.
     */
    public function visitor(string $visitorId): array
    {
        if ($visitorId === '') {
            throw new \InvalidArgumentException('Signet: visitorId is required');
        }
        return $this->send('GET', '/v1/visitors/' . rawurlencode($visitorId), null);
    }

    /**
     * Signet Email Risk: is this address a real person's inbox? Options: session_id, check_dns, remember.
     * Returns ['valid' => ..., 'risk_score' => ..., 'decision' => 'allow'|'review'|'deny', 'summary' => ..., 'reason_codes' => [...], ...].
     */
    public function emailCheck(string $email, array $options = []): array
    {
        if ($email === '') {
            throw new \InvalidArgumentException('Signet: email is required');
        }
        return $this->send('POST', '/v1/email/check', array_filter(array_merge(['email' => $email], $options), static fn($v) => $v !== null));
    }

    /** Check up to 100 addresses in one call. Options: check_dns, remember. */
    public function emailCheckBatch(array $emails, array $options = []): array
    {
        if ($emails === []) {
            throw new \InvalidArgumentException('Signet: emails must not be empty');
        }
        return $this->send('POST', '/v1/email/check/batch', array_filter(array_merge(['emails' => array_values($emails)], $options), static fn($v) => $v !== null));
    }

    /**
     * Signet Promo Guard: has this person already used this promotion? Options: code (what the person typed), session_id, account_id, email, payment_hash, limit,
     * redeem (true records the use), value. Returns ['eligible' => ..., 'decision' => 'allow'|'review'|'deny', ...].
     */
    public function promoCheck(string $campaign, array $options = []): array
    {
        if ($campaign === '') {
            throw new \InvalidArgumentException('Signet: campaign is required');
        }
        return $this->send('POST', '/v1/promo/check', array_filter(array_merge(['campaign' => $campaign], $options), static fn($v) => $v !== null));
    }

    /** Undo a recorded redemption (the order was cancelled or refunded). */
    public function promoUndo(int $redemptionId): array
    {
        return $this->send('DELETE', '/v1/promo/redemptions/' . $redemptionId, null);
    }

    /**
     * Signet Recovery: give a customer who was denied or sent to review a second chance. Send them to url when eligible is true.
     * Options: account_id, amount, currency, return_url, steps, reference, expected (last_name and first_name or date_of_birth).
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
     * Signet ID Verification: make a link and send the customer to url. Options: level or checks, reference, return_url, session_id,
     * document_type, min_age, expected, scenario (test keys), and any other field the API reference lists.
     */
    public function createVerification(array $options = []): array
    {
        return $this->send('POST', '/v1/verifications', self::given($options));
    }

    /** A verification: status, outcome, decision, reason codes. Read it when the customer returns or on verification.completed. */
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

    /** Screen a name against the sanctions lists. Options: date_of_birth ('yyyy-mm-dd' or a year), include_entities. A match is a lead, not a finding. */
    public function screenName(string $name, array $options = []): array
    {
        self::required($name, 'name');
        return $this->send('POST', '/v1/screenings', ['name' => $name] + self::given($options));
    }

    /** Signet Phone Risk. Options: country (when the number has no +code), session_id, account_id. */
    public function phoneCheck(string $phone, array $options = []): array
    {
        self::required($phone, 'phone');
        return $this->send('POST', '/v1/phone/check', ['phone' => $phone] + self::given($options));
    }

    /** Signet Link Risk: is this link safe to show or follow? Options: session_id. */
    public function urlCheck(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('POST', '/v1/url/check', ['url' => $url] + self::given($options));
    }

    /** Check up to 100 links in one call. Options: session_id. */
    public function urlCheckBatch(array $urls, array $options = []): array
    {
        if ($urls === []) {
            throw new \InvalidArgumentException('Signet: urls must be a non-empty list');
        }
        return $this->send('POST', '/v1/url/check/batch', ['urls' => array_values($urls)] + self::given($options));
    }

    /** Report a link as malicious (or not: malicious false), for your account or, on Growth and Scale with the network on, everyone (scope). */
    public function reportUrl(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('POST', '/v1/url/report', ['url' => $url] + self::given($options));
    }

    /** Signet Bank Verification: check an account before you pay into it. routing_number and account_number, or iban (and bic); account_holder_name, session_id, account_id, verification_id. */
    public function bankVerify(array $account): array
    {
        return $this->send('POST', '/v1/bank/verify', self::given($account));
    }

    /** Check an account and open a micro-deposit challenge: you send the two deposits, the holder reads them back. Same fields as bankVerify. */
    public function createBankLink(array $account): array
    {
        return $this->send('POST', '/v1/bank/links', self::given($account));
    }

    /** A micro-deposit link (the deposit amounts are only in the answer that created it). */
    public function bankLink(string $linkId): array
    {
        return $this->send('GET', self::idPath('/v1/bank/links', $linkId), null);
    }

    /** The two amounts the holder read from their statement, in cents. */
    public function confirmBankLink(string $linkId, array $amountsCents): array
    {
        if (count($amountsCents) !== 2) {
            throw new \InvalidArgumentException('Signet: amounts_cents must be the two amounts');
        }
        return $this->send('POST', self::idPath('/v1/bank/links', $linkId) . '/confirm', ['amounts_cents' => array_values($amountsCents)]);
    }

    /** Delete a micro-deposit link. */
    public function deleteBankLink(string $linkId): array
    {
        return $this->send('DELETE', self::idPath('/v1/bank/links', $linkId), null);
    }

    /**
     * Signet Customers: create a customer. Fields: type ('individual' or 'business'), reference (your id), and the profile fields (first_name,
     * last_name, date_of_birth, email, phone, country, address, ...). The answer is the whole customer.
     */
    public function createCustomer(array $fields): array
    {
        return $this->send('POST', '/v1/customers', self::given($fields));
    }

    /** Create or update the customer with your reference. Safe to send again. A field sent as null is cleared. */
    public function upsertCustomer(string $reference, array $fields): array
    {
        return $this->send('PUT', self::idPath('/v1/customers', $reference), $fields);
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

    /** Customers, newest first. Filters: status, kyc_status, rating, type, country, tag, due_for_review, edd, q, sort, limit, starting_after (offset still works). */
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

    /** An ID verification link for this customer. Options: checks, document_type, min_age, session_id, return_url, scenario (test keys). */
    public function createCustomerVerification(string $customerId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/verifications', self::given($options));
    }

    /** Screen the customer's name against the sanctions lists and keep the result as evidence. */
    public function screenCustomer(string $customerId): array
    {
        return $this->send('POST', self::idPath('/v1/customers', $customerId) . '/screen', []);
    }

    /** The customer's audit trail, newest first. Filters: limit. */
    public function customerEvents(string $customerId, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/customers', $customerId) . '/events' . self::query($filters), null);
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

    /**
     * Signet Transaction Monitoring: send a transaction and get its decision. Fields: external_id (yours; sending it again updates it), customer,
     * amount, currency, type, direction, status, method, occurred_at, instrument, counterparty, session_id, ip, country, metadata.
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

    /** A transaction's new status: pending, completed, declined, reversed, refunded or charged_back. */
    public function setTransactionStatus(string $transactionId, string $status): array
    {
        return $this->send('POST', self::idPath('/v1/transactions', $transactionId) . '/status', ['status' => $status]);
    }

    /** Signet Photo Proof: ask for live photos of an item and send the customer to url. Options: reference, customer, prompt, shots (1 to 6), return_url, scenario (test keys). */
    public function createPhotoProof(array $options = []): array
    {
        return $this->send('POST', '/v1/photo-proofs', self::given($options));
    }

    /** A photo proof: status, decision ('genuine' | 'review' | 'suspect'), score, reasons and each photo's finding. */
    public function photoProof(string $proofId): array
    {
        return $this->send('GET', '/v1/photo-proofs/' . rawurlencode($proofId), null);
    }

    /** The signed statement of a finished proof: each photo's SHA-256, when it was taken and the decision. */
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
     * Signet Workflows: start a session of a published workflow and send the customer to url. Options: reference, account_id, session_id,
     * email, phone, name, url, campaign, amount, currency, locale, return_url, payee, new_payee, and draft (true, with a test key: run the
     * unpublished draft instead).
     */
    public function startWorkflow(string $workflowId, array $options = []): array
    {
        if ($workflowId === '') {
            throw new \InvalidArgumentException('Signet: workflow id is required');
        }
        $draft = $options['draft'] ?? null;
        unset($options['draft']);
        return $this->send('POST', '/v1/workflows/' . rawurlencode($workflowId) . '/sessions' . self::query(['draft' => $draft]), self::given($options));
    }

    /** A workflow session: status, decision, score, reason_codes, steps and inputs. */
    public function workflowSession(string $sessionId, ?string $workflowId = null): array
    {
        return $this->send('GET', self::workflowSessionPath($sessionId, $workflowId), null);
    }

    /** A workflow session's path: under its workflow when it is known, else the older /v1/workflow-sessions/{id}. */
    private static function workflowSessionPath(string $sessionId, ?string $workflowId): string
    {
        if ($sessionId === '') throw new \InvalidArgumentException('Signet: sessionId is required');
        return ($workflowId !== null && $workflowId !== '' ? '/v1/workflows/' . rawurlencode($workflowId) . '/sessions/' : '/v1/workflow-sessions/') . rawurlencode($sessionId);
    }

    /** Find workflow sessions, newest first. Filters: reference, account_id, workflow, status, decision, link, limit, starting_after. */
    public function workflowSessions(array $filters = []): array
    {
        return $this->send('GET', '/v1/workflow-sessions' . self::query($filters), null);
    }

    /**
     * Start links: a link anyone can open, without your server. Options: name, slug, mode ('test' or 'live'), max_sessions, per_day, expires_at,
     * fixed (reference, campaign, amount, currency, locale, return_url), allow (a list of 'reference', 'email', 'amount', 'account_id'),
     * require_signature. The answer has the secret, here only. Sign values with signWorkflowLink.
     */
    public function createWorkflowLink(string $workflowId, array $options = []): array
    {
        return $this->send('POST', self::workflowPath($workflowId) . '/links', self::given($options));
    }

    /** A workflow's start links, and how many live sessions they started this month. */
    public function workflowLinks(string $workflowId): array
    {
        return $this->send('GET', self::workflowPath($workflowId) . '/links', null);
    }

    /** Change or pause (['active' => false]) a start link. What is left out stays as it is. */
    public function updateWorkflowLink(string $workflowId, string $linkId, array $options): array
    {
        return $this->send('PUT', self::workflowLinkPath($workflowId, $linkId), self::given($options));
    }

    /** Delete a start link. The address stops working at once. */
    public function deleteWorkflowLink(string $workflowId, string $linkId): array
    {
        return $this->send('DELETE', self::workflowLinkPath($workflowId, $linkId), null);
    }

    /** A new signing secret. Addresses signed with the old one stop working. */
    public function replaceWorkflowLinkSecret(string $workflowId, string $linkId): array
    {
        return $this->send('POST', self::workflowLinkPath($workflowId, $linkId) . '/secret', self::given([]));
    }

    /** How a workflow performs: a funnel per version, decisions per day, totals per start link. Filters: days (1 to 90), link. */
    public function workflowResults(string $workflowId, array $filters = []): array
    {
        return $this->send('GET', self::workflowPath($workflowId) . '/results' . self::query($filters), null);
    }

    /**
     * A start link's address with values nobody can change. Values: reference, email, amount, currency, account_id (what the link allows).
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

    private static function workflowLinkPath(string $workflowId, string $linkId): string
    {
        if ($linkId === '') {
            throw new \InvalidArgumentException('Signet: link id is required');
        }
        return self::workflowPath($workflowId) . '/links/' . rawurlencode($linkId);
    }

    /** Cancel a session the customer has not finished. The link stops working. */
    public function cancelWorkflowSession(string $sessionId, ?string $workflowId = null): array
    {
        return $this->send('POST', self::workflowSessionPath($sessionId, $workflowId) . '/cancel', self::given([]));
    }

    /**
     * Where offered: ask a customer to confirm it is them, with the phone they enrolled.
     * Options: return_url, reason (shown to the customer), scenario (test keys). Then read verification($id)['camera_key']['confirmed'].
     */
    public function checkCameraKey(string $accountId, array $options = []): array
    {
        return $this->send('POST', self::cameraKeyPath($accountId) . '/check', self::given($options));
    }

    /** Where offered: an account's keys, newest first. */
    public function cameraKeys(string $accountId): array
    {
        return $this->send('GET', self::cameraKeyPath($accountId), null);
    }

    /** Where offered: delete one key. */
    public function removeCameraKey(string $accountId, string $keyId): array
    {
        if ($keyId === '') {
            throw new \InvalidArgumentException('Signet: key id is required');
        }
        return $this->send('DELETE', self::cameraKeyPath($accountId) . '/' . rawurlencode($keyId), null);
    }

    /** Where offered: delete every key of the account. */
    public function removeAllCameraKeys(string $accountId): array
    {
        return $this->send('DELETE', self::cameraKeyPath($accountId), null);
    }

    /**
     * Trusted Devices: what a page needs to show the passkey prompt. $purpose is 'create' (after the person has proved who they are) or 'get'
     * (when they return). Give the answer to Signet.passkey.create or Signet.passkey.get in the page.
     */
    public function passkeyOptions(string $accountId, string $sessionId, string $purpose, ?string $userName = null): array
    {
        if ($sessionId === '' || $purpose === '') {
            throw new \InvalidArgumentException('Signet: session id and purpose are required');
        }
        return $this->send('POST', self::passkeyPath($accountId) . '/options', self::given(['session_id' => $sessionId, 'purpose' => $purpose, 'user_name' => $userName]));
    }

    /** Trusted Devices: store a new passkey and trust the browser it was made in. $credential is what Signet.passkey.create gave the page. */
    public function createPasskey(string $accountId, string $sessionId, array $credential, ?string $label = null): array
    {
        if ($sessionId === '' || $credential === []) {
            throw new \InvalidArgumentException('Signet: session id and credential are required');
        }
        return $this->send('POST', self::passkeyPath($accountId), self::given(['session_id' => $sessionId, 'credential' => $credential, 'label' => $label]));
    }

    /** Trusted Devices: did the person use a passkey of this account? Read verified, then binding: 'key' is this device, 'passkey_synced' is the person. */
    public function checkPasskey(string $accountId, string $sessionId, array $credential): array
    {
        if ($sessionId === '' || $credential === []) {
            throw new \InvalidArgumentException('Signet: session id and credential are required');
        }
        return $this->send('POST', self::passkeyPath($accountId) . '/check', ['session_id' => $sessionId, 'credential' => $credential]);
    }

    /** Trusted Devices: an account's passkeys, most recently used first. */
    public function passkeys(string $accountId): array
    {
        return $this->send('GET', self::passkeyPath($accountId), null);
    }

    /** Trusted Devices: revoke one passkey. */
    public function removePasskey(string $accountId, string $passkeyId): array
    {
        if ($passkeyId === '') {
            throw new \InvalidArgumentException('Signet: passkey id is required');
        }
        return $this->send('DELETE', self::passkeyPath($accountId) . '/' . rawurlencode($passkeyId), null);
    }

    /** Trusted Devices: revoke every passkey of the account. */
    public function removeAllPasskeys(string $accountId): array
    {
        return $this->send('DELETE', self::passkeyPath($accountId), null);
    }

    private static function passkeyPath(string $accountId): string
    {
        if ($accountId === '') {
            throw new \InvalidArgumentException('Signet: account id is required');
        }
        return '/v1/accounts/' . rawurlencode($accountId) . '/passkeys';
    }

    private static function cameraKeyPath(string $accountId): string
    {
        if ($accountId === '') {
            throw new \InvalidArgumentException('Signet: account id is required');
        }
        return '/v1/accounts/' . rawurlencode($accountId) . '/camera-keys';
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
     * Signet Dispute Evidence: the earlier undisputed payments that link a customer to a disputed one, the Visa Compelling Evidence 3.0
     * check and a narrative for the dispute response. Pass transaction_id or session_id; optional dispute_date, reason, mark_disputed.
     */
    public function disputeEvidence(array $input): array
    {
        if (empty($input['transaction_id']) && empty($input['session_id'])) {
            throw new \InvalidArgumentException('Signet: transaction_id or session_id is required');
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
     * verification_id or workflow_session_id. Save the answer and check it offline with logverify/verify.py.
     */
    public function logProof(array $input): array
    {
        if (!empty($input['workflow_session_id'])) {
            $q = ['kind' => 'workflow', 'id' => $input['workflow_session_id']];
        } elseif (!empty($input['verification_id'])) {
            $q = ['kind' => 'verification', 'id' => $input['verification_id']];
        } elseif (!empty($input['assessment_id'])) {
            $q = ['kind' => 'assessment', 'id' => $input['assessment_id']];
        } elseif (!empty($input['session_id'])) {
            $q = ['kind' => 'assessment', 'session_id' => $input['session_id']];
        } else {
            throw new \InvalidArgumentException('Signet: assessment_id, session_id, verification_id or workflow_session_id is required');
        }
        return $this->send('GET', '/v1/log/proof?' . http_build_query($q, '', '&', PHP_QUERY_RFC3986), null);
    }

    /** Erase a visitor and every session and label linked to it, for a data-subject request. */
    public function deleteVisitor(string $visitorId): array
    {
        return $this->send('DELETE', self::idPath('/v1/visitors', $visitorId), null);
    }

    /**
     * Erase a data subject (GDPR art. 17 / CCPA deletion): give at least one of visitor_id, session_id, account_id or client_token. Answers
     * what was erased; with BSA record keeping on, kept_for_bsa is true and the account's regulated records are kept. A legal hold is 409 legal_hold.
     */
    public function erasePerson(array $identifiers): array
    {
        $body = self::given($identifiers);
        if (empty($body['visitor_id']) && empty($body['session_id']) && empty($body['account_id']) && empty($body['client_token'])) {
            throw new \InvalidArgumentException('Signet: visitor_id, session_id, account_id or client_token is required');
        }
        return $this->send('POST', '/v1/privacy/erase', $body);
    }

    /** The personal data stored about a device or account (GDPR art. 15 / CCPA access): give at least one of visitor_id, account_id or session_id. */
    public function exportPerson(array $identifiers): array
    {
        if (empty($identifiers['visitor_id']) && empty($identifiers['account_id']) && empty($identifiers['session_id'])) {
            throw new \InvalidArgumentException('Signet: visitor_id, account_id or session_id is required');
        }
        return $this->send('GET', '/v1/privacy/export' . self::query($identifiers), null);
    }

    /** A session's last assessment, as assess or assessSession answered it, without scoring it again. Uses no credits. */
    public function session(string $sessionId): array
    {
        return $this->send('GET', self::idPath('/v1/sessions', $sessionId), null);
    }

    /**
     * Assess a session now and keep the answer, which session() then reads. Options: event, account_id, amount, currency, profile,
     * payment_hash, ip, user_agent, transaction_id, receipt_id. Returns ['decision' => 'allow'|'review'|'deny', 'risk_score' => ..., ...].
     */
    public function assessSession(string $sessionId, array $options = []): array
    {
        $body = self::given($options);
        if (!isset($body['profile']) && $this->profile !== null) {
            $body['profile'] = $this->profile;
        }
        return $this->send('POST', self::idPath('/v1/sessions', $sessionId), $body);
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

    /** Test keys: the sandbox customers a test key can read, and the scenarios a test upsert can ask for. */
    public function customerScenarios(): array
    {
        return $this->send('GET', '/v1/customers/scenarios', null);
    }

    /** Test keys: the scenarios a test transaction can ask for (send customer test_<id>). */
    public function transactionScenarios(): array
    {
        return $this->send('GET', '/v1/transactions/scenarios', null);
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
    public function verificationEvents(string $verificationId): array
    {
        return $this->send('GET', self::idPath('/v1/verifications', $verificationId) . '/events', null);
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

    /**
     * Check an approved person again later with a live selfie: the answer is a new verification with its url. Options: reason, return_url.
     * Works where it is offered, for a person who agreed to it.
     */
    public function recheckVerification(string $verificationId, array $options = []): array
    {
        return $this->send('POST', self::idPath('/v1/verifications', $verificationId) . '/recheck', self::given($options));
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

    /** Photo proofs, newest first: live ones with a live key, test ones with a test key. Filters: status, decision, reference, customer, limit, starting_after. */
    public function photoProofs(array $filters = []): array
    {
        return $this->send('GET', '/v1/photo-proofs' . self::query($filters), null);
    }

    /** Test keys: the outcomes a test photo proof can simulate. */
    public function photoProofScenarios(): array
    {
        return $this->send('GET', '/v1/photo-proofs/scenarios', null);
    }

    /** One picture of a proof ($n from 1), as the bytes of a JPEG (or PNG) image. Every download is written to the proof's audit trail. */
    public function photoProofShot(string $proofId, int $n): string
    {
        return $this->sendRaw(self::idPath('/v1/photo-proofs', $proofId) . '/shots/' . $n, 'image/jpeg, image/png');
    }

    /** A photo proof's audit trail, oldest first, including every time a picture was viewed. */
    public function photoProofEvents(string $proofId): array
    {
        return $this->send('GET', self::idPath('/v1/photo-proofs', $proofId) . '/events', null);
    }

    /** Test keys: complete a test photo proof with a scenario (see photoProofScenarios). Without one, the scenario it was made with (or the default). */
    public function simulatePhotoProof(string $proofId, ?string $scenario = null): array
    {
        return $this->send('POST', self::idPath('/v1/photo-proofs', $proofId) . '/simulate', trim($scenario ?? '') === '' ? [] : ['scenario' => $scenario]);
    }

    // Reports.

    /** The reports you can pull and the tables in each. */
    public function reports(): array
    {
        return $this->send('GET', '/v1/reports', null);
    }

    /** The values the report filters can take on your account, and the ranges your plan allows. */
    public function reportOptions(): array
    {
        return $this->send('GET', '/v1/reports/options', null);
    }

    /** The weekly summary: last full week (Monday to Sunday, UTC) against the week before. */
    public function weeklyReport(): array
    {
        return $this->send('GET', '/v1/reports/weekly', null);
    }

    /**
     * One report (summary, risk, devices, network, accounts, review, quality, verification or usage) with its numbers, insights and tables.
     * Filters: range ('24h', '7d', '30d', '90d') or from and to, compare, granularity, tz_offset, event_type, profile, decision, country.
     */
    public function report(string $report, array $filters = []): array
    {
        return $this->send('GET', self::idPath('/v1/reports', $report) . self::query($filters), null);
    }

    /** One table of a report. Same filters as report. */
    public function reportTable(string $report, string $table, array $filters = []): array
    {
        return $this->send('GET', self::idPath(self::idPath('/v1/reports', $report), $table) . self::query($filters), null);
    }

    /** One table of a report as CSV text, for spreadsheets (Growth and Scale). Same filters as report. */
    public function reportTableCsv(string $report, string $table, array $filters = []): string
    {
        return $this->sendRaw(self::idPath(self::idPath('/v1/reports', $report), $table) . '.csv' . self::query($filters), 'text/csv');
    }

    // Webhooks.

    /** Your account's webhook settings and its last 10 deliveries. */
    public function webhook(): array
    {
        return $this->send('GET', '/v1/webhook', null);
    }

    /** Set your account's webhook to a public https $url. Options: events (such as ['review', 'deny']), rotate_secret (true for a new secret at once). */
    public function setWebhook(string $url, array $options = []): array
    {
        self::required($url, 'url');
        return $this->send('PUT', '/v1/webhook', ['url' => $url] + self::given($options));
    }

    /** Remove your account's webhook. Endpoints made with createWebhookEndpoint stay. */
    public function deleteWebhook(): array
    {
        return $this->send('DELETE', '/v1/webhook', null);
    }

    /** Send a signed sample event to your account's webhook. */
    public function testWebhook(): array
    {
        return $this->send('POST', '/v1/webhook/test', []);
    }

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
    public function trustDevice(string $accountId, string $sessionId, ?string $label = null): array
    {
        self::required($sessionId, 'session id');
        return $this->send('POST', self::accountPath($accountId, 'devices'), self::given(['session_id' => $sessionId, 'label' => $label]));
    }

    /** Trusted Devices: is the browser of this session one the account trusts? Read trusted and recommendation ('allow', 'step_up', 'enroll'). */
    public function checkTrustedDevice(string $accountId, string $sessionId): array
    {
        self::required($sessionId, 'session id');
        return $this->send('POST', self::accountPath($accountId, 'devices') . '/check', ['session_id' => $sessionId]);
    }

    /** Trusted Devices: the devices an account trusts, and the ones it revoked. */
    public function trustedDevices(string $accountId): array
    {
        return $this->send('GET', self::accountPath($accountId, 'devices'), null);
    }

    /** Trusted Devices: revoke one device. */
    public function removeTrustedDevice(string $accountId, string $deviceId): array
    {
        return $this->send('DELETE', self::idPath(self::accountPath($accountId, 'devices'), $deviceId), null);
    }

    /** Trusted Devices: revoke every device of the account (after a password reset or a suspected takeover). */
    public function removeAllTrustedDevices(string $accountId): array
    {
        return $this->send('DELETE', self::accountPath($accountId, 'devices'), null);
    }

    // Where offered.

    /** Where offered: what is kept for an account: its factors and its last checks. */
    public function imprint(string $accountId): array
    {
        return $this->send('GET', self::accountPath($accountId, 'imprint'), null);
    }

    /**
     * Where offered: enroll what can be read without asking the customer, right after they proved who they are.
     * Options: session_id, verification_id, bank_link_id, email, phone, factors, under_18.
     */
    public function enrollImprint(string $accountId, array $options): array
    {
        return $this->send('POST', self::accountPath($accountId, 'imprint') . '/enroll', self::given($options));
    }

    /**
     * Where offered: is this the same person as before? Options: level (1 to 3), session_id, factors, email, phone, bank_link_id,
     * capture, return_url, reason, scenario (test keys). When status is pending, send the customer to url and read imprintCheck later.
     */
    public function checkImprint(string $accountId, array $options = []): array
    {
        return $this->send('POST', self::accountPath($accountId, 'imprint') . '/check', self::given($options));
    }

    /** Where offered: one check, with what each factor said. */
    public function imprintCheck(string $accountId, string $checkId): array
    {
        return $this->send('GET', self::idPath(self::accountPath($accountId, 'imprint') . '/checks', $checkId), null);
    }

    /** Where offered: delete one factor. The rest stays. */
    public function removeImprintFactor(string $accountId, string $factor): array
    {
        return $this->send('DELETE', self::idPath(self::accountPath($accountId, 'imprint') . '/factors', $factor), null);
    }

    /** Where offered: delete what is kept for an account and every check of it. */
    public function deleteImprint(string $accountId): array
    {
        return $this->send('DELETE', self::accountPath($accountId, 'imprint'), null);
    }

    /** '/v1/accounts/{accountId}/' . $what, with the account id required. */
    private static function accountPath(string $accountId, string $what): string
    {
        if ($accountId === '') {
            throw new \InvalidArgumentException('Signet: account id is required');
        }
        return '/v1/accounts/' . rawurlencode($accountId) . '/' . $what;
    }

    // Custom domains for hosted pages, where offered.

    /** Your custom domains for hosted workflow pages, with their status and the DNS records to make. */
    public function domains(): array
    {
        return $this->send('GET', '/v1/domains', null);
    }

    /** Add a custom domain (such as verify.yourshop.com). Make the two records in the answer; pages are served there once both are found. */
    public function addDomain(string $host): array
    {
        self::required($host, 'host');
        return $this->send('POST', '/v1/domains', ['host' => $host]);
    }

    /** One custom domain. */
    public function domain(string $domainId): array
    {
        return $this->send('GET', self::idPath('/v1/domains', $domainId), null);
    }

    /** Check a custom domain's DNS records now. Read status and each record's state in the answer. */
    public function verifyDomain(string $domainId): array
    {
        return $this->send('POST', self::idPath('/v1/domains', $domainId) . '/verify', []);
    }

    /** Remove a custom domain. Pages stop being served there at once. */
    public function removeDomain(string $domainId): array
    {
        return $this->send('DELETE', self::idPath('/v1/domains', $domainId), null);
    }

    // Workflows: build, publish and run.

    /** Your workflows, newest change first, with their last 30 days. */
    public function workflows(): array
    {
        return $this->send('GET', '/v1/workflows', null);
    }

    /**
     * Create a workflow as a draft. Options: template ('signup', 'checkout', 'payout', 'age', 'seller', 'recovery', 'refund', 'blank') or
     * definition (steps, rules, brand, copy), domain_id. Publish it to run live sessions.
     */
    public function createWorkflow(string $name, array $options = []): array
    {
        self::required($name, 'name');
        return $this->send('POST', '/v1/workflows', ['name' => $name] + self::given($options));
    }

    /** A workflow, with the draft being edited. */
    public function workflow(string $workflowId): array
    {
        return $this->send('GET', self::workflowPath($workflowId), null);
    }

    /**
     * Change a workflow's draft, name or status. Fields: name, definition (replaces the draft), status, test_version, domain_id, revision
     * (the revision you read: a newer save answers 409 draft_changed). What is live does not change until you publish.
     */
    public function updateWorkflow(string $workflowId, array $fields): array
    {
        return $this->send('PUT', self::workflowPath($workflowId), self::given($fields));
    }

    /** Delete a workflow; one with live sessions is archived instead, so their results stay readable. */
    public function deleteWorkflow(string $workflowId): array
    {
        return $this->send('DELETE', self::workflowPath($workflowId), null);
    }

    /** Publish the draft as the next version and make the workflow live. Options: revision (the draft revision you reviewed), note. */
    public function publishWorkflow(string $workflowId, array $options = []): array
    {
        return $this->send('POST', self::workflowPath($workflowId) . '/publish', self::given($options));
    }

    /** Make an earlier published version live again. Options: live_version (the live version you looked at). */
    public function publishWorkflowVersion(string $workflowId, int $version, array $options = []): array
    {
        return $this->send('POST', self::workflowPath($workflowId) . '/versions/' . $version . '/publish', self::given($options));
    }

    /**
     * A sample app that runs the workflow. Filters: language ('node', 'python', 'aspnet', 'php', 'http'), embed ('redirect', 'modal', 'inline'),
     * version, include_key (test keys), format: 'json' (the default here: an array with the files as text) or 'zip' (the bytes of a zip file).
     *
     * @return array|string
     */
    public function workflowSample(string $workflowId, array $filters = [])
    {
        $path = self::workflowPath($workflowId) . '/sample';
        if (($filters['format'] ?? null) === 'zip') {
            return $this->sendRaw($path . self::query($filters), 'application/zip');
        }
        return $this->send('GET', $path . self::query(['format' => 'json'] + $filters), null);
    }

    /** The running copies of a workflow's sample app. */
    public function workflowSampleLinks(string $workflowId): array
    {
        return $this->send('GET', self::workflowPath($workflowId) . '/sample-links', null);
    }

    /** Open a running copy of the sample app, in the sandbox, at url. Options: embed, days (1 to 30). */
    public function createWorkflowSampleLink(string $workflowId, array $options = []): array
    {
        return $this->send('POST', self::workflowPath($workflowId) . '/sample-links', self::given($options));
    }

    /** Revoke a running copy of the sample app. Its address stops working at once. */
    public function deleteWorkflowSampleLink(string $workflowId, string $linkId): array
    {
        return $this->send('DELETE', self::idPath(self::workflowPath($workflowId) . '/sample-links', $linkId), null);
    }

    /** A workflow's sessions, newest first: live ones with a live key, test ones with a test key. Filters: reference, account_id, status, decision, link, limit, starting_after. */
    public function workflowRuns(string $workflowId, array $filters = []): array
    {
        return $this->send('GET', self::workflowPath($workflowId) . '/sessions' . self::query($filters), null);
    }

    /** One session of a workflow: status, decision, score, reason_codes, steps and inputs. */
    public function workflowRun(string $workflowId, string $sessionId): array
    {
        return $this->send('GET', self::idPath(self::workflowPath($workflowId) . '/sessions', $sessionId), null);
    }

    /**
     * Ask the customer to complete the $verifyWorkflow workflow, bound to this device session (the proof is only good for the same session).
     * Answer the request with the result's toProblem(): see StepUp.
     */
    public function stepUp(string $sessionId, ?string $accountId = null): StepUp
    {
        self::required($sessionId, 'session id');
        $run = $this->startWorkflow($this->verifyWorkflow(), ['session_id' => $sessionId, 'account_id' => $accountId, 'reference' => 'step_up']);
        return new StepUp((string)$run['client_token'], (string)$run['url']);
    }

    /**
     * True when $proof (the X-Signet-Verification header) is a verification of $verifyWorkflow that this device session completed and
     * passed in the last 10 minutes, and that this server has not accepted before. Otherwise answer with a new stepUp.
     * With APCu enabled the accepted proofs are shared by the server's PHP workers; without it, by one PHP process.
     */
    public function checkStepUp(?string $proof, ?string $sessionId): bool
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

    private static function firstUse(string $proof, float $until, float $now): bool
    {
        if (function_exists('apcu_add') && function_exists('apcu_enabled') && apcu_enabled()) {
            return apcu_add('signet.step_up.' . $proof, 1, max(1, (int)ceil($until - $now)));
        }
        foreach (self::$usedProofs as $old => $end) {
            if ($end < $now) {
                unset(self::$usedProofs[$old]);
            }
        }
        if (isset(self::$usedProofs[$proof])) {
            return false;
        }
        self::$usedProofs[$proof] = $until;
        return true;
    }

    private function verifyWorkflow(): string
    {
        if ($this->verifyWorkflow === null || trim($this->verifyWorkflow) === '') {
            throw new \InvalidArgumentException('Signet: set $verifyWorkflow to the workflow (wf_...) customers complete to verify');
        }
        return $this->verifyWorkflow;
    }

    /** Cancel a session of a workflow that the customer has not finished. The link stops working. */
    public function cancelWorkflowRun(string $workflowId, string $sessionId): array
    {
        return $this->send('POST', self::idPath(self::workflowPath($workflowId) . '/sessions', $sessionId) . '/cancel', []);
    }

    /** Your saved themes for hosted pages, newest change first. */
    public function workflowThemes(): array
    {
        return $this->send('GET', '/v1/workflow-themes', null);
    }

    /**
     * Save a theme. $look: primary, background, text, accent, success, danger (#rrggbb), dark, radius, font, layout, button, mode, header,
     * density, progress, logo, favicon. Use it in a workflow with brand ['theme' => $id].
     */
    public function createWorkflowTheme(string $name, array $look = []): array
    {
        self::required($name, 'name');
        return $this->send('POST', '/v1/workflow-themes', ['name' => $name, 'look' => $look]);
    }

    /** A saved theme. */
    public function workflowTheme(string $themeId): array
    {
        return $this->send('GET', self::idPath('/v1/workflow-themes', $themeId), null);
    }

    /** Change a theme. Fields: name, look (replaces the whole look). Workflows that use it do not change. */
    public function updateWorkflowTheme(string $themeId, array $fields): array
    {
        return $this->send('PUT', self::idPath('/v1/workflow-themes', $themeId), self::given($fields));
    }

    /** Delete a theme. Workflows that use it keep their values. */
    public function deleteWorkflowTheme(string $themeId): array
    {
        return $this->send('DELETE', self::idPath('/v1/workflow-themes', $themeId), null);
    }

    // Where offered.

    /** Where offered: payments, newest first: live ones with a live key, test ones with a test key. Filters: status, reference, account_id, workflow_session_id, limit, starting_after. */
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

    /** A GET whose answer is not JSON (a picture, a CSV file): the bytes of the answer, as they came. Errors are the same as for any call. */
    private function sendRaw(string $path, string $accept): string
    {
        return $this->call('GET', $path, null, $accept);
    }

    /** @return array|string the decoded JSON answer, or the answer's bytes when $accept names another type */
    private function call(string $method, string $path, ?array $body, ?string $accept)
    {
        $key = $method === 'POST' ? ($this->idempotencyKey ?? self::newKey()) : null;
        for ($attempt = 0; ; $attempt++) {
            try {
                return $this->once($method, $path, $body, $key, $accept);
            } catch (SignetException $e) {
                $wait = $attempt < $this->maxRetries ? self::retryWait($e, $attempt, $this->retryDelay) : null;
                if ($wait === null) {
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
    private function once(string $method, string $path, ?array $body, ?string $key, ?string $accept = null)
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
        // An empty body, and an empty value of a field that holds an object, has to be {}, not [].
        $payload = $body === null ? null : json_encode($body === [] ? new \stdClass() : self::objects($body), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $answer = $this->transport
            ? ($this->transport)($method, $this->baseUrl . $path, $headers, $payload)
            : $this->http($method, $this->baseUrl . $path, $headers, $payload);
        [$status, $text] = $answer;
        $answered = isset($answer[2]) && is_array($answer[2]) ? array_change_key_case($answer[2], CASE_LOWER) : [];
        if ($accept !== null && $status >= 200 && $status < 300) {
            return (string)$text;
        }
        $json = $text === '' ? [] : json_decode($text, true);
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

    /** The fields whose value is a JSON object: an empty PHP array there is sent as {}. */
    private const OBJECT_FIELDS = ['metadata', 'expected', 'fixed', 'address', 'emphasis', 'credential', 'response', 'clientExtensionResults',
        'counterparty', 'instrument', 'settings', 'options', 'definition', 'look'];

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

    /** curl_close does nothing from PHP 8.0 and is deprecated from 8.5; PHP 7.4 still needs it. */
    private static function closeCurl($ch): void
    {
        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }
    }

    /** @return array{0:int,1:string,2:array<string,string>} */
    private function http(string $method, string $url, array $headers, ?string $body): array
    {
        $received = [];
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT_MS => (int)($this->timeout * 1000), CURLOPT_CONNECTTIMEOUT_MS => (int)min(3000, $this->timeout * 1000),
                CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$received): int {
                    $i = strpos($line, ':');
                    if ($i !== false) {
                        $received[strtolower(trim(substr($line, 0, $i)))] = trim(substr($line, $i + 1));
                    }
                    return strlen($line);
                },
            ]);
            if ($body !== null) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            }
            $text = curl_exec($ch);
            if ($text === false) {
                $err = curl_error($ch);
                $timedOut = curl_errno($ch) === CURLE_OPERATION_TIMEDOUT;
                self::closeCurl($ch);
                throw new SignetException(0, $timedOut ? 'timeout' : 'network_error', $err);
            }
            $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            self::closeCurl($ch);
            return [$status, (string)$text, $received];
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body ?? '', 'timeout' => $this->timeout, 'ignore_errors' => true,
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
        return [$status, $text, $received];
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
