<?php
/**
 * LeadFormShield - a lightweight, zero-dependency shield for web inquiry forms.
 *
 * Provides honeypot validation, signed submit-timing checks, file-based IP rate
 * limiting, duplicate lead suppression, basic input sanitization and a small
 * JSON response helper.
 *
 * Requirements: PHP 7.4+ (also tested on PHP 8.x). No extensions beyond the
 * standard library.
 *
 * @license MIT
 */

declare(strict_types=1);

namespace LeadFormShield;

final class LeadFormShield
{
    public const CODE_OK = 'ok';
    public const CODE_HONEYPOT = 'honeypot';
    public const CODE_TOO_FAST = 'too_fast';
    public const CODE_INVALID_TIMESTAMP = 'invalid_timestamp';
    public const CODE_EXPIRED_TIMESTAMP = 'expired_timestamp';
    public const CODE_RATE_LIMITED = 'rate_limited';
    public const CODE_DUPLICATE = 'duplicate';

    /**
     * Default messages returned for each outcome. Override with the
     * "messages" config key (array of code => message).
     */
    private const DEFAULT_MESSAGES = [
        self::CODE_OK => 'Thank you. Your submission has been received.',
        self::CODE_HONEYPOT => 'Submission rejected.',
        self::CODE_TOO_FAST => 'Your submission was sent too quickly. Please wait a moment and try again.',
        self::CODE_INVALID_TIMESTAMP => 'Your session could not be verified. Please reload the page and try again.',
        self::CODE_EXPIRED_TIMESTAMP => 'This form has expired. Please reload the page and try again.',
        self::CODE_RATE_LIMITED => 'Too many requests. Please try again later.',
        self::CODE_DUPLICATE => 'We have already received a recent submission with these contact details.',
    ];

    /**
     * Default HTTP status codes used for each outcome.
     */
    private const DEFAULT_STATUSES = [
        self::CODE_OK => 200,
        self::CODE_HONEYPOT => 400,
        self::CODE_TOO_FAST => 400,
        self::CODE_INVALID_TIMESTAMP => 400,
        self::CODE_EXPIRED_TIMESTAMP => 400,
        self::CODE_RATE_LIMITED => 429,
        self::CODE_DUPLICATE => 409,
    ];

    /** @var array<string, mixed> */
    private array $config;

    private string $storageDir;

    private ?string $secretValue = null;

    /**
     * @param array<string, mixed> $config      Optional configuration overrides.
     * @param string|null          $storageDir  Directory for runtime data. Defaults to "<package>/storage".
     */
    public function __construct(array $config = [], ?string $storageDir = null)
    {
        $defaults = [
            'honeypot_field' => 'website',       // set to '' or null to disable
            'timestamp_field' => '_lfs_ts',
            'min_submit_seconds' => 3,
            'max_token_age' => 7200,             // 2 hours
            'rate_limit_max' => 5,               // submissions per IP per window; 0 disables
            'rate_limit_window' => 3600,         // seconds
            'duplicate_window' => 1800,          // seconds; 0 disables duplicate suppression
            'phone_fields' => ['phone'],
            'email_fields' => ['email'],
            'max_field_length' => 2000,
            'secret' => null,                    // HMAC key; generated and stored on disk when null
            'trust_forwarded_for' => false,      // set true only behind a trusted reverse proxy
            'gc_divisor' => 100,                 // 1/N chance of purging expired entries in handle(); 0 disables
            'messages' => [],
            'statuses' => [],
        ];

        $this->config = array_merge($defaults, $config);
        $this->storageDir = rtrim($storageDir ?? dirname(__DIR__) . '/storage', '/\\');
    }

    // ---------------------------------------------------------------------
    // Form rendering helpers
    // ---------------------------------------------------------------------

    /**
     * Hidden honeypot field. Real visitors never see or fill it; bots that
     * parse and fill every input give themselves away. Any non-empty value
     * (whitespace included) is treated as a bot.
     */
    public function renderHoneypotField(): string
    {
        $field = (string)($this->config['honeypot_field'] ?? '');
        if ($field === '') {
            return '';
        }
        $name = $this->escape($field);

        return '<div aria-hidden="true" style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;" data-lfs="honeypot">' . "\n"
            . '  <label for="' . $name . '">Leave this field empty</label>' . "\n"
            . '  <input type="text" id="' . $name . '" name="' . $name . '" value="" tabindex="-1" autocomplete="off" data-lfs="honeypot-input">' . "\n"
            . '</div>';
    }

    /**
     * Hidden, HMAC-signed render timestamp. Used to reject submissions that
     * arrive faster than a human could plausibly fill the form.
     */
    public function renderTimestampField(?int $now = null): string
    {
        $field = (string)($this->config['timestamp_field'] ?? '');
        if ($field === '') {
            return '';
        }
        $name = $this->escape($field);
        $token = $this->escape($this->createTimestampToken($now));

        return '<input type="hidden" name="' . $name . '" value="' . $token . '" data-lfs="timestamp">';
    }

    /**
     * Convenience helper: both hidden fields, ready to echo inside a <form>.
     */
    public function renderFormFields(?int $now = null): string
    {
        $parts = [];
        $honeypot = $this->renderHoneypotField();
        if ($honeypot !== '') {
            $parts[] = $honeypot;
        }
        $timestamp = $this->renderTimestampField($now);
        if ($timestamp !== '') {
            $parts[] = $timestamp;
        }

        return implode("\n", $parts);
    }

    // ---------------------------------------------------------------------
    // Timestamp tokens
    // ---------------------------------------------------------------------

    /**
     * Create a signed token for the given unix timestamp (defaults to now).
     * Format: "<unix_ts>.<first 32 hex chars of HMAC-SHA256>".
     */
    public function createTimestampToken(?int $now = null): string
    {
        $ts = (string)($now ?? time());
        $signature = substr(hash_hmac('sha256', $ts, $this->secret()), 0, 32);

        return $ts . '.' . $signature;
    }

    /**
     * Validate a token and return its age in seconds.
     *
     * @return array{ok: bool, code: string, age: int|null}
     */
    public function validateTimestampToken(string $token, ?int $now = null): array
    {
        $now = $now ?? time();
        $token = trim($token);
        if ($token === '') {
            return ['ok' => false, 'code' => self::CODE_INVALID_TIMESTAMP, 'age' => null];
        }

        $parts = explode('.', $token, 2);
        if (count($parts) !== 2 || $parts[0] === '' || !ctype_digit($parts[0]) || $parts[1] === '') {
            return ['ok' => false, 'code' => self::CODE_INVALID_TIMESTAMP, 'age' => null];
        }

        $ts = (int)$parts[0];
        $expected = substr(hash_hmac('sha256', (string)$ts, $this->secret()), 0, 32);
        if (!hash_equals($expected, $parts[1])) {
            return ['ok' => false, 'code' => self::CODE_INVALID_TIMESTAMP, 'age' => null];
        }

        $age = $now - $ts;
        if ($age < (int)$this->config['min_submit_seconds']) {
            return ['ok' => false, 'code' => self::CODE_TOO_FAST, 'age' => $age];
        }
        if ($age > (int)$this->config['max_token_age']) {
            return ['ok' => false, 'code' => self::CODE_EXPIRED_TIMESTAMP, 'age' => $age];
        }

        return ['ok' => true, 'code' => self::CODE_OK, 'age' => $age];
    }

    // ---------------------------------------------------------------------
    // Main evaluation
    // ---------------------------------------------------------------------

    /**
     * Evaluate a form submission.
     *
     * @param array<string, mixed> $input Raw submission data (e.g. $_POST).
     * @param string|null          $ip    Client IP; auto-detected from the request when null.
     * @param int|null             $now   Unix time; defaults to time().
     *
     * @return array{allowed: bool, code: string, status: int, message: string, retry_after: int|null, data: array<string, string>}
     */
    public function evaluate(array $input, ?string $ip = null, ?int $now = null): array
    {
        $now = $now ?? time();
        $ip = $this->normalizeIp($ip ?? $this->clientIp());

        // 1. Per-IP rate limit. Every request consumes a slot, including blocked ones.
        $rate = $this->consumeRateLimit($ip, $now);
        if (!$rate['allowed']) {
            return $this->blocked(self::CODE_RATE_LIMITED, ['retry_after' => $rate['retry_after']]);
        }

        // 2. Honeypot: any non-empty value (even whitespace) marks a bot.
        $honeypotField = is_string($this->config['honeypot_field']) ? $this->config['honeypot_field'] : '';
        if ($honeypotField !== '') {
            $honeypotValue = $input[$honeypotField] ?? '';
            if (is_array($honeypotValue) || is_object($honeypotValue)) {
                return $this->blocked(self::CODE_HONEYPOT);
            }
            if ((string)$honeypotValue !== '') {
                return $this->blocked(self::CODE_HONEYPOT);
            }
        }

        // 3. Submit timing: signed timestamp must be present, authentic, fresh enough
        //    to be human and not older than max_token_age.
        $timestampField = (string)($this->config['timestamp_field'] ?? '');
        if ($timestampField !== '') {
            $token = $input[$timestampField] ?? '';
            $token = is_scalar($token) ? (string)$token : '';
            $timing = $this->validateTimestampToken($token, $now);
            if (!$timing['ok']) {
                return $this->blocked($timing['code']);
            }
        }

        // 4. Duplicate lead suppression on normalized phone / email.
        $fingerprints = $this->fingerprints($input);
        $duplicateOf = $this->findDuplicate($fingerprints, $now);
        if ($duplicateOf !== null) {
            return $this->blocked(self::CODE_DUPLICATE);
        }

        // 5. Accepted. Remember the contact fingerprints for the duplicate window.
        $this->recordFingerprints($fingerprints, $now);

        return [
            'allowed' => true,
            'code' => self::CODE_OK,
            'status' => $this->statusFor(self::CODE_OK),
            'message' => $this->messageFor(self::CODE_OK),
            'retry_after' => null,
            'data' => $this->sanitizeInput($input),
        ];
    }

    /**
     * Evaluate and return the JSON-ready payload (see toPayload()).
     * Also occasionally purges expired storage entries.
     *
     * @param array<string, mixed> $input
     *
     * @return array<string, mixed>
     */
    public function handle(array $input, ?string $ip = null, ?int $now = null): array
    {
        $now = $now ?? time();
        $result = $this->evaluate($input, $ip, $now);

        $divisor = (int)$this->config['gc_divisor'];
        if ($divisor > 0 && random_int(1, $divisor) === 1) {
            $this->purgeExpired($now);
        }

        return $this->toPayload($result);
    }

    /**
     * Convert an evaluate() result into the JSON payload shape.
     *
     * @param array<string, mixed> $result
     *
     * @return array<string, mixed>
     */
    public function toPayload(array $result): array
    {
        $payload = [
            'ok' => (bool)$result['allowed'],
            'code' => (string)$result['code'],
            'message' => (string)$result['message'],
        ];
        if (isset($result['retry_after']) && $result['retry_after'] !== null) {
            $payload['retry_after'] = (int)$result['retry_after'];
        }
        if ($result['allowed']) {
            $payload['data'] = $result['data'];
        }

        return $payload;
    }

    // ---------------------------------------------------------------------
    // Sanitization helpers
    // ---------------------------------------------------------------------

    /**
     * Trim, strip control characters and limit the length of a single text value.
     *
     * @param mixed    $value
     * @param int|null $maxLength Overrides the "max_field_length" config.
     */
    public function sanitizeText($value, ?int $maxLength = null): string
    {
        $text = is_scalar($value) ? (string)$value : '';
        $text = str_replace(["\r\n", "\r"], "\n", $text);
        // Remove null bytes and ASCII control characters except tab (0x09) and newline (0x0A).
        $text = (string)preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $text);
        $text = trim($text);

        $limit = $maxLength ?? (int)$this->config['max_field_length'];
        if ($limit > 0) {
            if (function_exists('mb_substr')) {
                $text = mb_substr($text, 0, $limit, 'UTF-8');
            } elseif (strlen($text) > $limit) {
                $text = substr($text, 0, $limit);
            }
        }

        return $text;
    }

    /**
     * Sanitize a whole submission, dropping the internal shield fields and any
     * nested arrays/objects.
     *
     * @param array<string, mixed> $input
     *
     * @return array<string, string>
     */
    public function sanitizeInput(array $input): array
    {
        $skip = [];
        foreach (['honeypot_field', 'timestamp_field'] as $key) {
            $name = $this->config[$key] ?? '';
            if (is_string($name) && $name !== '') {
                $skip[] = $name;
            }
        }

        $clean = [];
        foreach ($input as $field => $value) {
            $name = (string)$field;
            if (in_array($name, $skip, true)) {
                continue;
            }
            if (is_array($value) || is_object($value)) {
                continue;
            }
            $clean[$name] = $this->sanitizeText($value);
        }

        return $clean;
    }

    /**
     * HTML-escape a value for safe output in templates.
     *
     * @param mixed $value
     */
    public function escape($value): string
    {
        return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * Reduce a phone number to digits. A leading "82" country code followed by
     * a "1" (e.g. "+82 10-1234-5678") is rewritten to the domestic "0" form so
     * the same number written in different formats matches.
     */
    public static function normalizePhone(string $phone): string
    {
        $digits = (string)preg_replace('/\D+/', '', $phone);
        if (strncmp($digits, '82', 2) === 0 && strlen($digits) >= 11 && $digits[2] === '1') {
            $digits = '0' . substr($digits, 2);
        }

        return $digits;
    }

    /**
     * Lowercase and trim an email address for fingerprinting.
     */
    public static function normalizeEmail(string $email): string
    {
        return strtolower(trim($email));
    }

    // ---------------------------------------------------------------------
    // JSON response helpers
    // ---------------------------------------------------------------------

    /**
     * Encode a payload as JSON (UTF-8, unescaped unicode and slashes).
     *
     * @param array<string, mixed> $payload
     */
    public function jsonResponse(array $payload, int $status = 200): string
    {
        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return $json === false ? '{"ok":false,"code":"error","message":"Response encoding failed."}' : $json;
    }

    /**
     * Send a JSON response with appropriate headers and stop-friendly output.
     *
     * @param array<string, mixed> $payload
     */
    public function sendJson(array $payload, int $status = 200): void
    {
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json; charset=utf-8');
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store');
        }
        echo $this->jsonResponse($payload, $status);
    }

    /**
     * Evaluate the input, send the JSON response and return the payload that was sent.
     *
     * @param array<string, mixed> $input
     *
     * @return array<string, mixed>
     */
    public function respond(array $input, ?string $ip = null, ?int $now = null): array
    {
        $result = $this->evaluate($input, $ip, $now);
        $payload = $this->toPayload($result);
        $this->sendJson($payload, (int)$result['status']);

        return $payload;
    }

    // ---------------------------------------------------------------------
    // Client IP
    // ---------------------------------------------------------------------

    /**
     * Best-effort client IP. X-Forwarded-For is only used when explicitly
     * enabled via "trust_forwarded_for" (set it only behind a trusted proxy).
     */
    public function clientIp(): string
    {
        if (!empty($this->config['trust_forwarded_for'])) {
            $forwarded = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
            if (is_string($forwarded) && $forwarded !== '') {
                $first = trim(explode(',', $forwarded)[0]);
                if (filter_var($first, FILTER_VALIDATE_IP) !== false) {
                    return $first;
                }
            }
        }
        $remote = $_SERVER['REMOTE_ADDR'] ?? '';
        if (is_string($remote) && filter_var($remote, FILTER_VALIDATE_IP) !== false) {
            return $remote;
        }

        return '0.0.0.0';
    }

    private function normalizeIp(string $ip): string
    {
        $ip = trim($ip);

        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : '0.0.0.0';
    }

    // ---------------------------------------------------------------------
    // Rate limiting (file based, sliding window)
    // ---------------------------------------------------------------------

    /**
     * @return array{allowed: bool, retry_after: int, remaining: int}
     */
    private function consumeRateLimit(string $ip, int $now): array
    {
        $max = (int)$this->config['rate_limit_max'];
        $window = (int)$this->config['rate_limit_window'];
        if ($max <= 0 || $window <= 0) {
            return ['allowed' => true, 'retry_after' => 0, 'remaining' => 0];
        }

        $path = $this->storagePath('rate', hash('sha256', $ip) . '.json');

        return $this->withLockedData($path, function (array $data) use ($now, $max, $window): array {
            $hits = [];
            if (isset($data['hits']) && is_array($data['hits'])) {
                foreach ($data['hits'] as $ts) {
                    if (is_int($ts) && $ts > $now - $window) {
                        $hits[] = $ts;
                    }
                }
            }

            if (count($hits) >= $max) {
                sort($hits);
                $retryAfter = max(1, ($hits[0] + $window) - $now);

                return [['hits' => $hits], ['allowed' => false, 'retry_after' => $retryAfter, 'remaining' => 0]];
            }

            $hits[] = $now;

            return [['hits' => $hits], ['allowed' => true, 'retry_after' => 0, 'remaining' => max(0, $max - count($hits))]];
        });
    }

    // ---------------------------------------------------------------------
    // Duplicate lead suppression
    // ---------------------------------------------------------------------

    /**
     * @param array<string, mixed> $input
     *
     * @return string[] Fingerprints such as "phone:01012345678" and "email:user@example.com".
     */
    private function fingerprints(array $input): array
    {
        $fingerprints = [];

        foreach ((array)$this->config['phone_fields'] as $field) {
            if (!is_string($field) || !isset($input[$field]) || !is_scalar($input[$field])) {
                continue;
            }
            $normalized = self::normalizePhone((string)$input[$field]);
            if (strlen($normalized) >= 7) {
                $fingerprints[] = 'phone:' . $normalized;
                break;
            }
        }

        foreach ((array)$this->config['email_fields'] as $field) {
            if (!is_string($field) || !isset($input[$field]) || !is_scalar($input[$field])) {
                continue;
            }
            $normalized = self::normalizeEmail((string)$input[$field]);
            if ($normalized !== '') {
                $fingerprints[] = 'email:' . $normalized;
                break;
            }
        }

        return array_values(array_unique($fingerprints));
    }

    /**
     * @param string[] $fingerprints
     */
    private function findDuplicate(array $fingerprints, int $now): ?string
    {
        $window = (int)$this->config['duplicate_window'];
        if ($window <= 0) {
            return null;
        }

        foreach ($fingerprints as $fingerprint) {
            $path = $this->storageDir . '/duplicates/' . hash('sha256', $fingerprint) . '.json';
            if (!is_file($path)) {
                continue;
            }
            $data = json_decode((string)@file_get_contents($path), true);
            if (!is_array($data) || !isset($data['last'])) {
                continue;
            }
            if (($now - (int)$data['last']) < $window) {
                return $fingerprint;
            }
        }

        return null;
    }

    /**
     * @param string[] $fingerprints
     */
    private function recordFingerprints(array $fingerprints, int $now): void
    {
        if ((int)$this->config['duplicate_window'] <= 0) {
            return;
        }

        foreach ($fingerprints as $fingerprint) {
            $path = $this->storagePath('duplicates', hash('sha256', $fingerprint) . '.json');
            $this->withLockedData($path, function (array $data) use ($now): array {
                $data['last'] = $now;
                $data['count'] = isset($data['count']) ? (int)$data['count'] + 1 : 1;

                return [$data, null];
            });
        }
    }

    // ---------------------------------------------------------------------
    // Storage maintenance
    // ---------------------------------------------------------------------

    /**
     * Delete rate-limit and duplicate entries that have fully expired.
     *
     * @return int Number of files removed.
     */
    public function purgeExpired(?int $now = null): int
    {
        $now = $now ?? time();
        $removed = 0;

        $rateWindow = (int)$this->config['rate_limit_window'];
        $rateDir = $this->storageDir . '/rate';
        if ($rateWindow > 0 && is_dir($rateDir)) {
            foreach ((array)glob($rateDir . '/*.json') as $file) {
                $data = json_decode((string)@file_get_contents($file), true);
                $latest = 0;
                if (is_array($data) && isset($data['hits']) && is_array($data['hits'])) {
                    foreach ($data['hits'] as $ts) {
                        if (is_int($ts) && $ts > $latest) {
                            $latest = $ts;
                        }
                    }
                }
                if (($latest + $rateWindow) <= $now && @unlink($file)) {
                    $removed++;
                }
            }
        }

        $dupWindow = (int)$this->config['duplicate_window'];
        $dupDir = $this->storageDir . '/duplicates';
        if ($dupWindow > 0 && is_dir($dupDir)) {
            foreach ((array)glob($dupDir . '/*.json') as $file) {
                $data = json_decode((string)@file_get_contents($file), true);
                $last = is_array($data) && isset($data['last']) ? (int)$data['last'] : 0;
                if (($last + $dupWindow) <= $now && @unlink($file)) {
                    $removed++;
                }
            }
        }

        return $removed;
    }

    private function storagePath(string $bucket, string $fileName): string
    {
        $dir = $this->storageDir . '/' . $bucket;
        $this->ensureStorage();
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }

        return $dir . '/' . $fileName;
    }

    private function ensureStorage(): void
    {
        if (!is_dir($this->storageDir)) {
            @mkdir($this->storageDir, 0775, true);
        }
        foreach (['rate', 'duplicates'] as $bucket) {
            $dir = $this->storageDir . '/' . $bucket;
            if (!is_dir($dir)) {
                @mkdir($dir, 0775, true);
            }
        }
        // Best-effort protection for Apache installs where storage lives under the webroot.
        $htaccess = $this->storageDir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents($htaccess, "Require all denied\nDeny from all\n");
        }
        $index = $this->storageDir . '/index.html';
        if (!is_file($index)) {
            @file_put_contents($index, '');
        }
    }

    /**
     * Read-modify-write a JSON file under an exclusive lock.
     *
     * The callback receives the decoded data and must return [newData, value].
     *
     * @param array<string, mixed> $data
     *
     * @return mixed
     */
    private function withLockedData(string $path, callable $callback)
    {
        $handle = @fopen($path, 'c+');
        if ($handle === false) {
            throw new \RuntimeException('LeadFormShield: unable to open storage file "' . $path . '". Check directory permissions.');
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new \RuntimeException('LeadFormShield: unable to lock storage file "' . $path . '".');
            }

            rewind($handle);
            $raw = stream_get_contents($handle);
            $data = ($raw !== false && $raw !== '') ? json_decode($raw, true) : [];
            if (!is_array($data)) {
                $data = [];
            }

            $result = $callback($data);
            $newData = is_array($result) && array_key_exists(0, $result) ? $result[0] : $data;
            $value = is_array($result) && array_key_exists(1, $result) ? $result[1] : null;

            $encoded = json_encode($newData, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            rewind($handle);
            ftruncate($handle, 0);
            fwrite($handle, $encoded === false ? '{}' : $encoded);
            fflush($handle);
            flock($handle, LOCK_UN);

            return $value;
        } finally {
            fclose($handle);
        }
    }

    // ---------------------------------------------------------------------
    // Secret / messages / statuses
    // ---------------------------------------------------------------------

    /**
     * HMAC secret. Uses the configured "secret" when present; otherwise a
     * random 64-hex-character key is created once in storage/secret.key.
     */
    private function secret(): string
    {
        $configured = $this->config['secret'] ?? null;
        if (is_string($configured) && $configured !== '') {
            return $configured;
        }
        if ($this->secretValue !== null) {
            return $this->secretValue;
        }

        $this->ensureStorage();
        $path = $this->storageDir . '/secret.key';

        $handle = @fopen($path, 'c+');
        if ($handle !== false) {
            try {
                if (flock($handle, LOCK_EX)) {
                    rewind($handle);
                    $existing = trim((string)stream_get_contents($handle));
                    if (strlen($existing) >= 32) {
                        $this->secretValue = $existing;

                        return $existing;
                    }
                    $value = bin2hex(random_bytes(32));
                    rewind($handle);
                    ftruncate($handle, 0);
                    fwrite($handle, $value);
                    fflush($handle);
                    @chmod($path, 0600);
                    $this->secretValue = $value;

                    return $value;
                }
            } finally {
                flock($handle, LOCK_UN);
                fclose($handle);
            }
        }

        // Last resort when the storage directory is not writable: process-local key.
        if ($this->secretValue === null) {
            $this->secretValue = bin2hex(random_bytes(32));
        }

        return $this->secretValue;
    }

    private function messageFor(string $code): string
    {
        $overrides = $this->config['messages'] ?? [];
        if (is_array($overrides) && isset($overrides[$code]) && is_string($overrides[$code])) {
            return $overrides[$code];
        }

        return self::DEFAULT_MESSAGES[$code] ?? 'Submission rejected.';
    }

    private function statusFor(string $code): int
    {
        $overrides = $this->config['statuses'] ?? [];
        if (is_array($overrides) && isset($overrides[$code]) && is_int($overrides[$code])) {
            return $overrides[$code];
        }

        return self::DEFAULT_STATUSES[$code] ?? 400;
    }

    /**
     * @param array<string, mixed> $extra
     *
     * @return array{allowed: bool, code: string, status: int, message: string, retry_after: int|null, data: array<string, string>}
     */
    private function blocked(string $code, array $extra = []): array
    {
        return [
            'allowed' => false,
            'code' => $code,
            'status' => $this->statusFor($code),
            'message' => $this->messageFor($code),
            'retry_after' => isset($extra['retry_after']) ? (int)$extra['retry_after'] : null,
            'data' => [],
        ];
    }
}
