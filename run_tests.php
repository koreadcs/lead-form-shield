<?php
/**
 * LeadFormShield - self-contained test suite.
 *
 * Usage: php tests/run_tests.php
 * Exits with code 0 when every check passes, 1 otherwise.
 */

declare(strict_types=1);

require __DIR__ . '/../src/LeadFormShield.php';

use LeadFormShield\LeadFormShield;

$results = ['passed' => 0, 'failed' => 0];
$seq = 0;

function check(bool $condition, string $label, string $detail = ''): void
{
    global $results;
    if ($condition) {
        $results['passed']++;
        echo "  PASS  {$label}\n";
    } else {
        $results['failed']++;
        echo "  FAIL  {$label}" . ($detail !== '' ? " -- {$detail}" : '') . "\n";
    }
}

function section(string $title): void
{
    echo "\n[{$title}]\n";
}

function removeDir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach ((array)scandir($dir) as $entry) {
        if ($entry === '.' || $entry === '..' || $entry === false) {
            continue;
        }
        $path = $dir . '/' . $entry;
        if (is_dir($path)) {
            removeDir($path);
        } else {
            @unlink($path);
        }
    }
    @rmdir($dir);
}

/**
 * Build a submission with a fresh phone/email unless overridden.
 */
function submission(LeadFormShield $shield, int $now, int $age = 10, array $overrides = []): array
{
    global $seq;
    $seq++;
    $base = [
        'name' => 'Jane Doe',
        'email' => 'lead' . $seq . '@example.com',
        'phone' => sprintf('010-5555-%04d', $seq),
        'message' => 'Hello, I would like a quote.',
        'website' => '',
        '_lfs_ts' => $shield->createTimestampToken($now - $age),
    ];

    return array_merge($base, $overrides);
}

$storage = sys_get_temp_dir() . '/lfs-test-' . bin2hex(random_bytes(4));
$now = 1767000000;

$config = [
    'honeypot_field' => 'website',
    'timestamp_field' => '_lfs_ts',
    'min_submit_seconds' => 3,
    'max_token_age' => 7200,
    'rate_limit_max' => 5,
    'rate_limit_window' => 3600,
    'duplicate_window' => 1800,
    'phone_fields' => ['phone'],
    'email_fields' => ['email'],
    'max_field_length' => 2000,
    'secret' => 'unit-test-secret-key-0123456789abcdef',
    'gc_divisor' => 0,
    'messages' => [],
    'statuses' => [],
];

$shield = new LeadFormShield($config, $storage);

echo "LeadFormShield test suite\n";
echo "PHP " . PHP_VERSION . ", storage: {$storage}\n";

// -------------------------------------------------------------------------
section('Normal submission');

$result = $shield->evaluate(submission($shield, $now, 10), '198.51.100.1', $now);
check($result['allowed'] === true, 'valid submission is allowed');
check($result['code'] === LeadFormShield::CODE_OK, 'code is "ok"', var_export($result['code'], true));
check($result['status'] === 200, 'status is 200');
check($result['data']['name'] === 'Jane Doe', 'sanitized data is returned');
check(!array_key_exists('website', $result['data']), 'honeypot field is stripped from data');
check(!array_key_exists('_lfs_ts', $result['data']), 'timestamp field is stripped from data');

// -------------------------------------------------------------------------
section('Honeypot');

$result = $shield->evaluate(submission($shield, $now, 10, ['website' => 'http://spam.example']), '198.51.100.2', $now);
check($result['allowed'] === false, 'filled honeypot is rejected');
check($result['code'] === LeadFormShield::CODE_HONEYPOT, 'code is "honeypot"');
check($result['status'] === 400, 'status is 400');

$result = $shield->evaluate(submission($shield, $now, 10, ['website' => '   ']), '198.51.100.3', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_HONEYPOT, 'whitespace-only honeypot is rejected');

$result = $shield->evaluate(submission($shield, $now, 10, ['website' => ['x']]), '198.51.100.4', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_HONEYPOT, 'array honeypot value is rejected');

// -------------------------------------------------------------------------
section('Submit timing');

$result = $shield->evaluate(submission($shield, $now, 1), '198.51.100.5', $now);
check($result['allowed'] === false, 'bot submitting after 1s is rejected');
check($result['code'] === LeadFormShield::CODE_TOO_FAST, 'code is "too_fast"');
check($result['status'] === 400, 'status is 400');

$result = $shield->evaluate(submission($shield, $now, 0), '198.51.100.6', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_TOO_FAST, 'submission at age 0s is "too_fast"');

$result = $shield->evaluate(submission($shield, $now, -30), '198.51.100.7', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_TOO_FAST, 'future-dated token is "too_fast"');

$result = $shield->evaluate(submission($shield, $now, 3), '198.51.100.8', $now);
check($result['allowed'] === true, 'submission at exactly min_submit_seconds (3s) is allowed');

$input = submission($shield, $now, 10);
$parts = explode('.', $input['_lfs_ts']);
$input['_lfs_ts'] = ((int)$parts[0] - 60) . '.' . $parts[1];
$result = $shield->evaluate($input, '198.51.100.9', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_INVALID_TIMESTAMP, 'tampered timestamp is rejected as "invalid_timestamp"');

$input = submission($shield, $now, 10);
unset($input['_lfs_ts']);
$result = $shield->evaluate($input, '198.51.100.10', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_INVALID_TIMESTAMP, 'missing timestamp is rejected as "invalid_timestamp"');

$result = $shield->evaluate(submission($shield, $now, 7201), '198.51.100.11', $now);
check($result['allowed'] === false && $result['code'] === LeadFormShield::CODE_EXPIRED_TIMESTAMP, 'token older than max_token_age is "expired_timestamp"');

// -------------------------------------------------------------------------
section('Rate limiting');

$ip = '203.0.113.77';
for ($i = 1; $i <= 5; $i++) {
    $r = $shield->evaluate(submission($shield, $now, 10), $ip, $now);
    check($r['allowed'] === true, "request {$i} within limit is allowed");
}
$blocked = $shield->evaluate(submission($shield, $now, 10), $ip, $now);
check($blocked['allowed'] === false, '6th request from same IP is blocked');
check($blocked['code'] === LeadFormShield::CODE_RATE_LIMITED, 'code is "rate_limited"');
check($blocked['status'] === 429, 'status is 429');
check($blocked['retry_after'] === 3600, 'retry_after equals the window (3600s)', var_export($blocked['retry_after'], true));

$otherIp = $shield->evaluate(submission($shield, $now, 10), '203.0.113.78', $now);
check($otherIp['allowed'] === true, 'a different IP is not affected by the rate limit');

$laterNow = $now + 3600;
$recovered = $shield->evaluate(submission($shield, $laterNow, 10), $ip, $laterNow);
check($recovered['allowed'] === true, 'same IP is allowed again after the window passes');

// -------------------------------------------------------------------------
section('Duplicate lead suppression');

$dupIp = '203.0.113.90';
$first = $shield->evaluate(submission($shield, $now, 10, [
    'phone' => '010-1234-5678',
    'email' => 'dup-phone-first@example.com',
]), $dupIp, $now);
check($first['allowed'] === true, 'first submission with phone 010-1234-5678 is allowed');

$second = $shield->evaluate(submission($shield, $now + 60, 10, [
    'phone' => '01012345678',
    'email' => 'dup-phone-second@example.com',
]), $dupIp, $now + 60);
check($second['allowed'] === false && $second['code'] === LeadFormShield::CODE_DUPLICATE, 'same phone without dashes within window is "duplicate"');
check($second['status'] === 409, 'duplicate status is 409');

$third = $shield->evaluate(submission($shield, $now + 120, 10, [
    'phone' => '+82 10-1234-5678',
    'email' => 'dup-phone-third@example.com',
]), $dupIp, $now + 120);
check($third['allowed'] === false && $third['code'] === LeadFormShield::CODE_DUPLICATE, 'same phone in +82 format within window is "duplicate"');

$afterWindow = $shield->evaluate(submission($shield, $now + 1801, 10, [
    'phone' => '010-1234-5678',
    'email' => 'dup-phone-fourth@example.com',
]), $dupIp, $now + 1801);
check($afterWindow['allowed'] === true, 'same phone after duplicate_window passes is allowed again');

$emailIp = '203.0.113.91';
$first = $shield->evaluate(submission($shield, $now, 10, [
    'phone' => '010-9000-0001',
    'email' => 'CaseTest@Example.com',
]), $emailIp, $now);
check($first['allowed'] === true, 'first submission with email CaseTest@Example.com is allowed');

$second = $shield->evaluate(submission($shield, $now + 30, 10, [
    'phone' => '010-9000-0002',
    'email' => 'casetest@example.com',
]), $emailIp, $now + 30);
check($second['allowed'] === false && $second['code'] === LeadFormShield::CODE_DUPLICATE, 'same email (case-insensitive) with different phone is "duplicate"');

$noContact = $shield->evaluate(submission($shield, $now, 10, [
    'phone' => '',
    'email' => '',
]), '203.0.113.92', $now);
check($noContact['allowed'] === true, 'submission without phone/email skips duplicate suppression');

// -------------------------------------------------------------------------
section('Sanitization and escaping');

check($shield->sanitizeText("  hello\x00\x07 world\r\nline2  ") === "hello world\nline2", 'sanitizeText trims and strips control characters', var_export($shield->sanitizeText("  hello\x00\x07 world\r\nline2  "), true));
check($shield->sanitizeText('abcdefghij', 4) === 'abcd', 'sanitizeText enforces max length');
check($shield->sanitizeText('한글테스트문자열', 4) === '한글테스', 'sanitizeText truncates multibyte text correctly', var_export($shield->sanitizeText('한글테스트문자열', 4), true));
check($shield->sanitizeText(['not', 'scalar']) === '', 'sanitizeText returns empty string for non-scalar input');

$escaped = $shield->escape('<script>alert("x")</script>');
check($escaped === '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;', 'escape() HTML-escapes special characters', $escaped);
check($shield->escape("Tom & Jerry's") === 'Tom &amp; Jerry&#039;s', 'escape() escapes ampersand and single quote');

$clean = $shield->sanitizeInput([
    'name' => '  Jane  ',
    'phone' => '010-1111-2222',
    'website' => 'spam',
    '_lfs_ts' => '123.abc',
    'nested' => ['a' => 'b'],
]);
check($clean === ['name' => 'Jane', 'phone' => '010-1111-2222'], 'sanitizeInput keeps public fields only and trims values', var_export($clean, true));

check(LeadFormShield::normalizePhone('010-1234-5678') === '01012345678', 'normalizePhone strips separators');
check(LeadFormShield::normalizePhone('+82 10-1234-5678') === '01012345678', 'normalizePhone converts +82 10 format');
check(LeadFormShield::normalizePhone('010.1234.5678') === '01012345678', 'normalizePhone handles dots');
check(LeadFormShield::normalizeEmail('  User@Example.COM ') === 'user@example.com', 'normalizeEmail lowercases and trims');

// -------------------------------------------------------------------------
section('Form rendering and JSON helpers');

$fields = $shield->renderFormFields($now);
check(strpos($fields, 'name="website"') !== false, 'renderFormFields includes the honeypot input');
check(strpos($fields, 'data-lfs="honeypot-input"') !== false, 'honeypot input carries data-lfs marker');
check(strpos($fields, 'name="_lfs_ts"') !== false, 'renderFormFields includes the timestamp input');
check(strpos($fields, 'value="' . $shield->createTimestampToken($now) . '"') !== false, 'timestamp field holds the signed token for the given time');

$allowed = $shield->evaluate(submission($shield, $now, 10), '198.51.100.20', $now);
$payload = $shield->toPayload($allowed);
check($payload['ok'] === true && $payload['code'] === 'ok' && isset($payload['data']['name']), 'toPayload for allowed result contains ok, code and data');
check(!isset($payload['retry_after']), 'allowed payload has no retry_after');

$limitedShield = new LeadFormShield(array_merge($config, ['rate_limit_max' => 1, 'rate_limit_window' => 600]), $storage . '-limited');
$limitedShield->evaluate(submission($limitedShield, $now, 10), '198.51.100.21', $now);
$limited = $limitedShield->evaluate(submission($limitedShield, $now, 10), '198.51.100.21', $now);
$limitedPayload = $limitedShield->toPayload($limited);
check($limitedPayload['ok'] === false && $limitedPayload['code'] === 'rate_limited' && $limitedPayload['retry_after'] === 600, 'toPayload for rate-limited result includes retry_after');

$json = $shield->jsonResponse(['ok' => true, 'message' => '안녕하세요', 'url' => 'https://example.com/a/b']);
$decoded = json_decode($json, true);
check(is_array($decoded) && $decoded['message'] === '안녕하세요', 'jsonResponse returns valid UTF-8 JSON');
check(strpos($json, '안녕하세요') !== false, 'jsonResponse keeps unicode unescaped');
check(strpos($json, 'https://example.com/a/b') !== false, 'jsonResponse keeps slashes unescaped');

$handled = $shield->handle(submission($shield, $now, 10), '198.51.100.22', $now);
check($handled['ok'] === true && $handled['code'] === 'ok', 'handle() returns the JSON-ready payload');

// -------------------------------------------------------------------------
section('Secret handling and storage');

$storage2 = $storage . '-secret';
$autoShield = new LeadFormShield(['min_submit_seconds' => 0], $storage2);
$token = $autoShield->createTimestampToken($now);
check(is_file($storage2 . '/secret.key'), 'secret.key is generated when no secret is configured');
$autoShield2 = new LeadFormShield(['min_submit_seconds' => 0], $storage2);
check($autoShield2->validateTimestampToken($token, $now + 5)['ok'] === true, 'a second instance reuses the stored secret');
check(is_file($storage . '/.htaccess'), 'storage/.htaccess is created');
check(is_file($storage . '/index.html'), 'storage/index.html is created');
check(is_dir($storage . '/rate') && is_dir($storage . '/duplicates'), 'storage subdirectories exist');

// -------------------------------------------------------------------------
section('Purge expired entries');

$purgedNow = $shield->purgeExpired($now);
check($purgedNow === 0, 'purgeExpired at current time removes nothing');
$purgedFuture = $shield->purgeExpired($now + 1000000);
check($purgedFuture > 0, 'purgeExpired far in the future removes expired files', var_export($purgedFuture, true));
check(count((array)glob($storage . '/rate/*.json')) === 0, 'rate files are removed after expiry');
check(count((array)glob($storage . '/duplicates/*.json')) === 0, 'duplicate files are removed after expiry');

// -------------------------------------------------------------------------
removeDir($storage);
removeDir($storage . '-limited');
removeDir($storage2);

echo "\n----------------------------------------\n";
echo sprintf("Passed: %d, Failed: %d\n", $results['passed'], $results['failed']);
exit($results['failed'] === 0 ? 0 : 1);
