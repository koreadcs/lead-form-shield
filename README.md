# LeadFormShield

A tiny, zero-dependency PHP library that sits in front of a contact or inquiry form and filters out the noise: bots that fill every field, scripts that submit instantly, floods from a single IP, and accidental duplicate submissions.

No Composer packages, no database, no JavaScript required — just one PHP file (`src/LeadFormShield.php`) and a writable storage directory.

## The problem

Small business websites, landing pages and portfolio sites get more contact-form spam than real leads. Most of it comes from simple scripts:

- bots that crawl a page, fill every input they find and POST the form;
- scripts that submit milliseconds after loading the page;
- a single IP hammering the same form dozens of times;
- double clicks or impatient visitors sending the same phone number or email.

Full-blown anti-spam services (CAPTCHA, WAFs, SaaS form backends) solve this, but they add accounts, costs, third-party scripts and privacy questions. LeadFormShield is the small, self-hosted layer for projects that just want the obvious junk filtered before the lead reaches the inbox or spreadsheet.

## Features

| Check | What it does |
| --- | --- |
| Honeypot | Renders an invisible input real visitors never see; any non-empty value marks a bot. |
| Signed submit timing | A hidden, HMAC-signed render timestamp rejects submissions faster than `min_submit_seconds` and forms left open longer than `max_token_age`. |
| IP rate limiting | File-based sliding window per IP (default: 5 requests / hour), with `retry_after` on rejection. |
| Duplicate lead suppression | Normalizes phone numbers (separators, `+82 10…` format) and emails (case), then blocks the same contact within a time window. |
| Input sanitization | Trims, strips control characters, limits field length and drops nested payloads. |
| HTML escaping | `escape()` helper for rendering submitted values safely back into templates. |
| JSON response helper | `jsonResponse()`, `sendJson()` and `respond()` produce a consistent `{ok, code, message, data}` payload. |

All state is stored as small JSON files under a `storage/` directory with exclusive file locks — no database, no cron required (expired entries are purged opportunistically or via `purgeExpired()`).

## Requirements

- PHP 7.4 or newer (also runs on PHP 8.x; the test suite was run on PHP 8.3.31).
- A writable storage directory (defaults to `<package>/storage`).
- Standard PHP library only — no extensions beyond what ships with a typical PHP build (uses `json`, `hash`, `pcre`).

## Installation

Copy `src/LeadFormShield.php` into your project, or clone this repository:

```bash
git clone https://github.com/koreadcs/lead-form-shield.git
```

There is no build step and nothing to install.

## Quick start

### 1. Render the form

```php
<?php
require __DIR__ . '/lead-form-shield/src/LeadFormShield.php';

use LeadFormShield\LeadFormShield;

$shield = new LeadFormShield();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $result = $shield->evaluate($_POST);

    if (!$result['allowed']) {
        $shield->sendJson($shield->toPayload($result), $result['status']);
        exit;
    }

    $lead = $result['data']; // trimmed, length-limited text fields
    // ... store the lead or email it to the site owner ...

    $shield->sendJson($shield->toPayload($result), 200);
    exit;
}
?>
<form method="post" action="">
    <input type="text" name="name" required>
    <input type="email" name="email" required>
    <input type="tel" name="phone" required>
    <textarea name="message" required></textarea>

    <?= $shield->renderFormFields() /* honeypot + signed timestamp */ ?>

    <button type="submit">Send</button>
</form>
```

A complete, runnable example with styling and a fetch-based JSON display is in [`examples/basic_usage.php`](examples/basic_usage.php):

```bash
php -S localhost:8000 -t examples examples/basic_usage.php
# open http://localhost:8000/basic_usage.php
```

### 2. What the browser sends

`renderFormFields()` outputs two hidden blocks:

```html
<div aria-hidden="true" style="position:absolute;left:-9999px;..." data-lfs="honeypot">
  <label for="website">Leave this field empty</label>
  <input type="text" id="website" name="website" value="" tabindex="-1" autocomplete="off" data-lfs="honeypot-input">
</div>
<input type="hidden" name="_lfs_ts" value="1767000000.5f0c..." data-lfs="timestamp">
```

The `_lfs_ts` value is `<unix timestamp>.<truncated HMAC-SHA256>`. Without the correct signature (see `secret` below), a timestamp cannot be forged, so bots cannot simply reset it.

### 3. Reading the result

```php
$result = $shield->evaluate($_POST);

// Allowed
// [
//   'allowed' => true,
//   'code' => 'ok',
//   'status' => 200,
//   'message' => 'Thank you. Your submission has been received.',
//   'retry_after' => null,
//   'data' => ['name' => 'Jane', 'email' => 'jane@example.com', ...],
// ]

// Blocked
// [
//   'allowed' => false,
//   'code' => 'duplicate',
//   'status' => 409,
//   'message' => 'We have already received a recent submission with these contact details.',
//   'retry_after' => null,
//   'data' => [],
// ]
```

`toPayload($result)` turns it into the JSON shape `{"ok": bool, "code": string, "message": string, "data"?: object, "retry_after"?: int}`. `handle()` evaluates and returns that payload in one call; `respond()` also sends it with the right HTTP status and headers.

## Response codes

| `code` | HTTP status | Meaning |
| --- | --- | --- |
| `ok` | 200 | Accepted. |
| `honeypot` | 400 | Honeypot field was filled. |
| `too_fast` | 400 | Submitted faster than `min_submit_seconds` (or token timestamp is in the future). |
| `invalid_timestamp` | 400 | Timestamp field missing or signature invalid. |
| `expired_timestamp` | 400 | Form older than `max_token_age`; visitor should reload the page. |
| `rate_limited` | 429 | Too many requests from this IP; payload includes `retry_after` (seconds). |
| `duplicate` | 409 | Same phone or email already submitted within `duplicate_window`. |

Messages and status codes can be overridden with the `messages` and `statuses` config arrays.

## Configuration

Pass an array to the constructor: `new LeadFormShield([...], '/path/to/storage')`.

| Key | Default | Description |
| --- | --- | --- |
| `honeypot_field` | `'website'` | Name of the honeypot input. Set to `''` or `null` to disable. |
| `timestamp_field` | `'_lfs_ts'` | Name of the hidden timing field. Set to `''` to disable timing checks entirely. |
| `min_submit_seconds` | `3` | Minimum plausible time between form render and submit. |
| `max_token_age` | `7200` | Maximum token age in seconds (default 2 hours). |
| `rate_limit_max` | `5` | Requests allowed per IP per window. `0` disables rate limiting. |
| `rate_limit_window` | `3600` | Rate-limit window in seconds. |
| `duplicate_window` | `1800` | Seconds during which the same phone/email is considered a duplicate. `0` disables the check. |
| `phone_fields` | `['phone']` | Field names checked for duplicate phone numbers (first non-empty one is used). |
| `email_fields` | `['email']` | Field names checked for duplicate emails (first non-empty one is used). |
| `max_field_length` | `2000` | Maximum length per field after sanitization. |
| `secret` | `null` | HMAC key for timestamp tokens. When `null`, a random key is generated once and stored in `storage/secret.key`. |
| `trust_forwarded_for` | `false` | Use the first `X-Forwarded-For` IP instead of `REMOTE_ADDR`. Enable only behind a trusted reverse proxy. |
| `gc_divisor` | `100` | `handle()` purges expired entries with a 1/N chance. `0` disables automatic purging. |
| `messages` | `[]` | Map of response `code` => message string. |
| `statuses` | `[]` | Map of response `code` => HTTP status int. |

## How it works

1. **Rate limit first.** Every request (even a blocked one) consumes a slot for the client IP, so a flooding bot also gets throttled by the 429 path.
2. **Honeypot.** If the configured honeypot field is present and non-empty, the submission is rejected.
3. **Signed timing.** The hidden field must contain a valid `<timestamp>.<hmac>` pair, at least `min_submit_seconds` old and no older than `max_token_age`.
4. **Duplicate check.** Phone digits are normalized (`010-1234-5678`, `01012345678`, `+82 10-1234-5678` all become `01012345678`) and emails are lowercased. If a fingerprint was accepted within `duplicate_window`, the request is rejected as `duplicate`.
5. **Accepted.** Fingerprints are recorded and `sanitizeInput()` returns clean fields (the shield's own hidden fields and any nested arrays are removed).

## Storage and security notes

```
storage/
├── .htaccess           # best-effort deny for Apache installs
├── index.html          # empty, prevents directory listing on some servers
├── secret.key          # generated HMAC key (0600) when no secret is configured
├── rate/<sha256>.json  # sliding-window request timestamps per IP
└── duplicates/<sha256>.json  # last-seen timestamp per phone/email fingerprint
```

- Keep `storage/` outside your web root when possible (e.g. `new LeadFormShield([], '/var/app-data/lead-form-shield')`). With Nginx, add `location ^~ /storage/ { deny all; }` if it must live under the web root.
- Raw IPs, phone numbers and emails are never written to disk — only their SHA-256 hashes.
- The storage directory must be writable by the PHP process.
- Rate limiting and duplicate tracking are per-server file state; they are not shared across multiple web servers.
- LeadFormShield reduces obvious automated spam. It is not a WAF, a CAPTCHA, or a content-based spam classifier — pair it with one when you expect targeted abuse.

## Running the tests

The repository ships with a self-contained test script (no PHPUnit needed):

```bash
php tests/run_tests.php
```

It covers: a normal submission, honeypot (filled, whitespace, array), submit timing (too fast, boundary, future-dated, tampered, missing, expired), IP rate limiting (limits, isolation, recovery), duplicate phone/email suppression and window expiry, sanitization/escaping, phone/email normalization, form rendering, JSON helpers, secret generation and storage, and expiry purging.

Last run on PHP 8.3.31:

```
Passed: 70, Failed: 0
```

The script exits `0` when everything passes and `1` otherwise, so it can be wired into CI as-is.

## Limitations

- File-based counters assume a single server and a local filesystem (NFS with reliable `flock` works, but is untested).
- There is no JavaScript challenge and no CAPTCHA; a determined human spammer is not stopped by a honeypot.
- The timing token only proves the form was rendered at least `min_submit_seconds` ago; it does not prove the submission came from a real browser.
- Duplicate detection only covers the phone/email fields you configure.

## Roadmap

- [ ] Pluggable storage adapters (SQLite, APCu, Redis)
- [ ] Per-form policies (one shield instance, several forms with different limits)
- [ ] Message presets for Korean, Japanese and other locales
- [ ] Optional lightweight request log for reviewing blocked attempts
- [ ] Composer package metadata (`composer.json`) once the API stabilizes

## Contributing

Issues and pull requests are welcome. Please run `php tests/run_tests.php` before opening a PR and keep the library dependency-free.

## License

[MIT](LICENSE) © 2026 Yunyeoung Kim

---

## 한국어 요약

**LeadFormShield**는 문의·상담 폼 앞에 붙여 스팸을 걸러 주는 의존성 없는 단일 PHP 클래스입니다(PHP 7.4+, 데이터베이스·Composer 불필요).

- **허니팟**: 사람에게는 보이지 않는 입력칸을 채운 봇을 차단합니다.
- **제출 시간 검증**: HMAC 서명이 들어간 숨김 타임스탬프로, 너무 빠른 제출(`min_submit_seconds`)과 너무 오래 열어 둔 폼(`max_token_age`)을 걸러냅니다.
- **IP 레이트리밋**: 파일 기반 슬라이딩 윈도우로 같은 IP의 반복 요청을 제한하고, 차단 시 `retry_after`(초)를 알려 줍니다.
- **중복 접수 차단**: 전화번호(`010-1234-5678`, `01012345678`, `+82 10-1234-5678` 모두 동일하게 정규화)와 이메일(대소문자 무시)이 정해진 시간 안에 다시 들어오면 막습니다.
- **입력 정제·이스케이프**: 트림, 제어문자 제거, 길이 제한, HTML 이스케이프 헬퍼를 제공합니다.
- **JSON 응답 헬퍼**: `{ok, code, message, data}` 형태의 일관된 응답을 만들어 줍니다.

### 사용법

```php
$shield = new LeadFormShield();
// 폼 안에 <?= $shield->renderFormFields() ?> 출력
// POST 처리
$result = $shield->evaluate($_POST);
if (!$result['allowed']) {
    $shield->sendJson($shield->toPayload($result), $result['status']);
    exit;
}
$lead = $result['data']; // 정제된 입력값
```

### 테스트

```bash
php tests/run_tests.php
# Passed: 70, Failed: 0
```

저장소·설정·한계 등 자세한 내용은 위 영문 본문을 참고하세요. 라이선스는 MIT입니다.
