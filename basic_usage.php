<?php
/**
 * LeadFormShield - basic usage example.
 *
 * Run it locally with the PHP built-in server:
 *
 *     php -S localhost:8000 -t examples examples/basic_usage.php
 *
 * Then open http://localhost:8000/basic_usage.php in a browser.
 */

declare(strict_types=1);

require __DIR__ . '/../src/LeadFormShield.php';

use LeadFormShield\LeadFormShield;

// The default config works out of the box. Storage goes to <package>/storage.
$shield = new LeadFormShield([
    'honeypot_field' => 'website',
    'min_submit_seconds' => 3,
    'rate_limit_max' => 5,
    'rate_limit_window' => 3600,
    'duplicate_window' => 1800,
    'phone_fields' => ['phone'],
    'email_fields' => ['email'],
]);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $result = $shield->evaluate($_POST);

    if (!$result['allowed']) {
        // Blocked: honeypot, too_fast, invalid/expired timestamp, rate_limited or duplicate.
        $shield->sendJson($shield->toPayload($result), $result['status']);
        exit;
    }

    // Accepted. $lead holds trimmed and length-limited text fields.
    $lead = $result['data'];

    // In a real application you would store the lead or send a notification here, e.g.:
    //   mail('owner@example.com', 'New inquiry', "Name: {$lead['name']}\nPhone: {$lead['phone']}\nMessage: {$lead['message']}");
    // Always escape values that are rendered back into HTML:
    //   echo $shield->escape($lead['name']);

    $shield->sendJson($shield->toPayload($result), 200);
    exit;
}

?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>LeadFormShield - basic example</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 560px; margin: 40px auto; padding: 0 16px; color: #1f2937; }
        form { display: grid; gap: 14px; }
        label { display: grid; gap: 6px; font-size: 14px; }
        input, textarea { font: inherit; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; }
        button { font: inherit; padding: 12px 16px; border: 0; border-radius: 8px; background: #111827; color: #fff; cursor: pointer; }
        pre { background: #f1f5f9; padding: 14px; border-radius: 8px; white-space: pre-wrap; min-height: 20px; }
    </style>
</head>
<body>
    <h1>Request a callback</h1>

    <form id="inquiry-form" method="post" action="">
        <label>
            Name
            <input type="text" name="name" required maxlength="80">
        </label>
        <label>
            Email
            <input type="email" name="email" required maxlength="120">
        </label>
        <label>
            Phone
            <input type="tel" name="phone" required maxlength="30">
        </label>
        <label>
            Message
            <textarea name="message" rows="4" required maxlength="1000"></textarea>
        </label>

        <?= $shield->renderFormFields() /* honeypot + signed render timestamp */ ?>

        <button type="submit">Send</button>
    </form>

    <h2>JSON response</h2>
    <pre id="output">Submit the form to see the result.</pre>

    <script>
        // Optional progressive enhancement: submit with fetch and show the JSON response.
        // Without JavaScript the form posts normally and the browser displays the JSON.
        document.getElementById('inquiry-form').addEventListener('submit', async function (event) {
            event.preventDefault();
            const output = document.getElementById('output');
            try {
                const response = await fetch(this.action || window.location.href, {
                    method: 'POST',
                    body: new FormData(this),
                    headers: { 'Accept': 'application/json' }
                });
                const payload = await response.json();
                output.textContent = JSON.stringify(payload, null, 2);
            } catch (error) {
                output.textContent = 'Request failed: ' + error;
            }
        });
    </script>
</body>
</html>
