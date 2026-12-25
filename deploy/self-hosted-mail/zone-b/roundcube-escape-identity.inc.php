<?php
/**
 * TorchLink Zone-B Break-Glass Roundcube Identity Initialization & Lock
 *
 * Mounted read-only at `/var/roundcube/config/escape-identity.inc.php`.
 * Guarantees (fail-closed):
 * 1. Strictly validates `ZONE_B_ALLOWED_FROM_ADDRESS` and `ZONE_B_DUTY_MAILBOX`
 *    using both `filter_var(..., FILTER_VALIDATE_EMAIL)` and anchored RFC-safe regex
 *    (with `/D` modifier so trailing newlines/whitespace are rejected).
 * 2. Performs exact byte-for-byte verification of `/tmp/torchlink-roundcube-virtuser.txt`
 *    against `"$allowedFrom $dutyMailbox\n"` (no blank lines, no case folding, no drift).
 * 3. Enables Roundcube built-in `virtuser_file` plugin and enforces `identities_level >= 3`.
 */

$emailPattern = '/^[A-Za-z0-9.!#$%&\'*+\/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/D';

$allowedFrom = getenv('ZONE_B_ALLOWED_FROM_ADDRESS');
if (
    !is_string($allowedFrom) ||
    filter_var($allowedFrom, FILTER_VALIDATE_EMAIL) === false ||
    preg_match($emailPattern, $allowedFrom) !== 1
) {
    throw new RuntimeException('Fail-closed: ZONE_B_ALLOWED_FROM_ADDRESS is missing or not a valid email address.');
}

$dutyMailbox = getenv('ZONE_B_DUTY_MAILBOX');
if (
    !is_string($dutyMailbox) ||
    filter_var($dutyMailbox, FILTER_VALIDATE_EMAIL) === false ||
    preg_match($emailPattern, $dutyMailbox) !== 1
) {
    throw new RuntimeException('Fail-closed: ZONE_B_DUTY_MAILBOX is missing or not a valid email address.');
}

$virtuserPath = '/tmp/torchlink-roundcube-virtuser.txt';
$raw = @file_get_contents($virtuserPath);
$expected = $allowedFrom . ' ' . $dutyMailbox . "\n";
if ($raw === false || $raw !== $expected) {
    throw new RuntimeException('TorchLink Zone-B escape virtuser mapping missing or mismatched.');
}

$identitiesLevelRaw = getenv('ZONE_B_ROUNDCUBE_IDENTITIES_LEVEL');
$parsedLevel = ($identitiesLevelRaw !== false && is_numeric($identitiesLevelRaw))
    ? (int) $identitiesLevelRaw
    : 3;
// Enforce >= 3 so identity lock can never be downgraded to allow adding/editing From email
$config['identities_level'] = max(3, $parsedLevel);

$existingPlugins = isset($config['plugins']) && is_array($config['plugins']) ? $config['plugins'] : [];
if (!in_array('virtuser_file', $existingPlugins, true)) {
    $existingPlugins[] = 'virtuser_file';
}
$config['plugins'] = $existingPlugins;
$config['virtuser_file'] = $virtuserPath;
$config['username_domain'] = '';
