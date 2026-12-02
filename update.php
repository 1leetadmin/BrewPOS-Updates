<?php
// The shop's "Check for updates" asks here. Answers only for a valid licence key.
require __DIR__ . '/lib.php';
require_licence();
$all = releases();
if (!$all) fail(404, 'No update has been published yet');
$r = end($all);
$https = ($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
$base = ($https ? 'https' : 'http') . '://' . $_SERVER['HTTP_HOST'] . rtrim(dirname($_SERVER['SCRIPT_NAME']), '/' . chr(92));
header('Content-Type: application/json');
echo json_encode([
    'version' => $r['version'],
    'url' => $base . '/download.php?v=' . rawurlencode($r['version']),
    'sha256' => $r['sha256'],
    'notes' => $r['notes'] ?? '',
]);
