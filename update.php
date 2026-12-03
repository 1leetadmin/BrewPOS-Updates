<?php
// The shop's "Check for updates" asks here. Answers only for a valid licence key.
require __DIR__ . '/lib.php';
require_licence();
$all = releases();
// Nothing published yet is not an error for the shop: answer "you are up to date" (0.0.0 is older than any real version).
if (!$all) { header('Content-Type: application/json'); echo json_encode(['version' => '0.0.0', 'url' => '', 'sha256' => '', 'notes' => '']); exit; }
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
