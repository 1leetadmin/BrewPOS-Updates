<?php
// Hands over an installer, only for a valid licence key. Files live outside the web folder.
require __DIR__ . '/lib.php';
require_licence();
$v = $_GET['v'] ?? '';
foreach (releases() as $r) {
    if ($r['version'] !== $v) continue;
    $path = private_dir() . '/releases/' . basename($r['file']); // basename: no ../ tricks
    if (!is_file($path)) break;
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . filesize($path));
    header('Content-Disposition: attachment; filename="' . basename($r['file']) . '"');
    readfile($path);
    exit;
}
fail(404, 'That version is not available');
