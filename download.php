<?php
// Hands over an installer, only for a valid licence key. Files live in a private folder (fetched once from the release source if missing).
require __DIR__ . '/lib.php';
require_licence();
$v = $_GET['v'] ?? '';
foreach (releases() as $r) {
    if ($r['version'] !== $v) continue;
    $path = release_file($r);
    if ($path === '') break;
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . filesize($path));
    header('Content-Disposition: attachment; filename="' . basename($r['file']) . '"');
    readfile($path);
    exit;
}
fail(404, 'That version is not available');
