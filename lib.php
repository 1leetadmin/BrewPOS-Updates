<?php
// Licence check shared by update.php and download.php.
// A BrewPOS licence key is base64url(JSON) . "." . base64url(ECDSA P-256 signature, raw r||s).
// This file holds only the PUBLIC key, so it can check keys but never make one.

const BREWPOS_PUBLIC_JWK = [
    'x' => 'gSHvOPw_iruS8S2p-X08mLyMciRDFhO0KA5GC6U17EI',
    'y' => '5B6RH1tv9UnVzgW9ACwl82-CJr33dVTRys3Wi9eCReQ',
];

function b64u_decode(string $s): string {
    return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true) ?: '';
}

function der_len(int $n): string { return $n < 128 ? chr($n) : chr(0x81) . chr($n); }
function der_int(string $b): string {
    $b = ltrim($b, "\x00");
    if ($b === '' || ord($b[0]) > 127) $b = "\x00" . $b;
    return "\x02" . der_len(strlen($b)) . $b;
}

/** Public key (PEM) from the JWK x/y. Tests may point BREWPOS_UPDATE_PUBKEY_FILE at a JSON {x,y}. */
function public_pem(): string {
    $jwk = BREWPOS_PUBLIC_JWK;
    $f = getenv('BREWPOS_UPDATE_PUBKEY_FILE');
    if ($f && is_file($f)) $jwk = json_decode(file_get_contents($f), true) ?: $jwk;
    $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . b64u_decode($jwk['x']) . b64u_decode($jwk['y']);
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

/** [payload array, null] when the key is genuine and in date, else [null, reason]. */
function check_key(string $key): array {
    $parts = explode('.', trim($key));
    if (count($parts) !== 2) return [null, 'Malformed licence key'];
    [$payloadB64, $sigB64] = $parts;
    $raw = b64u_decode($sigB64);
    if (strlen($raw) !== 64) return [null, 'Malformed licence key'];
    $der = "\x30" . der_len(strlen(der_int(substr($raw, 0, 32)) . der_int(substr($raw, 32))))
         . der_int(substr($raw, 0, 32)) . der_int(substr($raw, 32));
    if (openssl_verify($payloadB64, $der, public_pem(), OPENSSL_ALGO_SHA256) !== 1) return [null, 'Invalid licence key'];
    $payload = json_decode(b64u_decode($payloadB64), true);
    if (!is_array($payload)) return [null, 'Malformed licence key'];
    // The key's own expiry is ms since 1970. An expired licence gets no new downloads.
    if (!empty($payload['expires']) && $payload['expires'] < time() * 1000) return [null, 'Licence expired'];
    return [$payload, null];
}

function private_dir(): string {
    return rtrim(getenv('BREWPOS_UPDATE_DIR') ?: dirname(__DIR__) . '/brewpos-private', '/' . chr(92));
}

/** Reads the key from "Authorization: Bearer ..." or exits 401/403 with a plain message. */
function require_licence(): array {
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/^Bearer\s+(\S+)$/', $h, $m)) fail(401, 'A BrewPOS licence is needed to get updates');
    [$payload, $why] = check_key($m[1]);
    if (!$payload) fail(403, $why);
    $revoked = is_file(private_dir() . '/revoked.txt') ? array_map('trim', preg_split('/\R/', file_get_contents(private_dir() . '/revoked.txt'))) : [];
    if (in_array(hash('sha256', $m[1]), $revoked, true) || (!empty($payload['customer']) && in_array('customer:' . $payload['customer'], $revoked, true))) {
        fail(403, 'This licence is no longer active');
    }
    return $payload;
}

function fail(int $code, string $msg): void {
    http_response_code($code);
    header('Content-Type: application/json');
    echo json_encode(['error' => $msg]);
    exit;
}

/** releases.json in the private folder: [{"version":"1.0.3","file":"BrewPOS-1.0.3-Portable.exe","sha256":"...","notes":"..."}], newest last. */
function releases(): array {
    $f = private_dir() . '/releases.json';
    $r = is_file($f) ? json_decode(file_get_contents($f), true) : null;
    return is_array($r) ? $r : [];
}
