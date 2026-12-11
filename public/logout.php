<?php
declare(strict_types=1);
// ITCS333 A6 — logout.
require_once __DIR__ . '/../src/session.php';
secure_session_start();

// Clear all session data.
$_SESSION = [];

// Expire the session cookie in the browser.
if (ini_get('session.use_cookies')) {
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires'  => time() - 42000,
        'path'     => $p['path'],
        'domain'   => $p['domain'],
        'secure'   => $p['secure'],
        'httponly' => $p['httponly'],
        'samesite' => $p['samesite'] ?? 'Lax',
    ]);
}

// Destroy the session on the server.
session_destroy();

header('Location: login.php', true, 302);
exit;
