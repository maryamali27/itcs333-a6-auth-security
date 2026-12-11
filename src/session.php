<?php
declare(strict_types=1);

/**
 * Session hardening helpers.
 * Starts the session with safe cookie settings and provides small
 * helpers for checking / requiring an authenticated user.
 */

function secure_session_start(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    // Reject uninitialised session ids sent by the client (session fixation).
    ini_set('session.use_strict_mode', '1');
    // Only use cookies to carry the session id, never the URL.
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');

    $secure = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}

function is_logged_in(): bool
{
    return isset($_SESSION['user_id']);
}

function require_login(): void
{
    if (!is_logged_in()) {
        header('Location: login.php', true, 302);
        exit;
    }
}
