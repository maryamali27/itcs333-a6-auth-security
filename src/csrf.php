<?php
declare(strict_types=1);

/**
 * CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

require_once __DIR__ . '/session.php';

function csrf_token(): string
{
    secure_session_start();
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool
{
    secure_session_start();
    $expected = $_SESSION['csrf_token'] ?? null;
    if (!is_string($expected) || $expected === '' || !is_string($token) || $token === '') {
        return false;
    }
    // Constant-time comparison to avoid timing attacks.
    return hash_equals($expected, $token);
}

function csrf_rotate(): void
{
    secure_session_start();
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function csrf_field(): string
{
    $token = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
    return '<input type="hidden" name="csrf_token" value="' . $token . '">';
}
