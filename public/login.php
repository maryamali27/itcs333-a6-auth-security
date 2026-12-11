<?php
declare(strict_types=1);
// ITCS333 A6 — login page.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

// Already logged in? Go straight to the dashboard.
if (is_logged_in()) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = '';
$username = '';
$notice = isset($_GET['registered']) ? 'Registration successful. Please log in.' : '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : null;

    if (!csrf_validate($token)) {
        http_response_code(403);
        $error = 'Invalid or missing security token. Please try again.';
    } else {
        $username = isset($_POST['username']) && is_string($_POST['username']) ? trim($_POST['username']) : '';
        $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';

        $user = $username !== '' ? user_find($username) : null;

        if ($user !== null && password_verify($password, $user['password_hash'])) {
            // Prevent session fixation: new session id, old session deleted.
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['logged_in_at'] = time();
            csrf_rotate();
            unset($password);

            header('Location: dashboard.php', true, 302);
            exit;
        }

        unset($password);
        // Same generic message for unknown user / wrong password.
        http_response_code(401);
        $error = 'Invalid username or password.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($notice !== ''): ?>
    <p class="notice"><?= htmlspecialchars($notice, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <?php if ($error !== ''): ?>
    <p class="error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="login.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" required maxlength="50" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>"></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p>No account yet? <a href="register.php">Register</a></p>
</body></html>
