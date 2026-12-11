<?php
declare(strict_types=1);
// ITCS333 A6 — registration page.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

// Already logged in? No need to register again.
if (is_logged_in()) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$errors = [];
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : null;

    if (!csrf_validate($token)) {
        http_response_code(403);
        $errors[] = 'Invalid or missing security token. Please try again.';
    } else {
        $username = isset($_POST['username']) && is_string($_POST['username']) ? trim($_POST['username']) : '';
        $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';

        if ($username === '' || !preg_match('/^[A-Za-z0-9_.-]{3,50}$/', $username)) {
            $errors[] = 'Username must be 3-50 characters (letters, digits, _ . -).';
        }
        if (strlen($password) < 8) {
            $errors[] = 'Password must be at least 8 characters.';
        } elseif (strlen($password) > 72) {
            // bcrypt only uses the first 72 bytes.
            $errors[] = 'Password must be at most 72 characters.';
        }

        if (!$errors) {
            if (user_find($username) !== null) {
                $errors[] = 'That username is already taken.';
            } elseif (user_create($username, $password)) {
                // user_create() stores password_hash($password), never the plaintext.
                csrf_rotate();
                header('Location: login.php?registered=1', true, 302);
                exit;
            } else {
                $errors[] = 'Could not create the account. Please try again.';
            }
        }

        if ($errors) {
            http_response_code(422);
        }
        // Make sure the plaintext password is not kept around.
        unset($password);
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($errors): ?>
    <ul class="errors">
      <?php foreach ($errors as $error): ?>
        <li><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
  <form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" required maxlength="50" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>"></label><br>
    <label>Password <input type="password" name="password" required minlength="8" maxlength="72"></label><br>
    <button type="submit">Register</button>
  </form>
  <p>Already have an account? <a href="login.php">Log in</a></p>
</body></html>
