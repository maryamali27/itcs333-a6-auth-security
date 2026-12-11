<?php
declare(strict_types=1);
// ITCS333 A6 — protected dashboard.
require_once __DIR__ . '/../src/session.php';
secure_session_start();

// Anonymous visitors are sent to the login page (302).
require_login();

// Do not let browsers/proxies cache the protected page.
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

$username = (string) ($_SESSION['username'] ?? 'user');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>
