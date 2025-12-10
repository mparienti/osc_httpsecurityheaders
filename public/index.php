<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use OxidSolutionCatalysts\HttpSecurityHeaders\Service\CssGenerator;
use OxidSolutionCatalysts\HttpSecurityHeaders\Service\HtmlTableGenerator;

$url = $_POST['url'] ?? '';
$hasResult = false;
$tableHtml = '';
$error = '';

if ($url !== '') {
    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        $error = 'URL invalide. Veuillez entrer une URL valide (ex: https://example.com)';
    } else {
        $tableHtml = HtmlTableGenerator::generate($url);
        $hasResult = true;
    }
}

?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HTTP Security Headers Audit</title>
    <style>
        * {
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            max-width: 900px;
            margin: 0 auto;
            padding: 2rem;
            background: #f5f5f5;
        }

        h1 {
            color: #333;
        }

        form {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 2rem;
        }

        input[type="url"] {
            flex: 1;
            padding: 0.75rem;
            font-size: 1rem;
            border: 1px solid #ccc;
            border-radius: 4px;
        }

        button {
            padding: 0.75rem 1.5rem;
            font-size: 1rem;
            background: #1976d2;
            color: white;
            border: none;
            border-radius: 4px;
            cursor: pointer;
        }

        button:hover {
            background: #1565c0;
        }

        .error {
            color: #b71c1c;
            padding: 1rem;
            background: #ffebee;
            border-radius: 4px;
            margin-bottom: 1rem;
        }

        .security-checks-table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }

        .security-checks-table th,
        .security-checks-table td {
            padding: 0.75rem;
            text-align: left;
            border-bottom: 1px solid #e0e0e0;
        }

        .security-checks-table th {
            background: #333;
            color: white;
        }

        .security-checks-table td:first-child {
            font-weight: bold;
            text-align: center;
            width: 80px;
        }

        <?= CssGenerator::generate() ?>

        .note-0, .note-1 {
            color: white;
        }

        .note-5, .note-4 {
            color: white;
        }
    </style>
</head>
<body>
    <h1>HTTP Security Headers Audit</h1>

    <form method="post">
        <input type="url" name="url" placeholder="https://example.com" value="<?= htmlspecialchars($url) ?>" required>
        <button type="submit">Analyser</button>
    </form>

    <?php if ($error !== ''): ?>
        <div class="error"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <?php if ($hasResult): ?>
        <h2>Résultats pour <?= htmlspecialchars($url) ?></h2>
        <?= $tableHtml ?>
    <?php endif; ?>
</body>
</html>
