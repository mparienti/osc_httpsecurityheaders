<?php

require_once __DIR__ . '/vendor/autoload.php';

use OxidSolutionCatalysts\HttpSecurityHeaders\Service\CheckGetter;
use OxidSolutionCatalysts\HttpSecurityHeaders\Service\CheckRunner;

$url = $argv[1] ?? 'https://funinfreiburg.de';

// Run all available checks
$allChecks = CheckGetter::getAllChecks();
$results = CheckRunner::runChecks($url, $allChecks);

echo "=== Security Headers Audit for {$url} ===\n\n";

$totalScore = 0;
$maxScore = count($results) * 5;

foreach ($results as $check) {
    $note = $check->getNote() ?? 0;
    $totalScore += $note;

    echo sprintf(
        "[%d/5] %s\n",
        $note,
        $check->getTitle()
    );
    echo sprintf("      %s\n", $check->getResult());

    if ($check->getHeaderValue()) {
        echo sprintf("      Header: %s\n", $check->getHeaderValue());
    }
    echo "\n";
}

$percentage = round(($totalScore / $maxScore) * 100);
echo "=== Total Score: {$totalScore}/{$maxScore} ({$percentage}%) ===\n";

// Grade calculation similar to Mozilla Observatory
$grade = match (true) {
    $percentage >= 95 => 'A+',
    $percentage >= 90 => 'A',
    $percentage >= 85 => 'A-',
    $percentage >= 80 => 'B+',
    $percentage >= 70 => 'B',
    $percentage >= 65 => 'B-',
    $percentage >= 60 => 'C+',
    $percentage >= 50 => 'C',
    $percentage >= 45 => 'C-',
    $percentage >= 40 => 'D+',
    $percentage >= 30 => 'D',
    $percentage >= 25 => 'D-',
    default => 'F',
};

echo "=== Grade: {$grade} ===\n";
