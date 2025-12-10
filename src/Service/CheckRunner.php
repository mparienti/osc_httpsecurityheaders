<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Service;

use OxidSolutionCatalysts\HttpSecurityHeaders\Check\AbstractCheck;

class CheckRunner
{
    /**
     * Run multiple security checks on a given URL.
     *
     * @param string $url The URL to check
     * @param AbstractCheck[] $checks Array of check instances to run
     * @return AbstractCheck[] The same array with results populated
     */
    public static function runChecks(string $url, array $checks): array
    {
        foreach ($checks as $check) {
            if (!$check instanceof AbstractCheck) {
                continue;
            }
            $check->check($url);
        }

        return $checks;
    }
}
