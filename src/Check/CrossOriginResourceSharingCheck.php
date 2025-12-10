<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for Cross-Origin Resource Sharing (CORS) configuration.
 *
 * This check evaluates the Access-Control-Allow-Origin header to determine
 * if CORS is properly configured. While CORS is necessary for APIs and CDNs,
 * overly permissive settings can expose sensitive data to malicious sites.
 */
class CrossOriginResourceSharingCheck extends AbstractCheck
{
    /**
     * HTTP header name for Access-Control-Allow-Origin.
     */
    private const HEADER_NAME = 'access-control-allow-origin';

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'Cross-Origin Resource Sharing (CORS)',
        'de' => 'Cross-Origin Resource Sharing (CORS)',
        'fr' => 'Cross-Origin Resource Sharing (CORS)',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if CORS headers are properly configured. CORS should only be enabled when necessary and restricted to specific origins.',
        'de' => 'Prüft, ob CORS-Header richtig konfiguriert sind. CORS sollte nur bei Bedarf aktiviert und auf bestimmte Ursprünge beschränkt sein.',
        'fr' => 'Vérifie si les en-têtes CORS sont correctement configurés. CORS ne devrait être activé que lorsque nécessaire et restreint à des origines spécifiques.',
    ];

    /**
     * Unique identifier for this check.
     *
     * @var string
     */
    protected readonly string $key;

    /**
     * Initializes the check with its unique key.
     */
    public function __construct()
    {
        $this->key = 'cross_origin_resource_sharing';
    }

    /**
     * Executes the CORS security check against the given URL.
     *
     * Evaluates:
     * - Absence of CORS header (secure for non-API endpoints)
     * - Wildcard (*) origin (acceptable for public APIs/CDNs)
     * - "null" origin (insecure, can be spoofed)
     * - Specific origin restrictions (most secure for APIs)
     *
     * @param string $url The URL to check
     */
    public function check(string $url): void
    {
        $headers = $this->fetchHeaders($url);

        if ($headers === false) {
            $this->setResult(0, 'Unable to fetch headers from the URL.');

            return;
        }

        $corsValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME);

        // No CORS header is actually fine for regular websites
        if ($corsValue === null) {
            $this->setResult(
                5,
                'No Access-Control-Allow-Origin header present. CORS is not enabled, which is secure for non-API endpoints.',
            );

            return;
        }

        $corsValue = trim($corsValue);

        // Wildcard is acceptable for public CDNs/APIs but risky for regular sites
        if ($corsValue === '*') {
            $this->setResult(
                3,
                'Access-Control-Allow-Origin is set to "*" (all origins). This is acceptable for public APIs/CDNs but should be avoided for websites with sensitive data.',
                $corsValue,
            );

            return;
        }

        // Check for null origin (can be spoofed)
        if (strtolower($corsValue) === 'null') {
            $this->setResult(
                1,
                'Access-Control-Allow-Origin is set to "null", which can be spoofed and is insecure.',
                $corsValue,
            );

            return;
        }

        // Specific origin is generally good
        if (filter_var($corsValue, FILTER_VALIDATE_URL) || preg_match('/^https?:\/\/[a-zA-Z0-9.-]+/', $corsValue)) {
            $this->setResult(
                5,
                sprintf('Access-Control-Allow-Origin is restricted to a specific origin: %s', $corsValue),
                $corsValue,
            );

            return;
        }

        $this->setResult(2, sprintf('Access-Control-Allow-Origin has an unusual value: "%s".', $corsValue), $corsValue);
    }
}
