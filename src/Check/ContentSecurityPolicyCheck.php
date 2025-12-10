<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for Content-Security-Policy (CSP) header.
 *
 * This check evaluates the CSP header configuration to determine
 * how well it protects against XSS and code injection attacks.
 * It analyzes directives, identifies unsafe keywords, and checks
 * for overly broad sources.
 */
class ContentSecurityPolicyCheck extends AbstractCheck
{
    /**
     * HTTP header name for Content-Security-Policy.
     */
    private const HEADER_NAME = 'content-security-policy';

    /**
     * HTTP header name for the report-only variant of CSP.
     */
    private const HEADER_NAME_REPORT_ONLY = 'content-security-policy-report-only';

    /**
     * Keywords that undermine XSS protection when present in script-src.
     *
     * @var array<string>
     */
    private const UNSAFE_KEYWORDS = [
        'unsafe-inline',
        'unsafe-eval',
        'unsafe-hashes',
    ];

    /**
     * Source values that are too permissive for script loading.
     *
     * @var array<string>
     */
    private const OVERLY_BROAD_SOURCES = [
        'https:',
        'http:',
        'data:',
        '*',
    ];

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'Content-Security-Policy (CSP)',
        'de' => 'Content-Security-Policy (CSP)',
        'fr' => 'Content-Security-Policy (CSP)',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if a Content-Security-Policy header is present and properly configured to prevent XSS and other code injection attacks.',
        'de' => 'Prüft, ob ein Content-Security-Policy Header vorhanden und richtig konfiguriert ist, um XSS und andere Code-Injection-Angriffe zu verhindern.',
        'fr' => 'Vérifie si un en-tête Content-Security-Policy est présent et correctement configuré pour prévenir les attaques XSS et autres injections de code.',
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
        $this->key = 'content_security_policy';
    }

    /**
     * Executes the CSP security check against the given URL.
     *
     * Evaluates:
     * - Presence of CSP header (vs report-only)
     * - Unsafe keywords in script-src/default-src
     * - Overly broad sources
     * - Object-src restrictions
     * - Base-uri directive presence
     * - Strict CSP features (nonces, hashes, strict-dynamic)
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

        $cspValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME);
        $cspReportOnlyValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME_REPORT_ONLY);

        if ($cspValue === null && $cspReportOnlyValue === null) {
            $this->setResult(0, 'Content-Security-Policy header is missing.');

            return;
        }

        if ($cspValue === null && $cspReportOnlyValue !== null) {
            $this->setResult(
                1,
                'Only Content-Security-Policy-Report-Only header is present. This does not enforce the policy.',
                $cspReportOnlyValue,
            );

            return;
        }

        $analysis = $this->analyzeCSP($cspValue);

        $this->setResult($analysis['score'], $analysis['message'], $cspValue);
    }

    /**
     * Analyzes a CSP header value for security issues.
     *
     * Checks for missing directives, unsafe keywords, overly broad sources,
     * and awards bonus points for strict CSP features.
     *
     * @param string $cspValue The CSP header value to analyze
     *
     * @return array{score: int, message: string} Analysis result with score and message
     */
    private function analyzeCSP(string $cspValue): array
    {
        $directives = $this->parseDirectives($cspValue);
        $issues = [];
        $score = 5;

        // Check for default-src
        $hasDefaultSrc = isset($directives['default-src']);
        $hasScriptSrc = isset($directives['script-src']);
        $hasObjectSrc = isset($directives['object-src']);

        if (!$hasDefaultSrc && !$hasScriptSrc) {
            $issues[] = 'No default-src or script-src directive found';
            $score -= 2;
        }

        // Check script-src or default-src for unsafe values
        $scriptSources = $directives['script-src'] ?? $directives['default-src'] ?? [];

        foreach (self::UNSAFE_KEYWORDS as $unsafe) {
            if (!$this->containsValue($scriptSources, $unsafe)) {
                continue;
            }

            $issues[] = sprintf("'%s' found in script-src/default-src, which undermines XSS protection", $unsafe);
            $score -= 2;
        }

        // Check for overly broad sources in script-src
        foreach (self::OVERLY_BROAD_SOURCES as $broad) {
            if (!$this->containsValue($scriptSources, $broad)) {
                continue;
            }

            $issues[] = sprintf("Overly broad source '%s' in script-src/default-src", $broad);
            $score -= 1;
        }

        // Check object-src
        if (!$hasObjectSrc) {
            if (!$hasDefaultSrc || !$this->containsValue($directives['default-src'], "'none'")) {
                $issues[] = "object-src not set to 'none' (plugins should be disabled)";
                $score -= 1;
            }
        } else {
            if (!$this->containsValue($directives['object-src'], "'none'")) {
                $issues[] = "object-src should be set to 'none' to disable plugins";
                $score -= 1;
            }
        }

        // Check for base-uri
        if (!isset($directives['base-uri'])) {
            $issues[] = 'base-uri directive missing (helps prevent base tag hijacking)';
            $score -= 1;
        }

        // Bonus for strict CSP features
        if ($this->hasStrictDynamic($directives)) {
            $score = min(5, $score + 1);
        }

        if ($this->hasNonceOrHash($scriptSources)) {
            $score = min(5, $score + 1);
        }

        $score = max(0, min(5, $score));

        if (empty($issues)) {
            return [
                'score' => $score,
                'message' => 'Content-Security-Policy is properly configured.',
            ];
        }

        return [
            'score' => $score,
            'message' => 'Content-Security-Policy issues: ' . implode('; ', $issues) . '.',
        ];
    }

    /**
     * Parses a CSP header value into an array of directives.
     *
     * @param string $cspValue The raw CSP header value
     *
     * @return array<string, array<string>> Directive name => array of source values
     */
    private function parseDirectives(string $cspValue): array
    {
        $directives = [];
        $parts = array_map('trim', explode(';', $cspValue));

        foreach ($parts as $part) {
            if (empty($part)) {
                continue;
            }

            $tokens = preg_split('/\s+/', $part);
            $directiveName = strtolower(array_shift($tokens));
            $directives[$directiveName] = array_map('strtolower', $tokens);
        }

        return $directives;
    }

    /**
     * Checks if a source value exists in an array of values.
     *
     * Handles both quoted and unquoted versions of the search value.
     *
     * @param array<string> $values The array of source values
     * @param string        $search The value to search for
     *
     * @return bool True if the value is found
     */
    private function containsValue(array $values, string $search): bool
    {
        $search = strtolower($search);
        foreach ($values as $value) {
            if (!( strtolower($value) === $search || strtolower($value) === "'" . $search . "'" )) {
                continue;
            }

            return true;
        }

        return false;
    }

    /**
     * Checks if the CSP uses the 'strict-dynamic' keyword.
     *
     * @param array<string, array<string>> $directives Parsed CSP directives
     *
     * @return bool True if strict-dynamic is present
     */
    private function hasStrictDynamic(array $directives): bool
    {
        $scriptSources = $directives['script-src'] ?? $directives['default-src'] ?? [];

        return $this->containsValue($scriptSources, "'strict-dynamic'");
    }

    /**
     * Checks if the sources contain nonce or hash values.
     *
     * These are indicators of a modern, strict CSP implementation.
     *
     * @param array<string> $sources The script-src or default-src values
     *
     * @return bool True if nonces or hashes are present
     */
    private function hasNonceOrHash(array $sources): bool
    {
        foreach ($sources as $source) {
            if (!( preg_match("/^'nonce-/i", $source) || preg_match("/^'sha(256|384|512)-/i", $source) )) {
                continue;
            }

            return true;
        }

        return false;
    }
}
