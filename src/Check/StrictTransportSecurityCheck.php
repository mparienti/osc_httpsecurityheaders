<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for Strict-Transport-Security (HSTS) header.
 *
 * This check evaluates the HSTS header which instructs browsers to only
 * access the site via HTTPS, preventing man-in-the-middle attacks and
 * protocol downgrade attacks.
 */
class StrictTransportSecurityCheck extends AbstractCheck
{
    /**
     * HTTP header name for Strict-Transport-Security.
     */
    private const HEADER_NAME = 'strict-transport-security';

    /**
     * Minimum recommended max-age value in seconds (6 months).
     */
    private const MIN_MAX_AGE = 15768000;

    /**
     * Recommended max-age value in seconds (2 years).
     * Required for HSTS preload list eligibility.
     */
    private const RECOMMENDED_MAX_AGE = 63072000;

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'Strict-Transport-Security (HSTS)',
        'de' => 'Strict-Transport-Security (HSTS)',
        'fr' => 'Strict-Transport-Security (HSTS)',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if the Strict-Transport-Security header is present with a sufficient max-age to enforce HTTPS connections and prevent man-in-the-middle attacks.',
        'de' => 'Prüft, ob der Strict-Transport-Security Header mit einem ausreichenden max-age vorhanden ist, um HTTPS-Verbindungen zu erzwingen und Man-in-the-Middle-Angriffe zu verhindern.',
        'fr' => 'Vérifie si l\'en-tête Strict-Transport-Security est présent avec un max-age suffisant pour imposer les connexions HTTPS et prévenir les attaques de l\'homme du milieu.',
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
        $this->key = 'strict_transport_security';
    }

    /**
     * Executes the HSTS security check against the given URL.
     *
     * Evaluates:
     * - HTTPS requirement (HSTS is only valid on HTTPS)
     * - Presence of the header
     * - max-age directive value
     * - includeSubDomains directive
     * - preload directive for HSTS preload list eligibility
     *
     * @param string $url The URL to check
     */
    public function check(string $url): void
    {
        // HSTS should only be checked on HTTPS URLs
        if (!str_starts_with(strtolower($url), 'https://')) {
            $this->setResult(0, 'HSTS can only be checked on HTTPS URLs.');

            return;
        }

        $headers = $this->fetchHeaders($url);

        if ($headers === false) {
            $this->setResult(0, 'Unable to fetch headers from the URL.');

            return;
        }

        $headerValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME);

        if ($headerValue === null) {
            $this->setResult(0, 'Strict-Transport-Security header is missing.');

            return;
        }

        $parsedHeader = $this->parseHstsHeader($headerValue);

        if ($parsedHeader['max-age'] === null) {
            $this->setResult(
                1,
                'Strict-Transport-Security header is present but max-age directive is missing.',
                $headerValue,
            );

            return;
        }

        $maxAge = $parsedHeader['max-age'];
        $includeSubDomains = $parsedHeader['includeSubDomains'];
        $preload = $parsedHeader['preload'];

        if ($maxAge < self::MIN_MAX_AGE) {
            $this->setResult(
                2,
                sprintf(
                    'Strict-Transport-Security max-age (%d seconds) is less than the minimum recommended (%d seconds / 6 months).',
                    $maxAge,
                    self::MIN_MAX_AGE,
                ),
                $headerValue,
            );

            return;
        }

        // Score based on configuration
        $score = 3; // Base score for valid HSTS

        if ($maxAge >= self::RECOMMENDED_MAX_AGE) {
            $score++; // Bonus for recommended max-age (2 years)
        }

        if ($includeSubDomains && $preload && $maxAge >= self::RECOMMENDED_MAX_AGE) {
            $score = 5; // Perfect score for preload-ready configuration
            $this->setResult(
                $score,
                'Strict-Transport-Security is properly configured with preload, includeSubDomains, and sufficient max-age.',
                $headerValue,
            );

            return;
        }

        if ($includeSubDomains) {
            $score = min(5, $score + 1);
        }

        $message = sprintf(
            'Strict-Transport-Security is configured with max-age=%d seconds%s%s.',
            $maxAge,
            $includeSubDomains ? ', includeSubDomains' : '',
            $preload ? ', preload' : '',
        );

        if (!$includeSubDomains) {
            $message .= ' Consider adding includeSubDomains directive.';
        }

        if (!$preload) {
            $message .= ' Consider adding preload directive for HSTS preload list eligibility.';
        }

        $this->setResult($score, $message, $headerValue);
    }

    /**
     * Parses an HSTS header value into its component directives.
     *
     * @param string $headerValue The raw HSTS header value
     *
     * @return array{max-age: int|null, includeSubDomains: bool, preload: bool}
     *         Parsed directives with max-age, includeSubDomains, and preload flags
     */
    private function parseHstsHeader(string $headerValue): array
    {
        $result = [
            'max-age' => null,
            'includeSubDomains' => false,
            'preload' => false,
        ];

        $directives = array_map('trim', explode(';', strtolower($headerValue)));

        foreach ($directives as $directive) {
            if (str_starts_with($directive, 'max-age=')) {
                $value = substr($directive, 8);
                if (is_numeric($value)) {
                    $result['max-age'] = (int) $value;
                }
            } elseif ($directive === 'includesubdomains') {
                $result['includeSubDomains'] = true;
            } elseif ($directive === 'preload') {
                $result['preload'] = true;
            }
        }

        return $result;
    }
}
