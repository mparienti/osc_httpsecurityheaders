<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for X-Content-Type-Options header.
 *
 * This check verifies that the X-Content-Type-Options header is present
 * and set to "nosniff" to prevent browsers from MIME-sniffing a response
 * away from the declared content type, which can lead to security vulnerabilities.
 */
class ContentTypeOptionsCheck extends AbstractCheck
{
    /**
     * HTTP header name for X-Content-Type-Options.
     */
    private const HEADER_NAME = 'x-content-type-options';

    /**
     * The only valid value for this header.
     */
    private const EXPECTED_VALUE = 'nosniff';

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'X-Content-Type-Options',
        'de' => 'X-Content-Type-Options',
        'fr' => 'X-Content-Type-Options',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if the X-Content-Type-Options header is present and set to "nosniff" to prevent MIME type sniffing attacks.',
        'de' => 'Prüft, ob der X-Content-Type-Options Header vorhanden ist und auf "nosniff" gesetzt ist, um MIME-Type-Sniffing-Angriffe zu verhindern.',
        'fr' => 'Vérifie si l\'en-tête X-Content-Type-Options est présent et défini sur "nosniff" pour empêcher les attaques de sniffing de type MIME.',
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
        $this->key = 'content_type_options';
    }

    /**
     * Executes the X-Content-Type-Options security check against the given URL.
     *
     * Evaluates:
     * - Presence of the header
     * - Correct value ("nosniff")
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

        $headerValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME);

        if ($headerValue === null) {
            $this->setResult(0, 'X-Content-Type-Options header is missing.');

            return;
        }

        $headerValue = strtolower($headerValue);

        if ($headerValue === self::EXPECTED_VALUE) {
            $this->setResult(5, 'X-Content-Type-Options header is correctly set to "nosniff".', $headerValue);

            return;
        }

        $this->setResult(
            2,
            sprintf(
                'X-Content-Type-Options header is present but has an invalid value: "%s". Expected: "nosniff".',
                $headerValue,
            ),
            $headerValue,
        );
    }
}
