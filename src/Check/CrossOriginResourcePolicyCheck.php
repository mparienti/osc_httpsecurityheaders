<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for Cross-Origin-Resource-Policy (CORP) header.
 *
 * This check evaluates the CORP header which controls whether a resource
 * can be loaded by cross-origin documents. It helps protect against
 * speculative side-channel attacks like Spectre.
 */
class CrossOriginResourcePolicyCheck extends AbstractCheck
{
    /**
     * HTTP header name for Cross-Origin-Resource-Policy.
     */
    private const HEADER_NAME = 'cross-origin-resource-policy';

    /**
     * Valid values for this header with their security scores.
     * Higher scores indicate more restrictive (secure) policies.
     *
     * @var array<string, int>
     */
    private const VALID_VALUES = [
        'same-origin' => 5, // Most restrictive, recommended
        'same-site' => 4, // Good, allows same site
        'cross-origin' => 3, // Least restrictive, but explicit
    ];

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'Cross-Origin-Resource-Policy (CORP)',
        'de' => 'Cross-Origin-Resource-Policy (CORP)',
        'fr' => 'Cross-Origin-Resource-Policy (CORP)',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if the Cross-Origin-Resource-Policy header is present to protect resources from being loaded by cross-origin documents.',
        'de' => 'Prüft, ob der Cross-Origin-Resource-Policy Header vorhanden ist, um Ressourcen vor dem Laden durch Cross-Origin-Dokumente zu schützen.',
        'fr' => 'Vérifie si l\'en-tête Cross-Origin-Resource-Policy est présent pour protéger les ressources contre le chargement par des documents cross-origin.',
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
        $this->key = 'cross_origin_resource_policy';
    }

    /**
     * Executes the CORP security check against the given URL.
     *
     * Evaluates:
     * - Presence of the header
     * - Valid value (same-origin, same-site, or cross-origin)
     * - Security level of the configured policy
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
            $this->setResult(
                2,
                'Cross-Origin-Resource-Policy header is missing. Consider adding it to protect resources from cross-origin loading.',
            );

            return;
        }

        $headerValue = strtolower(trim($headerValue));

        if (isset(self::VALID_VALUES[$headerValue])) {
            $score = self::VALID_VALUES[$headerValue];
            $messages = [
                'same-origin' => 'Cross-Origin-Resource-Policy is set to "same-origin", providing maximum protection.',
                'same-site' => 'Cross-Origin-Resource-Policy is set to "same-site", allowing resources within the same site.',
                'cross-origin' => 'Cross-Origin-Resource-Policy is set to "cross-origin", explicitly allowing cross-origin loading.',
            ];

            $this->setResult($score, $messages[$headerValue], $headerValue);

            return;
        }

        $this->setResult(
            1,
            sprintf(
                'Cross-Origin-Resource-Policy has an invalid value: "%s". Valid values: same-origin, same-site, cross-origin.',
                $headerValue,
            ),
            $headerValue,
        );
    }
}
