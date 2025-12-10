<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for Referrer-Policy header.
 *
 * This check evaluates the Referrer-Policy header which controls how much
 * referrer information is sent with requests. A proper policy protects
 * user privacy by preventing sensitive URL data from leaking to other sites.
 */
class ReferrerPolicyCheck extends AbstractCheck
{
    /**
     * HTTP header name for Referrer-Policy.
     */
    private const HEADER_NAME = 'referrer-policy';

    /**
     * Secure policy values with their security scores.
     * These policies provide strong privacy protection.
     *
     * @var array<string, int>
     */
    private const SECURE_POLICIES = [
        'no-referrer' => 5,
        'same-origin' => 5,
        'strict-origin' => 5,
        'strict-origin-when-cross-origin' => 4,
    ];

    /**
     * Acceptable policy values with their security scores.
     * These policies provide moderate privacy protection.
     *
     * @var array<string, int>
     */
    private const ACCEPTABLE_POLICIES = [
        'origin' => 3,
        'origin-when-cross-origin' => 3,
        'no-referrer-when-downgrade' => 3,
    ];

    /**
     * Insecure policy values with their security scores.
     * These policies leak full URLs and should be avoided.
     *
     * @var array<string, int>
     */
    private const INSECURE_POLICIES = [
        'unsafe-url' => 1,
    ];

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'Referrer-Policy',
        'de' => 'Referrer-Policy',
        'fr' => 'Referrer-Policy',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if the Referrer-Policy header is present and configured to protect user privacy by controlling what referrer information is sent.',
        'de' => 'Prüft, ob der Referrer-Policy Header vorhanden ist und konfiguriert ist, um die Privatsphäre der Benutzer zu schützen.',
        'fr' => 'Vérifie si l\'en-tête Referrer-Policy est présent et configuré pour protéger la vie privée des utilisateurs.',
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
        $this->key = 'referrer_policy';
    }

    /**
     * Executes the Referrer-Policy security check against the given URL.
     *
     * Evaluates:
     * - Presence of the header
     * - Policy value security level (secure, acceptable, or insecure)
     * - Fallback policies (last valid one is effective)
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
            // Modern browsers default to strict-origin-when-cross-origin
            $this->setResult(
                2,
                'Referrer-Policy header is missing. Modern browsers default to "strict-origin-when-cross-origin", but explicit configuration is recommended.',
            );

            return;
        }

        // The header can contain multiple policies (fallback), use the last valid one
        $policies = array_map('trim', explode(',', strtolower($headerValue)));
        $effectivePolicy = $this->getEffectivePolicy($policies);

        if ($effectivePolicy === null) {
            $this->setResult(
                1,
                sprintf('Referrer-Policy header contains no valid policy values: "%s".', $headerValue),
                $headerValue,
            );

            return;
        }

        // Check secure policies
        if (isset(self::SECURE_POLICIES[$effectivePolicy])) {
            $this->setResult(
                self::SECURE_POLICIES[$effectivePolicy],
                sprintf('Referrer-Policy is set to "%s", providing good privacy protection.', $effectivePolicy),
                $headerValue,
            );

            return;
        }

        // Check acceptable policies
        if (isset(self::ACCEPTABLE_POLICIES[$effectivePolicy])) {
            $this->setResult(
                self::ACCEPTABLE_POLICIES[$effectivePolicy],
                sprintf('Referrer-Policy is set to "%s", providing moderate privacy protection.', $effectivePolicy),
                $headerValue,
            );

            return;
        }

        // Check insecure policies
        if (isset(self::INSECURE_POLICIES[$effectivePolicy])) {
            $this->setResult(
                self::INSECURE_POLICIES[$effectivePolicy],
                sprintf(
                    'Referrer-Policy is set to "%s", which leaks the full URL to all origins. This is insecure.',
                    $effectivePolicy,
                ),
                $headerValue,
            );

            return;
        }

        $this->setResult(
            2,
            sprintf('Referrer-Policy has an unrecognized value: "%s".', $effectivePolicy),
            $headerValue,
        );
    }

    /**
     * Determines the effective policy from a list of fallback policies.
     *
     * Browsers use the last valid policy in a comma-separated list as the
     * effective policy, with earlier values serving as fallbacks for older browsers.
     *
     * @param array<string> $policies Array of policy values from the header
     *
     * @return string|null The effective (last valid) policy, or null if none valid
     */
    private function getEffectivePolicy(array $policies): ?string
    {
        $allPolicies = array_merge(
            array_keys(self::SECURE_POLICIES),
            array_keys(self::ACCEPTABLE_POLICIES),
            array_keys(self::INSECURE_POLICIES),
        );

        // Return the last valid policy (browsers use this as the effective one)
        $validPolicies = array_filter($policies, static fn($p) => in_array($p, $allPolicies, true));

        return empty($validPolicies) ? null : end($validPolicies);
    }
}
