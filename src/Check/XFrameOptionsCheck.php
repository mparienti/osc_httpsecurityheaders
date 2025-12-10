<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for X-Frame-Options header and CSP frame-ancestors directive.
 *
 * This check evaluates clickjacking protection by verifying either the
 * X-Frame-Options header or the CSP frame-ancestors directive is properly
 * configured to prevent the page from being embedded in frames on malicious sites.
 */
class XFrameOptionsCheck extends AbstractCheck
{
    /**
     * HTTP header name for X-Frame-Options.
     */
    private const HEADER_NAME = 'x-frame-options';

    /**
     * HTTP header name for Content-Security-Policy (used for frame-ancestors).
     */
    private const CSP_HEADER_NAME = 'content-security-policy';

    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'X-Frame-Options',
        'de' => 'X-Frame-Options',
        'fr' => 'X-Frame-Options',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if the X-Frame-Options header or CSP frame-ancestors directive is present to prevent clickjacking attacks.',
        'de' => 'Prüft, ob der X-Frame-Options Header oder die CSP frame-ancestors Direktive vorhanden ist, um Clickjacking-Angriffe zu verhindern.',
        'fr' => 'Vérifie si l\'en-tête X-Frame-Options ou la directive CSP frame-ancestors est présente pour prévenir les attaques de clickjacking.',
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
        $this->key = 'x_frame_options';
    }

    /**
     * Executes the clickjacking protection check against the given URL.
     *
     * Evaluates (in order of preference):
     * - CSP frame-ancestors directive (modern approach)
     * - X-Frame-Options header values (DENY, SAMEORIGIN)
     * - Deprecated ALLOW-FROM directive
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

        $xfoValue = $this->getHeaderFromResponse($headers, self::HEADER_NAME);
        $cspValue = $this->getHeaderFromResponse($headers, self::CSP_HEADER_NAME);

        $hasFrameAncestors = $this->hasFrameAncestorsDirective($cspValue);

        // Check if frame-ancestors is set in CSP (preferred modern approach)
        if ($hasFrameAncestors) {
            $frameAncestorsValue = $this->extractFrameAncestors($cspValue);

            if ($this->isSecureFrameAncestors($frameAncestorsValue)) {
                $this->setResult(
                    5,
                    sprintf(
                        'Clickjacking protection is implemented via CSP frame-ancestors directive: %s',
                        $frameAncestorsValue,
                    ),
                    $frameAncestorsValue,
                );

                return;
            }
        }

        // Check X-Frame-Options header
        if ($xfoValue === null) {
            if ($hasFrameAncestors) {
                $this->setResult(
                    3,
                    'X-Frame-Options header is missing but CSP frame-ancestors is present (may be too permissive).',
                    $this->extractFrameAncestors($cspValue),
                );
            } else {
                $this->setResult(0, 'X-Frame-Options header is missing and no CSP frame-ancestors directive found.');
            }

            return;
        }

        $xfoValue = strtoupper(trim($xfoValue));

        if ($xfoValue === 'DENY') {
            $this->setResult(5, 'X-Frame-Options is set to DENY, preventing all framing.', $xfoValue);

            return;
        }

        if ($xfoValue === 'SAMEORIGIN') {
            $this->setResult(
                5,
                'X-Frame-Options is set to SAMEORIGIN, allowing framing only from the same origin.',
                $xfoValue,
            );

            return;
        }

        if (str_starts_with($xfoValue, 'ALLOW-FROM')) {
            $this->setResult(
                2,
                'X-Frame-Options uses deprecated ALLOW-FROM directive. Use CSP frame-ancestors instead.',
                $xfoValue,
            );

            return;
        }

        $this->setResult(
            1,
            sprintf('X-Frame-Options header has an invalid value: "%s". Expected: DENY or SAMEORIGIN.', $xfoValue),
            $xfoValue,
        );
    }

    /**
     * Checks if the CSP header contains a frame-ancestors directive.
     *
     * @param string|null $cspValue The CSP header value
     *
     * @return bool True if frame-ancestors directive is present
     */
    private function hasFrameAncestorsDirective(?string $cspValue): bool
    {
        if ($cspValue === null) {
            return false;
        }

        return stripos($cspValue, 'frame-ancestors') !== false;
    }

    /**
     * Extracts the frame-ancestors directive value from a CSP header.
     *
     * @param string|null $cspValue The CSP header value
     *
     * @return string|null The frame-ancestors value, or null if not found
     */
    private function extractFrameAncestors(?string $cspValue): ?string
    {
        if ($cspValue === null) {
            return null;
        }

        if (preg_match('/frame-ancestors\s+([^;]+)/i', $cspValue, $matches)) {
            return trim($matches[1]);
        }

        return null;
    }

    /**
     * Determines if the frame-ancestors value provides secure protection.
     *
     * Values of 'none' or 'self' are considered secure as they prevent
     * or strictly limit framing of the page.
     *
     * @param string|null $frameAncestors The frame-ancestors directive value
     *
     * @return bool True if the value is considered secure
     */
    private function isSecureFrameAncestors(?string $frameAncestors): bool
    {
        if ($frameAncestors === null) {
            return false;
        }

        $value = strtolower(trim($frameAncestors));

        // 'none' or 'self' are secure values
        return $value === "'none'" || $value === "'self'";
    }
}
