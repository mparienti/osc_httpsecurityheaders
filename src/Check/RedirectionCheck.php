<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Security check for HTTP to HTTPS redirection.
 *
 * This check verifies that HTTP requests are properly redirected to HTTPS
 * on the same host before any other redirections occur. Proper redirection
 * is essential for HSTS to work correctly and to protect users from
 * man-in-the-middle attacks.
 */
class RedirectionCheck extends AbstractCheck
{
    /**
     * Localized titles for this check.
     *
     * @var array<string, string>
     */
    protected const TITLES = [
        'en' => 'HTTP to HTTPS Redirection',
        'de' => 'HTTP zu HTTPS Weiterleitung',
        'fr' => 'Redirection HTTP vers HTTPS',
    ];

    /**
     * Localized descriptions for this check.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [
        'en' => 'Checks if HTTP requests are properly redirected to HTTPS on the same host before any further redirections.',
        'de' => 'Prüft, ob HTTP-Anfragen ordnungsgemäß auf HTTPS auf demselben Host umgeleitet werden, bevor weitere Weiterleitungen erfolgen.',
        'fr' => 'Vérifie si les requêtes HTTP sont correctement redirigées vers HTTPS sur le même hôte avant toute autre redirection.',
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
        $this->key = 'redirection';
    }

    /**
     * Executes the HTTP to HTTPS redirection check against the given URL.
     *
     * Evaluates:
     * - Whether HTTP redirects to HTTPS at all
     * - Whether the first redirect is to HTTPS on the same host
     * - Whether redirects go to different hosts before HTTPS (breaks HSTS)
     * - The complete redirect chain
     *
     * @param string $url The URL to check
     */
    public function check(string $url): void
    {
        // Normalize URL to HTTP for testing
        $parsedUrl = parse_url($url);
        $host = $parsedUrl['host'] ?? '';
        $path = $parsedUrl['path'] ?? '/';

        if (empty($host)) {
            $this->setResult(0, 'Invalid URL provided.');

            return;
        }

        $httpUrl = 'http://' . $host . $path;

        // Fetch without following redirects to see the initial response
        $redirectInfo = $this->getRedirectChain($httpUrl);

        if ($redirectInfo === false) {
            $this->setResult(0, 'Unable to fetch the URL.');

            return;
        }

        if (empty($redirectInfo['redirects'])) {
            // No redirect from HTTP - check if HTTPS is available
            $httpsUrl = 'https://' . $host . $path;
            $httpsHeaders = $this->fetchHeaders($httpsUrl);

            if ($httpsHeaders !== false) {
                $this->setResult(
                    1,
                    'HTTP does not redirect to HTTPS, but HTTPS is available. Configure HTTP to HTTPS redirection.',
                    'No redirection',
                );
            } else {
                $this->setResult(
                    0,
                    'HTTP does not redirect and HTTPS does not appear to be available.',
                    'No redirection, no HTTPS',
                );
            }

            return;
        }

        $firstRedirect = $redirectInfo['redirects'][0];
        $finalUrl = $redirectInfo['final_url'];

        // Check if first redirect goes to HTTPS on the same host
        $firstRedirectParsed = parse_url($firstRedirect);
        $firstRedirectScheme = $firstRedirectParsed['scheme'] ?? '';
        $firstRedirectHost = $firstRedirectParsed['host'] ?? '';

        $finalParsed = parse_url($finalUrl);
        $finalScheme = $finalParsed['scheme'] ?? '';

        // Best case: First redirect is to HTTPS on same host
        if (strtolower($firstRedirectScheme) === 'https' && strtolower($firstRedirectHost) === strtolower($host)) {
            if (strtolower($finalScheme) === 'https') {
                $this->setResult(
                    5,
                    sprintf('HTTP properly redirects to HTTPS on the same host. Final destination: %s', $finalUrl),
                    $finalUrl,
                );

                return;
            }
        }

        // First redirect to different host before HTTPS
        if (strtolower($firstRedirectHost) !== strtolower($host)) {
            $this->setResult(
                2,
                sprintf(
                    'Initial redirect goes to a different host (%s) before HTTPS. This breaks HSTS. Redirect to HTTPS on same host first.',
                    $firstRedirectHost,
                ),
                implode(' -> ', array_merge([$httpUrl], $redirectInfo['redirects'])),
            );

            return;
        }

        // Redirect stays on HTTP
        if (strtolower($firstRedirectScheme) === 'http') {
            if (strtolower($finalScheme) === 'https') {
                $this->setResult(
                    3,
                    'HTTP eventually redirects to HTTPS, but not on the first redirect. Consider redirecting directly to HTTPS.',
                    implode(' -> ', array_merge([$httpUrl], $redirectInfo['redirects'])),
                );
            } else {
                $this->setResult(
                    1,
                    'HTTP redirects but final destination is not HTTPS.',
                    implode(' -> ', array_merge([$httpUrl], $redirectInfo['redirects'])),
                );
            }

            return;
        }

        $this->setResult(
            4,
            sprintf('Redirection chain detected. Final URL: %s', $finalUrl),
            implode(' -> ', array_merge([$httpUrl], $redirectInfo['redirects'])),
        );
    }

    /**
     * Follows and records the redirect chain from a given URL.
     *
     * This method manually follows redirects (3xx responses) to build
     * a complete picture of the redirect chain, which is essential for
     * evaluating whether HTTPS redirection happens correctly.
     *
     * @param string $url          The starting URL
     * @param int    $maxRedirects Maximum number of redirects to follow (default: 10)
     *
     * @return array{redirects: array<string>, final_url: string}|false
     *         Array with redirect chain and final URL, or false on failure
     */
    private function getRedirectChain(string $url, int $maxRedirects = 10): array|false
    {
        $redirects = [];
        $currentUrl = $url;

        for ($i = 0; $i < $maxRedirects; $i++) {
            $context = stream_context_create([
                'http' => [
                    'method' => 'HEAD',
                    'follow_location' => 0,
                    'timeout' => 10,
                    'ignore_errors' => true,
                ],
                'ssl' => [
                    'verify_peer' => false,
                    'verify_peer_name' => false,
                ],
            ]);

            $headers = @get_headers($currentUrl, true, $context);

            if ($headers === false) {
                if ($i === 0) {
                    return false;
                }
                break;
            }

            $headers = array_change_key_case($headers, CASE_LOWER);

            // Check for redirect status
            $statusLine = $headers[0] ?? '';
            if (!preg_match('/HTTP\/[\d.]+\s+(3\d{2})/', $statusLine, $matches)) {
                // Not a redirect, we've reached the final destination
                break;
            }

            // Get location header
            $location = $headers['location'] ?? null;
            if ($location === null) {
                break;
            }

            if (is_array($location)) {
                $location = end($location);
            }

            // Handle relative URLs
            if (!preg_match('/^https?:\/\//i', $location)) {
                $parsed = parse_url($currentUrl);
                $base = ( $parsed['scheme'] ?? 'http' ) . '://' . ( $parsed['host'] ?? '' );
                $location = $base . '/' . ltrim($location, '/');
            }

            $redirects[] = $location;
            $currentUrl = $location;
        }

        return [
            'redirects' => $redirects,
            'final_url' => $currentUrl,
        ];
    }
}
