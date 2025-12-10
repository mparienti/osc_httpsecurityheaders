<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Check;

/**
 * Abstract base class for all HTTP security header checks.
 *
 * This class provides common functionality for fetching HTTP headers,
 * extracting specific header values, and setting check results with scores.
 * All concrete security header checks should extend this class.
 */
abstract class AbstractCheck
{
    /**
     * Unique identifier for this check (e.g., 'strict_transport_security').
     *
     * @var string
     */
    protected readonly string $key;

    /**
     * Security rating score from 0 (worst) to 5 (best).
     * Null if the check has not been executed yet.
     *
     * @var int|null
     */
    protected ?int $note = null;

    /**
     * Human-readable result message describing the check outcome.
     * Null if the check has not been executed yet.
     *
     * @var string|null
     */
    protected ?string $result = null;

    /**
     * The actual value of the HTTP header that was checked.
     * Null if the header was not present or the check has not been executed.
     *
     * @var string|null
     */
    protected ?string $headerValue = null;

    /**
     * Returns the unique identifier for this check.
     *
     * @return string The check key (e.g., 'content_security_policy')
     */
    public function getKey(): string
    {
        return $this->key;
    }

    /**
     * Returns the security rating score from 0 to 5.
     *
     * @return int|null The score (0-5) or null if check not executed
     */
    public function getNote(): ?int
    {
        return $this->note;
    }

    /**
     * Returns the human-readable result message.
     *
     * @return string|null The result message or null if check not executed
     */
    public function getResult(): ?string
    {
        return $this->result;
    }

    /**
     * Returns the actual HTTP header value that was checked.
     *
     * @return string|null The header value or null if not present/not executed
     */
    public function getHeaderValue(): ?string
    {
        return $this->headerValue;
    }

    /**
     * Localized titles for this check.
     * Must be overridden in child classes.
     *
     * @var array<string, string>
     */
    protected const TITLES = [];

    /**
     * Localized descriptions for this check.
     * Must be overridden in child classes.
     *
     * @var array<string, string>
     */
    protected const DESCRIPTIONS = [];

    /**
     * Returns the localized title for this check.
     *
     * @param string $lang Language code (en, de, fr)
     *
     * @return string The localized title
     */
    public function getTitle(string $lang = 'en'): string
    {
        return static::TITLES[$lang] ?? static::TITLES['en'];
    }

    /**
     * Returns the localized description for this check.
     *
     * @param string $lang Language code (en, de, fr)
     *
     * @return string The localized description
     */
    public function getDescription(string $lang = 'en'): string
    {
        return static::DESCRIPTIONS[$lang] ?? static::DESCRIPTIONS['en'];
    }

    /**
     * Executes the security header check against the given URL.
     *
     * This method fetches headers from the URL and evaluates them
     * against security best practices, setting the result via setResult().
     *
     * @param string $url The URL to check
     */
    abstract public function check(string $url): void;

    /**
     * Fetches HTTP headers from a URL using a HEAD request.
     *
     * @param string $url             The URL to fetch headers from
     * @param bool   $followRedirects Whether to follow HTTP redirects (default: true)
     *
     * @return array<string, string|array<string>>|false Headers array with lowercase keys, or false on failure
     */
    protected function fetchHeaders(string $url, bool $followRedirects = true): array|false
    {
        $context = stream_context_create([
            'http' => [
                'method' => 'HEAD',
                'follow_location' => $followRedirects ? 1 : 0,
                'timeout' => 10,
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer' => false,
                'verify_peer_name' => false,
            ],
        ]);

        $headers = @get_headers($url, true, $context);

        if ($headers === false) {
            return false;
        }

        return array_change_key_case($headers, CASE_LOWER);
    }

    /**
     * Extracts a specific header value from the response headers array.
     *
     * When redirects occur, headers may contain arrays of values.
     * This method returns the last (final) value in such cases.
     *
     * @param array<string, string|array<string>> $headers    The headers array from fetchHeaders()
     * @param string                              $headerName The header name to extract (case-insensitive)
     *
     * @return string|null The header value, or null if not found
     */
    protected function getHeaderFromResponse(array $headers, string $headerName): ?string
    {
        $headerName = strtolower($headerName);

        if (!isset($headers[$headerName])) {
            return null;
        }

        $value = $headers[$headerName];

        // If multiple values (redirects), get the last one
        if (is_array($value)) {
            $value = end($value);
        }

        return trim((string) $value);
    }

    /**
     * Sets the check result with a score, message, and optional header value.
     *
     * The score is automatically clamped to the valid range of 0-5.
     *
     * @param int         $note        Security score (0 = worst, 5 = best)
     * @param string      $result      Human-readable result message
     * @param string|null $headerValue The actual header value (optional)
     */
    protected function setResult(int $note, string $result, ?string $headerValue = null): void
    {
        $this->note = max(0, min(5, $note));
        $this->result = $result;
        $this->headerValue = $headerValue;
    }
}
