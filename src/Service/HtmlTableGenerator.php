<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Service;

use OxidSolutionCatalysts\HttpSecurityHeaders\Check\AbstractCheck;

/**
 * Generates HTML table snippets for security check results.
 *
 * Creates an HTML table displaying security check results with
 * score, title, and explanation columns. Each row is styled
 * with a CSS class based on the score (note-0 to note-5).
 */
class HtmlTableGenerator
{
    /**
     * Generates an HTML table from security check results.
     *
     * @param string $url  The URL to check
     * @param string $lang Language code for titles (en, de, fr)
     *
     * @return string The HTML table snippet
     */
    public static function generate(string $url, string $lang = 'en'): string
    {
        $checks = CheckGetter::getAllChecks();
        $checks = CheckRunner::runChecks($url, $checks);

        return self::generateFromChecks($checks, $lang);
    }

    /**
     * Generates an HTML table from an array of executed checks.
     *
     * @param AbstractCheck[] $checks Array of executed check instances
     * @param string          $lang   Language code for titles (en, de, fr)
     *
     * @return string The HTML table snippet
     */
    public static function generateFromChecks(array $checks, string $lang = 'en'): string
    {
        $html = self::generateTableHeader($lang);

        foreach ($checks as $check) {
            if (!$check instanceof AbstractCheck) {
                continue;
            }

            $html .= self::generateTableRow($check, $lang);
        }

        $html .= self::generateTableFooter();

        return $html;
    }

    /**
     * Generates the table opening tag and header row.
     *
     * @param string $lang Language code for header labels
     *
     * @return string HTML for table start and header
     */
    private static function generateTableHeader(string $lang): string
    {
        $headers = self::getHeaderLabels($lang);

        return sprintf(
            '<table class="security-checks-table">
    <thead>
        <tr>
            <th>%s</th>
            <th>%s</th>
            <th>%s</th>
        </tr>
    </thead>
    <tbody>
',
            self::escape($headers['score']),
            self::escape($headers['title']),
            self::escape($headers['result']),
        );
    }

    /**
     * Generates a table row for a single check result.
     *
     * @param AbstractCheck $check The executed check instance
     * @param string        $lang  Language code for title
     *
     * @return string HTML for the table row
     */
    private static function generateTableRow(AbstractCheck $check, string $lang): string
    {
        $note = $check->getNote() ?? 0;
        $title = $check->getTitle($lang);
        $result = $check->getResult() ?? '';

        return sprintf(
            '        <tr class="note-%d">
            <td>%d/5</td>
            <td>%s</td>
            <td>%s</td>
        </tr>
',
            $note,
            $note,
            self::escape($title),
            self::escape($result),
        );
    }

    /**
     * Generates the table closing tags.
     *
     * @return string HTML for table end
     */
    private static function generateTableFooter(): string
    {
        return '    </tbody>
</table>';
    }

    /**
     * Returns localized header labels.
     *
     * @param string $lang Language code (en, de, fr)
     *
     * @return array{score: string, title: string, result: string}
     */
    private static function getHeaderLabels(string $lang): array
    {
        $labels = [
            'en' => [
                'score' => 'Score',
                'title' => 'Check',
                'result' => 'Result',
            ],
            'de' => [
                'score' => 'Note',
                'title' => 'Prüfung',
                'result' => 'Ergebnis',
            ],
            'fr' => [
                'score' => 'Score',
                'title' => 'Vérification',
                'result' => 'Résultat',
            ],
        ];

        return $labels[$lang] ?? $labels['en'];
    }

    /**
     * Escapes a string for safe HTML output.
     *
     * @param string $value The value to escape
     *
     * @return string The escaped value
     */
    private static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
