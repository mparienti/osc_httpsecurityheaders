<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Service;

/**
 * Generates CSS styles for security check result tables.
 *
 * Provides CSS variables and rules for color-coding table rows
 * based on security check scores (0-5).
 */
class CssGenerator
{
    /**
     * Color values for each score level.
     * Score 5 (best) = dark green, Score 0 (worst) = dark red.
     *
     * @var array<int, string>
     */
    private const SCORE_COLORS = [
        5 => '#1b5e20', // Dark green - excellent
        4 => '#558b2f', // Light green - good
        3 => '#f9a825', // Dark yellow - acceptable
        2 => '#fdd835', // Light yellow - warning
        1 => '#e65100', // Orange - poor
        0 => '#b71c1c', // Dark red - critical
    ];

    /**
     * Generates complete CSS snippet with variables and rules.
     *
     * @return string The CSS snippet
     */
    public static function generate(): string
    {
        $css = self::generateVariables();
        $css .= "\n";
        $css .= self::generateRules();

        return $css;
    }

    /**
     * Generates CSS custom properties (variables) for score colors.
     *
     * @return string CSS :root block with color variables
     */
    public static function generateVariables(): string
    {
        $variables = [];

        foreach (self::SCORE_COLORS as $score => $color) {
            $variables[] = sprintf('    --color-note-%d: %s;', $score, $color);
        }

        return ":root {\n" . implode("\n", $variables) . "\n}";
    }

    /**
     * Generates CSS rules for table row background colors.
     *
     * @return string CSS rules for .note-X classes
     */
    public static function generateRules(): string
    {
        $rules = [];

        for ($score = 0; $score <= 5; $score++) {
            $rules[] = sprintf(
                ".note-%d {\n    background-color: var(--color-note-%d);\n}",
                $score,
                $score,
            );
        }

        return implode("\n\n", $rules);
    }
}
