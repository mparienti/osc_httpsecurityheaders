<?php

declare(strict_types=1);

namespace OxidSolutionCatalysts\HttpSecurityHeaders\Service;

use OxidSolutionCatalysts\HttpSecurityHeaders\Check\AbstractCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\ContentSecurityPolicyCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\ContentTypeOptionsCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\CrossOriginResourcePolicyCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\CrossOriginResourceSharingCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\RedirectionCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\ReferrerPolicyCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\StrictTransportSecurityCheck;
use OxidSolutionCatalysts\HttpSecurityHeaders\Check\XFrameOptionsCheck;

class CheckGetter
{
    /**
     * Registry of available checks mapped by their key.
     * Add new check classes here as they are created.
     *
     * @var array<string, class-string<AbstractCheck>>
     */
    private const CHECK_REGISTRY = [
        'content_security_policy' => ContentSecurityPolicyCheck::class,
        'content_type_options' => ContentTypeOptionsCheck::class,
        'cross_origin_resource_policy' => CrossOriginResourcePolicyCheck::class,
        'cross_origin_resource_sharing' => CrossOriginResourceSharingCheck::class,
        'redirection' => RedirectionCheck::class,
        'referrer_policy' => ReferrerPolicyCheck::class,
        'strict_transport_security' => StrictTransportSecurityCheck::class,
        'x_frame_options' => XFrameOptionsCheck::class,
    ];

    /**
     * Get a check instance by its key.
     *
     * @param string $key The unique key identifying the check
     * @return AbstractCheck|null The check instance or null if not found
     */
    public static function getCheck(string $key): ?AbstractCheck
    {
        if (!isset(self::CHECK_REGISTRY[$key])) {
            return null;
        }

        $checkClass = self::CHECK_REGISTRY[$key];

        return new $checkClass();
    }

    /**
     * Get all available check instances.
     *
     * @return AbstractCheck[]
     */
    public static function getAllChecks(): array
    {
        $checks = [];

        foreach (self::CHECK_REGISTRY as $key => $checkClass) {
            $checks[$key] = new $checkClass();
        }

        return $checks;
    }

    /**
     * Get all available check keys.
     *
     * @return string[]
     */
    public static function getAvailableKeys(): array
    {
        return array_keys(self::CHECK_REGISTRY);
    }
}
