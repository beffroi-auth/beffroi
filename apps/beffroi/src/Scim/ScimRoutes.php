<?php

declare(strict_types=1);

namespace App\Scim;

use function rawurldecode;
use function str_starts_with;

/**
 * spec/scim.md section 5.1: the base path of the module ends in the version, right before the endpoint of a resource
 * (RFC 7644 §3.13), and the name of each route carries the protocol plane.
 */
final class ScimRoutes
{
    public const string BASE_PATH = '/scim/v2';

    public const string USERS = 'beffroi_protocol_scim_users';

    public const string NO_ENDPOINT = 'No endpoint of SCIM is served at this path.';

    private function __construct()
    {
    }

    /**
     * @param string $pathInfo the path of the request as it arrives, which is decoded once here as the router decodes
     *                         it before it matches (RFC 3986 §6.2.2.2), so that "/%73cim/v2" is the base path too
     */
    public static function holds(string $pathInfo): bool
    {
        $path = rawurldecode($pathInfo);

        return $path === self::BASE_PATH || str_starts_with($path, self::BASE_PATH . '/');
    }
}
