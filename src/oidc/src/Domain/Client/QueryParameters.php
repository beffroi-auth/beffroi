<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use function http_build_query;
use const PHP_QUERY_RFC3986;
use function str_contains;

/**
 * RFC 6749 §3.1.2: the query a URI was registered with is retained, the parameters follow it
 */
final readonly class QueryParameters
{
    /**
     * @param non-empty-array<string, string> $parameters
     */
    public static function appendedTo(string $uri, array $parameters): string
    {
        $separator = str_contains($uri, '?') ? '&' : '?';

        return $uri . $separator . http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }
}
