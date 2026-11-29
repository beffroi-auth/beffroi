<?php

declare(strict_types=1);

namespace App\Http;

use function preg_match;

/**
 * The scheme of a private-use URI a page names in its Content-Security-Policy, that URI having no origin (CSP Level 3
 * §2.3.1 scheme-source, RFC 8252 §7.1): its name holds a period (RFC 8252 §8.4), so a scheme of the web such as
 * "https:", which would let the directive reach every site, is never one.
 */
final readonly class SourceScheme
{
    private const string SCHEME = '~^[A-Za-z][A-Za-z0-9+-]*\.[A-Za-z0-9+.-]*:\z~';

    public static function isOne(string $source): bool
    {
        return preg_match(self::SCHEME, $source) === 1;
    }
}
