<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use Beffroi\Oidc\Exception\InvalidArgumentException;
use function in_array;
use function preg_match;
use function sprintf;
use function str_contains;
use function str_starts_with;
use function strlen;
use function strtolower;
use function substr;

/**
 * RFC 8252 §7.1, RFC 7595 §3.8
 *
 * The browser hands what is sent there to the application of the device that claimed the scheme: there is no host, no
 * port and no origin of the web.
 */
final readonly class PrivateUseUri implements RedirectionEndpointInterface
{
    /**
     * RFC 3986 §3.1
     */
    private const string SCHEME = '~^([A-Za-z][A-Za-z0-9+.-]*):~';

    /**
     * RFC 3986 §3.3, §3.4: the slash that opens the path, then what a path and a query admit
     */
    private const string PATH_AND_QUERY = '#^/(?:[A-Za-z0-9._~!$&\'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*\z#';

    private const array SCHEMES_OF_THE_WEB = ['http', 'https'];

    public string $value;

    public string $scheme;

    public null $host;

    public null $origin;

    /**
     * @throws InvalidArgumentException
     */
    public function __construct(string $value)
    {
        $scheme = self::schemeOf($value);
        if ($scheme === null || self::isOfTheWeb($scheme)) {
            throw new InvalidArgumentException(sprintf('The URI "%s" is not written in a private-use scheme (RFC 8252 section 7.1).', $value));
        }
        if (! str_contains($scheme, '.')) {
            throw new InvalidArgumentException(sprintf(
                'The URI "%s" registered for a client is neither HTTPS nor of a private-use scheme, whose name holds a period, being the reverse of a domain name its application controls, such as com.example.app (RFC 8252 section 8.4, RFC 7595 section 3.8).',
                $value,
            ));
        }
        $path = substr($value, strlen($scheme) + 1);
        if (! str_starts_with($path, '/') || str_starts_with($path, '//')) {
            throw new InvalidArgumentException(sprintf(
                'The URI "%s" registered for a client is of a private-use scheme, which names no authority: a single slash follows the scheme (RFC 8252 section 7.1, RFC 3986 section 3.2).',
                $value,
            ));
        }
        if (str_contains($path, '#')) {
            throw new InvalidArgumentException(sprintf('The URI "%s" registered for a client must not carry a fragment (RFC 6749 section 3.1.2).', $value));
        }
        if (preg_match(self::PATH_AND_QUERY, $path) !== 1) {
            throw new InvalidArgumentException(sprintf(
                'The URI "%s" registered for a client holds a character that a path and a query do not admit (RFC 3986 sections 3.3 and 3.4).',
                $value,
            ));
        }

        $this->value = $value;
        $this->scheme = $scheme;
        $this->host = null;
        $this->origin = null;
    }

    /**
     * Whether the value names a scheme, and one other than http and https.
     */
    public static function isOutsideTheWeb(string $value): bool
    {
        $scheme = self::schemeOf($value);

        return $scheme !== null && ! self::isOfTheWeb($scheme);
    }

    /**
     * CSP Level 3 §2.3.1: the scheme alone, there being no origin to name
     */
    public function formActionSource(): string
    {
        return $this->scheme . ':';
    }

    /**
     * A browser hands the application the URI alone, never the body of a form.
     */
    public function receivesAFormPost(): bool
    {
        return false;
    }

    private static function schemeOf(string $value): ?string
    {
        return preg_match(self::SCHEME, $value, $parts) === 1 ? strtolower($parts[1]) : null;
    }

    private static function isOfTheWeb(string $scheme): bool
    {
        return in_array($scheme, self::SCHEMES_OF_THE_WEB, true);
    }
}
