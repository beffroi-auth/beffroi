<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use Beffroi\Oidc\Exception\InvalidArgumentException;
use function in_array;
use function preg_match;
use function sprintf;
use function strtolower;

/**
 * RFC 5646 §2.1, well-formed, compared without case (§2.1.1)
 */
final readonly class LanguageTag
{
    private const string LANGTAG =
        '/^'
            . '(?:[a-z]{2,3}(?:-[a-z]{3}){0,3}|[a-z]{4,8})'
            . '(?:-[a-z]{4})?'
            . '(?:-(?:[a-z]{2}|[0-9]{3}))?'
            . '(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*'
            . '(?:-[0-9a-wy-z](?:-[a-z0-9]{2,8})+)*'
            . '(?:-x(?:-[a-z0-9]{1,8})+)?'
            . '$|^x(?:-[a-z0-9]{1,8})+$/Di';

    /**
     * RFC 5646 §2.2.8, the grandfathered tags the syntax of a tag does not hold.
     */
    private const array IRREGULAR = [
        'en-gb-oed',
        'i-ami',
        'i-bnn',
        'i-default',
        'i-enochian',
        'i-hak',
        'i-klingon',
        'i-lux',
        'i-mingo',
        'i-navajo',
        'i-pwn',
        'i-tao',
        'i-tay',
        'i-tsu',
        'sgn-be-fr',
        'sgn-be-nl',
        'sgn-ch-de',
    ];

    public string $value;

    /**
     * @throws InvalidArgumentException
     */
    public function __construct(string $value)
    {
        if (! self::isWellFormed($value)) {
            throw new InvalidArgumentException(sprintf('"%s" is no language tag (RFC 5646 section 2.1).', $value));
        }
        $this->value = strtolower($value);
    }

    public static function isWellFormed(string $value): bool
    {
        return preg_match(self::LANGTAG, $value) === 1 || in_array(strtolower($value), self::IRREGULAR, true);
    }
}
