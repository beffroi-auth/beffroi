<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Token;

use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use function hash_equals;
use SensitiveParameter;

/**
 * A refresh token at the one moment both its record and its value exist.
 */
final readonly class IssuedRefreshToken
{
    public function __construct(
        public RefreshToken $token,
        #[SensitiveParameter]
        public string $value,
    ) {
        if (! hash_equals($token->tokenHash, DrawnSecret::digestOf($value))) {
            throw new InvalidArgumentException('The refresh token record is the hash of the value.');
        }
    }
}
