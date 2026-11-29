<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client;

use function array_merge;
use function array_unique;
use function array_values;
use Beffroi\Oidc\Domain\Client\AssertionMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientAuthenticationMethodInterface;

/**
 * RFC 8414 §2, OIDC Discovery §3
 *
 * What token_endpoint_auth_signing_alg_values_supported announces and a registration is held to.
 */
final readonly class AssertionAlgorithmNames
{
    /**
     * @param list<ClientAuthenticationMethodInterface> $methods
     *
     * @return list<non-empty-string>
     */
    public static function of(array $methods): array
    {
        $algorithms = [];
        foreach ($methods as $method) {
            if ($method instanceof AssertionMethodInterface) {
                $algorithms = array_merge($algorithms, $method->assertionSigningAlgorithms());
            }
        }

        return array_values(array_unique($algorithms));
    }
}
