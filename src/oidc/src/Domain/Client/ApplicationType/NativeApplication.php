<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use function sprintf;

/**
 * OIDC Registration §2, RFC 8252 §7.1, §7.3
 *
 * Localhost is a name a public client never registers (RFC 8252 §8.3), a rule of every public client.
 */
final readonly class NativeApplication implements ApplicationTypeInterface
{
    public function name(): string
    {
        return 'native';
    }

    public function assertAdmits(string $clientId, RedirectUri $redirectUri): void
    {
        if ($redirectUri->isOfAPrivateUseScheme() || $redirectUri->isLoopbackOrLocalhost()) {
            return;
        }

        throw new InvalidRedirectUriException('redirect_uris', null, sprintf(
            'The client "%s" is a native application and registers "%s": a native client is sent back to a URI of a private-use scheme, or in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).',
            $clientId,
            $redirectUri->value,
        ));
    }
}
