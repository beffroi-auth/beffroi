<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use function sprintf;

/**
 * OIDC Registration §2
 *
 * A custom scheme, which §2 admits as well, is refused by the provider for every client (ClientUri).
 */
final readonly class NativeApplication implements ApplicationTypeInterface
{
    public function name(): string
    {
        return 'native';
    }

    public function assertAdmits(string $clientId, RedirectUri $redirectUri): void
    {
        if ($redirectUri->isLoopbackOrLocalhost()) {
            return;
        }

        throw new InvalidRedirectUriException('redirect_uris', null, sprintf(
            'The client "%s" is a native application and registers "%s": a native client sends its browser back in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).',
            $clientId,
            $redirectUri->value,
        ));
    }
}
