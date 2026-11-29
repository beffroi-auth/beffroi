<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

use Beffroi\Oidc\Domain\Client\RedirectUri;

/**
 * OIDC Registration §2
 *
 * What §2 holds a web client to binds a client of the implicit grant alone, which this provider does not serve: a web
 * client registers every redirection URI the provider takes.
 */
final readonly class WebApplication implements ApplicationTypeInterface
{
    public function name(): string
    {
        return 'web';
    }

    public function assertAdmits(string $clientId, RedirectUri $redirectUri): void
    {
    }
}
