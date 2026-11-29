<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;

/**
 * OIDC Registration §2
 */
interface ApplicationTypeInterface
{
    /**
     * @return non-empty-string
     */
    public function name(): string;

    /**
     * @throws InvalidRedirectUriException when a client of this kind does not register this redirection URI
     */
    public function assertAdmits(string $clientId, RedirectUri $redirectUri): void;
}
