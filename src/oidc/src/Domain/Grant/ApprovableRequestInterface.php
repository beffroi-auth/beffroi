<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Grant;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Domain\Authorization\AuthenticationContextRequest;
use Beffroi\Oidc\Domain\Client\Client;

/**
 * CIBA Core §10.1, RFC 8628 §3.3
 *
 * A request a person approves on a page of the provider, apart from any authorization request.
 */
interface ApprovableRequestInterface
{
    public Tenant $tenant { get; }

    public Client $client { get; }

    public function mayBeAnsweredBy(User $user): bool;

    public function requestedAuthenticationContext(): AuthenticationContextRequest;
}
