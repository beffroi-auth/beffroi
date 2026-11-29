<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Consent;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Oidc\Domain\Authorization\AuthorizationRequest;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Port\ConsentRepositoryInterface;

/**
 * OIDC Core §8, RFC 8252 §8.6, decision 0006
 *
 * A client is told who a person is only when an authorization of it would name her without asking her anything.
 */
final readonly class SharedIdentity
{
    public function __construct(
        private ConsentRepositoryInterface $consents,
    ) {
    }

    /**
     * With no request to read a redirect URI from, every one the client registered must assure its identity.
     */
    public function isSharedWith(User $user, Client $client): bool
    {
        return $client->registration->identityIsAssuredAtEveryRedirectUri() && $this->isConsented($user, $client);
    }

    public function isSharedThrough(User $user, AuthorizationRequest $request): bool
    {
        return $request->client->registration->identityIsAssuredAt($request->redirectUri) && $this->isConsented($user, $request->client);
    }

    private function isConsented(User $user, Client $client): bool
    {
        return ! $client->registration->requiresConsent || $this->consents->findActive($user, $client) !== null;
    }
}
