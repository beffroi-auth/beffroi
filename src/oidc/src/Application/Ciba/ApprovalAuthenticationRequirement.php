<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Ciba;

use Beffroi\Core\Domain\Session\AuthenticationContextClass;
use Beffroi\Core\Domain\Session\AuthenticationSession;
use Beffroi\Core\Port\CredentialRepositoryInterface;
use Beffroi\Oidc\Domain\Authorization\MaxAge;
use Beffroi\Oidc\Domain\Authorization\RequestedAuthenticationContext;
use Beffroi\Oidc\Domain\Grant\ApprovableRequestInterface;
use Beffroi\Oidc\Domain\Interaction\StepUp;
use Beffroi\Oidc\Port\ProvableMethodsInterface;
use DateTimeImmutable;

/**
 * What the session that approves a request on a page of the provider owes first: CIBA Core §10.1, RFC 8628 §3.3.
 */
final readonly class ApprovalAuthenticationRequirement
{
    public function __construct(
        private ProvableMethodsInterface $provable,
        private CredentialRepositoryInterface $credentials,
    ) {
    }

    /**
     * OIDC Registration §2: neither CIBA Core §7.1 nor RFC 8628 §3.1 carries a max_age, so the default of the client is
     * the one that applies. A proof given since the person was asked for this approval meets it, whatever the default.
     *
     * @param DateTimeImmutable|null $askedAt when the person was sent to sign in again for this approval
     */
    public function asksToAuthenticateAgain(
        ApprovableRequestInterface $record,
        AuthenticationSession $session,
        DateTimeImmutable $now,
        ?DateTimeImmutable $askedAt = null,
    ): bool {
        if (! $record->mayBeAnsweredBy($session->user)) {
            return false;
        }
        if ($askedAt !== null && $session->authenticatedAt()->getTimestamp() >= $askedAt->getTimestamp()) {
            return false;
        }

        return MaxAge::of(null, $record->client->registration)->isExceededBy($session, $now);
    }

    public function stepUpFor(ApprovableRequestInterface $record, AuthenticationSession $session): ?StepUp
    {
        if (! $record->mayBeAnsweredBy($session->user)) {
            // A session that may not answer owes nothing: the record refuses it for who it is.
            return null;
        }
        $context = $this->of($record);

        return $context->stepUpFor($session, $context->isInQuestion() ? $this->credentials->findByUser($session->user) : []);
    }

    public function classFor(ApprovableRequestInterface $record, AuthenticationSession $session): AuthenticationContextClass
    {
        return $this->of($record)->classFor($session);
    }

    private function of(ApprovableRequestInterface $record): RequestedAuthenticationContext
    {
        return RequestedAuthenticationContext::against(
            $record->requestedAuthenticationContext(),
            $record->tenant,
            $this->provable->provableMethods($record->tenant),
        );
    }
}
