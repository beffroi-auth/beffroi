<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Authorization;

use Beffroi\Core\Domain\Session\AuthenticationSession;
use Beffroi\Oidc\Domain\Client\ClientRegistration;
use DateTimeImmutable;

/**
 * OIDC Core §3.1.2.1, OIDC Registration §2
 */
final readonly class MaxAge
{
    /**
     * @param int|null $seconds null when neither the request nor its client names one
     */
    private function __construct(
        private ?int $seconds,
    ) {
    }

    /**
     * @param int|null $requested the max_age of the request, which overrides the default of its client
     */
    public static function of(?int $requested, ClientRegistration $registration): self
    {
        return new self($requested ?? $registration->defaultMaxAge);
    }

    public function isExceededBy(AuthenticationSession $session, DateTimeImmutable $now): bool
    {
        // Seconds compared as integers: modify() misreads a relative format past 13 digits, without an error.
        return $this->seconds !== null && ($now->getTimestamp() - $session->authenticatedAt()->getTimestamp()) > $this->seconds;
    }
}
