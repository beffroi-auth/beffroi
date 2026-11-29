<?php

declare(strict_types=1);

namespace Beffroi\Core\Application\Identity\Member;

use Beffroi\Core\Application\Identity\AddressAlreadyHeldException;
use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\User;
use DateTimeImmutable;

/**
 * OIDC Core §5.1: a new address is unverified until the administrator says it was verified, and never one a person of a
 * directory or of an upstream provider holds (decision 0063).
 */
final readonly class EmailMember implements MemberInterface
{
    public const string NAME = 'email';

    public function __construct(
        private HeldAddresses $addresses,
    ) {
    }

    public function name(): string
    {
        return self::NAME;
    }

    public function heldAs(): string
    {
        return self::NAME;
    }

    public function of(User $user): array
    {
        return [
            self::NAME => $user->email?->value,
        ];
    }

    public function say(User $user, mixed $value, DateTimeImmutable $now): void
    {
        $value = Said::text($value, self::NAME);
        if ($value === $user->email?->value) {
            return;
        }
        $email = $value === null ? null : new EmailAddress($value);
        if ($email !== null && ! $this->addresses->mayHold($user->tenant, $email, $user->source, $user)) {
            throw new AddressAlreadyHeldException();
        }
        $user->changeEmail($email, false, $now);
    }
}
