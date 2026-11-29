<?php

declare(strict_types=1);

namespace App\Message;

use DateTimeImmutable;
use Symfony\Component\Uid\Uuid;

final readonly class RaiseTheVersionsOfPersons implements VersionRaise
{
    /**
     * @param list<Uuid>        $users   in the order of their identifiers
     * @param DateTimeImmutable $at the instant of the change of membership, which their last change takes
     */
    public function __construct(
        public array $users,
        public DateTimeImmutable $at,
    ) {
    }
}
