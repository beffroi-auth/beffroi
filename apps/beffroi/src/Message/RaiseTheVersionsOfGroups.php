<?php

declare(strict_types=1);

namespace App\Message;

use DateTimeImmutable;
use Symfony\Component\Uid\Uuid;

final readonly class RaiseTheVersionsOfGroups implements VersionRaise
{
    /**
     * @param list<Uuid>        $groups in the order of their identifiers
     * @param DateTimeImmutable $at the instant of the change of membership, which their last change takes
     */
    public function __construct(
        public array $groups,
        public DateTimeImmutable $at,
    ) {
    }
}
