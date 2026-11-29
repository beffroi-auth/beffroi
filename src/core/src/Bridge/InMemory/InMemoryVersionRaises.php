<?php

declare(strict_types=1);

namespace Beffroi\Core\Bridge\InMemory;

use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Port\VersionRaisesInterface;
use DateTimeImmutable;

/**
 * Raises at once: the objects are the ones the repositories of this bridge hold, and no unit is ever committed.
 */
final class InMemoryVersionRaises implements VersionRaisesInterface
{
    public function raiseThePersons(array $users, DateTimeImmutable $at): void
    {
        foreach ($users as $user) {
            $user->membershipChanged($at);
        }
    }

    public function raiseTheGroups(array $groups, DateTimeImmutable $at): void
    {
        foreach ($groups as $group) {
            $group->membershipChanged($at);
        }
    }
}
