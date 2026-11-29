<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Identity\User;
use DateTimeImmutable;

/**
 * The versions of the other side of a membership, raised by an increment of their own once the unit of the write that
 * changed the membership is committed, recorded in that unit and retried: each rises at least once for each change, its
 * last change with it (RFC 7644 §3.14, RFC 7643 §3.1, RFC 9110 §8.8.1).
 */
interface VersionRaisesInterface
{
    /**
     * @param list<User> $users
     */
    public function raiseThePersons(array $users, DateTimeImmutable $at): void;

    /**
     * @param list<Group> $groups
     */
    public function raiseTheGroups(array $groups, DateTimeImmutable $at): void;
}
