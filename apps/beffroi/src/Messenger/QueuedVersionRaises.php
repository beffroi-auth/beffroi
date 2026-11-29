<?php

declare(strict_types=1);

namespace App\Messenger;

use function array_chunk;
use function array_map;
use App\Message\RaiseTheVersionsOfGroups;
use App\Message\RaiseTheVersionsOfPersons;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Port\VersionRaisesInterface;
use DateTimeImmutable;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Uid\Uuid;

/**
 * The raises of one write in messages of IDENTIFIERS_PER_MESSAGE at most, each sealed once, which the transport of the
 * raises writes in the transaction of that write (MessengerContract::VERSION_RAISES).
 */
final readonly class QueuedVersionRaises implements VersionRaisesInterface
{
    public const int IDENTIFIERS_PER_MESSAGE = 100;

    public function __construct(
        private MessageBusInterface $commandBus,
    ) {
    }

    public function raiseThePersons(array $users, DateTimeImmutable $at): void
    {
        foreach (array_chunk(array_map(static fn (User $user): Uuid => $user->id, $users), self::IDENTIFIERS_PER_MESSAGE) as $chunk) {
            $this->commandBus->dispatch(new RaiseTheVersionsOfPersons($chunk, $at));
        }
    }

    public function raiseTheGroups(array $groups, DateTimeImmutable $at): void
    {
        foreach (array_chunk(array_map(static fn (Group $group): Uuid => $group->id, $groups), self::IDENTIFIERS_PER_MESSAGE) as $chunk) {
            $this->commandBus->dispatch(new RaiseTheVersionsOfGroups($chunk, $at));
        }
    }
}
