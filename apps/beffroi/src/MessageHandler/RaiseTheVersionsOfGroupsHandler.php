<?php

declare(strict_types=1);

namespace App\MessageHandler;

use App\Doctrine\RowVersions;
use App\Message\RaiseTheVersionsOfGroups;
use Beffroi\Core\Domain\Group\Group;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * One relative statement per row, in the order of the identifiers, and no column opened. Nothing here catches a
 * failure, which the transport retries: a raise made twice is a version a weak tag tolerates, a raise never made a
 * version behind its change (RFC 9110 §8.8.1). A row gone since is passed over.
 */
#[AsMessageHandler]
final readonly class RaiseTheVersionsOfGroupsHandler
{
    public function __construct(
        private RowVersions $versions,
    ) {
    }

    public function __invoke(RaiseTheVersionsOfGroups $command): void
    {
        foreach ($command->groups as $id) {
            $this->versions->raise(Group::class, $id, 1, $command->at);
        }
    }
}
