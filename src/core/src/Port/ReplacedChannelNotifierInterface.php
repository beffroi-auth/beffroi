<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Credential\CredentialChange;
use DateTimeImmutable;

/**
 * Decision 0049: a change of a channel told to the channel it replaced, which no longer reaches the person once the
 * change is written.
 */
interface ReplacedChannelNotifierInterface
{
    /**
     * A change that replaced no channel is told to none.
     *
     * @param DateTimeImmutable|null $at when it is told, at once when null or past
     */
    public function tellTheReplaced(CredentialChange $change, ?DateTimeImmutable $at = null): void;
}
