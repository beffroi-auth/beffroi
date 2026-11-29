<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Notification\ReplacedChannel;
use Beffroi\Core\Exception\RuntimeException;
use Beffroi\Core\Port\ChannelChangeWindowInterface;
use DateTimeImmutable;

/**
 * A window whose lock or store fails, as a database gone between the write and the count does.
 */
final class ChannelChangeWindowThatFails implements ChannelChangeWindowInterface
{
    public function toldAt(User $user, string $claim, DateTimeImmutable $now): ?DateTimeImmutable
    {
        throw new RuntimeException('The window of the changes of a channel cannot be counted.');
    }

    public function toldToTheReplacedAt(User $user, ReplacedChannel $replaced, DateTimeImmutable $now): ?DateTimeImmutable
    {
        throw new RuntimeException('The window of the changes of a channel cannot be counted.');
    }
}
