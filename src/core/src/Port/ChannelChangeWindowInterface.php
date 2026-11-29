<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Notification\ReplacedChannel;
use Beffroi\Core\Exception\RuntimeException;
use DateTimeImmutable;

/**
 * Decision 0049: the changes of a channel of a person are counted in windows, those told to her channels apart from
 * those told to each channel a change replaced. The change that opens a window is told at once, the next one at its
 * end, and the others with that one. A bound, not a setting.
 */
interface ChannelChangeWindowInterface
{
    /**
     * When a change of the channel is told to the channels the person holds.
     *
     * @param string $claim the claim of the channel, OIDC Core §5.1
     *
     * @return DateTimeImmutable|null $now for the change that opens a window, its end for the next one, null for any
     *                                other, which that notice tells
     *
     * @throws RuntimeException when the window cannot be counted
     */
    public function toldAt(User $user, string $claim, DateTimeImmutable $now): ?DateTimeImmutable;

    /**
     * When a change is told to the channel it replaced, counted for that value alone.
     *
     * @return DateTimeImmutable|null $now for the first change that replaced that value in a window, its end for the
     *                                next one, null for any other, which that notice tells
     *
     * @throws RuntimeException when the window cannot be counted
     */
    public function toldToTheReplacedAt(User $user, ReplacedChannel $replaced, DateTimeImmutable $now): ?DateTimeImmutable;
}
