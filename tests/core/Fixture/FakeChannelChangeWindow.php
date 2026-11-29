<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use function array_key_last;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Notification\ReplacedChannel;
use Beffroi\Core\Port\ChannelChangeWindowInterface;
use function count;
use DateTimeImmutable;

final class FakeChannelChangeWindow implements ChannelChangeWindowInterface
{
    /**
     * @var list<array{string, string}> the person and the claim of each change asked about for her channels
     */
    public private(set) array $asked = [];

    /**
     * @var list<array{string, string, string}> the person, the claim and the value of each replaced channel asked about
     */
    public private(set) array $askedForTheReplaced = [];

    /**
     * @param non-empty-list<string|null> $answers             when each change in turn is told to the channels of the
     *                                                         person, as a modifier of its moment, null for never; the
     *                                                         last one answers every change after it
     * @param non-empty-list<string|null> $answersForTheReplaced the same, for the channel each change replaced
     */
    public function __construct(
        private readonly array $answers = ['now'],
        private readonly array $answersForTheReplaced = ['now'],
    ) {
    }

    public function toldAt(User $user, string $claim, DateTimeImmutable $now): ?DateTimeImmutable
    {
        $this->asked[] = [$user->id->toRfc4122(), $claim];

        return self::answer($this->answers, count($this->asked), $now);
    }

    public function toldToTheReplacedAt(User $user, ReplacedChannel $replaced, DateTimeImmutable $now): ?DateTimeImmutable
    {
        $this->askedForTheReplaced[] = [$user->id->toRfc4122(), $replaced->claim, $replaced->value];

        return self::answer($this->answersForTheReplaced, count($this->askedForTheReplaced), $now);
    }

    /**
     * @param non-empty-list<string|null> $answers
     */
    private static function answer(array $answers, int $asked, DateTimeImmutable $now): ?DateTimeImmutable
    {
        $answer = $answers[$asked - 1] ?? $answers[array_key_last($answers)];

        return $answer === null ? null : $now->modify($answer);
    }
}
