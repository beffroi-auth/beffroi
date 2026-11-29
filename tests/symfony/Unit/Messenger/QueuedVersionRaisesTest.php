<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Messenger;

use function array_map;
use App\Message\RaiseTheVersionsOfGroups;
use App\Message\RaiseTheVersionsOfPersons;
use App\Messenger\QueuedVersionRaises;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Group\GroupSource;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Tests\Fixture\Fixtures;
use function count;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function range;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Uid\Uuid;

final class QueuedVersionRaisesTest extends TestCase
{
    /**
     * @var list<object>
     */
    private array $dispatched = [];

    #[Test]
    public function theRaisesOfOneWriteGoInMessagesOfAHundredIdentifiersAtMost(): void
    {
        // Given
        $tenant = Fixtures::tenant();
        $users = array_map(static fn (int $n): User => User::create(Uuid::v7(), $tenant, new Subject('s' . $n), 'u' . $n, Fixtures::now()), range(1, 250));

        // When
        $this->raises()->raiseThePersons($users, Fixtures::now());

        // Then
        static::assertSame(
            [100, 100, 50],
            array_map(static fn (object $message): int => $message instanceof RaiseTheVersionsOfPersons ? count($message->users) : 0, $this->dispatched),
        );
    }

    #[Test]
    public function theRaisesOfOneWriteKeepTheOrderTheyAreGiven(): void
    {
        // Given
        $tenant = Fixtures::tenant();
        $groups = [
            new Group(Uuid::v7(), $tenant, 'first', GroupSource::Local, Fixtures::now()),
            new Group(Uuid::v7(), $tenant, 'second', GroupSource::Local, Fixtures::now()),
        ];
        $at = new DateTimeImmutable('2026-09-15 11:00:00');

        // When
        $this->raises()->raiseTheGroups($groups, $at);

        // Then
        static::assertEquals([new RaiseTheVersionsOfGroups([$groups[0]->id, $groups[1]->id], $at)], $this->dispatched);
    }

    private function raises(): QueuedVersionRaises
    {
        $bus = static::createStub(MessageBusInterface::class);
        $bus->method('dispatch')->willReturnCallback(function (object $message): Envelope {
            $this->dispatched[] = $message;

            return Envelope::wrap($message);
        });

        return new QueuedVersionRaises($bus);
    }
}
