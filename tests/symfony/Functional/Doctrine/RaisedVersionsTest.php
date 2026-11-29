<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctrine;

use Doctrine\Common\EventManager;
use App\Doctrine\EntityManagers;
use App\Doctrine\RowVersions;
use App\Message\RaiseTheVersionsOfGroups;
use App\Message\RaiseTheVersionsOfPersons;
use App\MessageHandler\RaiseTheVersionsOfGroupsHandler;
use App\MessageHandler\RaiseTheVersionsOfPersonsHandler;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Group\GroupSource;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Port\GroupRepositoryInterface;
use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\EntityManager;
use Doctrine\Persistence\ManagerRegistry;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Symfony\Component\Uid\Uuid;

/**
 * Each test plays a raise as its transport does: a first delivery whose statement is lost, then the retry.
 */
final class RaisedVersionsTest extends DatabaseTestCase
{
    /**
     * RFC 7644 §3.14, RFC 9110 §8.8.1, RFC 7643 §3.1
     */
    #[Test]
    public function theRaiseOfPersonsThatFailedIsMadeByItsRetry(): void
    {
        // Given
        $user = self::user();
        $handler = new RaiseTheVersionsOfPersonsHandler(new RowVersions(self::managersLosingTheFirstUpdate()));
        $command = new RaiseTheVersionsOfPersons([$user->id], self::now()->modify('+1 hour'));
        self::failToHandle(static fn () => $handler($command));

        // When
        $handler($command);

        // Then
        self::reload();
        $found = self::entityManager()->find(User::class, $user->id) ?? static::fail('The person was not stored.');
        static::assertEquals([2, self::now()->modify('+1 hour')], [$found->version, $found->updatedAt]);
    }

    /**
     * RFC 7644 §3.14, RFC 9110 §8.8.1, RFC 7643 §3.1
     */
    #[Test]
    public function theRaiseOfGroupsThatFailedIsMadeByItsRetry(): void
    {
        // Given
        $group = new Group(Uuid::v7(), self::tenant(), 'staff', GroupSource::Local, self::now());
        self::service('test.beffroi.groups', GroupRepositoryInterface::class)->save($group);
        $handler = new RaiseTheVersionsOfGroupsHandler(new RowVersions(self::managersLosingTheFirstUpdate()));
        $command = new RaiseTheVersionsOfGroups([$group->id], self::now()->modify('+1 hour'));
        self::failToHandle(static fn () => $handler($command));

        // When
        $handler($command);

        // Then
        self::reload();
        $found = self::entityManager()->find(Group::class, $group->id) ?? static::fail('The group was not stored.');
        static::assertEquals([2, self::now()->modify('+1 hour')], [$found->version, $found->updatedAt]);
    }

    /**
     * RFC 7644 §3.14
     */
    #[Test]
    public function aRaiseOfAPersonGoneSinceIsPassedOver(): void
    {
        // Given
        $handler = new RaiseTheVersionsOfPersonsHandler(new RowVersions(self::managers()));

        // When
        $handler(new RaiseTheVersionsOfPersons([Uuid::v7()], self::now()));

        // Then
        static::assertSame(0, self::entityManager()->getConnection()->fetchOne('SELECT COUNT(*) FROM beffroi_user WHERE version > 1'));
    }

    /**
     * @param callable(): void $delivery
     */
    private static function failToHandle(callable $delivery): void
    {
        $failed = false;
        try {
            $delivery();
        } catch (RuntimeException) {
            $failed = true;
        }
        static::assertTrue($failed, 'The first delivery did not fail.');
    }

    private static function managersLosingTheFirstUpdate(): EntityManagers
    {
        $default = self::entityManager();
        $configuration = clone $default->getConnection()->getConfiguration();
        $configuration->setMiddlewares([...$configuration->getMiddlewares(), new FirstUpdateFails()]);
        $file = static::getContainer()->getParameter('beffroi_test.database');
        static::assertIsString($file);
        $events = $default->getEventManager();
        static::assertInstanceOf(EventManager::class, $events);
        $manager = new EntityManager(
            DriverManager::getConnection(['driver' => 'pdo_sqlite', 'path' => $file], $configuration),
            $default->getConfiguration(),
            $events,
        );
        $registry = static::createStub(ManagerRegistry::class);
        $registry->method('getManagerForClass')->willReturn($manager);

        return new EntityManagers($registry);
    }
}
