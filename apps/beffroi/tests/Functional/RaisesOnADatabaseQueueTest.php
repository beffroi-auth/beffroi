<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Doctrine\TenantProvider;
use App\Doctrine\TenantSynchronizer;
use App\Tests\Functional\Versions\DatabaseLane;
use Beffroi\Core\Application\Group\MembershipWrites;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Group\GroupMembership;
use Beffroi\Core\Domain\Group\GroupSource;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\AtomicWritesInterface;
use Beffroi\Core\Port\GroupMembershipRepositoryInterface;
use Beffroi\Core\Port\GroupRepositoryInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use DateTimeImmutable;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Uid\Uuid;

/**
 * The raises of the other side of a membership on a queue of the database, as the transport of the raises is: a row of
 * the transaction of the write, which leaves once that write is committed and never when it rolls back.
 */
final class RaisesOnADatabaseQueueTest extends KernelTestCase
{
    private const string CREATED_AT = '2026-09-15 10:00:00';

    private User $person;

    private Group $group;

    protected function setUp(): void
    {
        $synchronizer = self::getContainer()->get('test.beffroi.tenant_synchronizer');
        static::assertInstanceOf(TenantSynchronizer::class, $synchronizer);
        $synchronizer->synchronize();
        DatabaseLane::forget(self::database());
        $drawn = Uuid::v7()->toRfc4122();
        $this->person = User::create(Uuid::v7(), self::tenant(), new Subject($drawn), $drawn, new DateTimeImmutable(self::CREATED_AT));
        $this->group = new Group(Uuid::v7(), self::tenant(), $drawn, GroupSource::Local, new DateTimeImmutable(self::CREATED_AT));
        self::manager()->persist($this->person);
        self::manager()->persist($this->group);
        self::manager()->flush();
    }

    protected function tearDown(): void
    {
        DatabaseLane::forget(self::database());
        self::database()->executeStatement('DELETE FROM beffroi_group WHERE id = ?', [$this->group->id->toRfc4122()]);
        self::database()->executeStatement('DELETE FROM beffroi_user WHERE id = ?', [$this->person->id->toRfc4122()]);
        parent::tearDown();
    }

    /**
     * RFC 7644 §3.14, RFC 7643 §4.1.2
     */
    #[Test]
    public function theRaiseOfAPersonWaitsInTheQueueOnceTheWriteOnTheGroupIsCommitted(): void
    {
        // When
        self::writes()->onTheGroup($this->group, [$this->membership()], [], new DateTimeImmutable('2026-09-15 11:00:00'));

        // Then
        static::assertSame([1, 1], [DatabaseLane::waiting(self::database()), self::versionOfThePerson($this->person)]);
    }

    /**
     * RFC 7644 §3.14, RFC 7643 §3.1 and §4.1.2
     */
    #[Test]
    public function theQueueDrainedRaisesThePersonAndMovesTheirLastChange(): void
    {
        // Given
        self::writes()->onTheGroup($this->group, [$this->membership()], [], new DateTimeImmutable('2026-09-15 11:00:00'));

        // When
        DatabaseLane::drain(self::database(), self::getContainer());

        // Then
        static::assertSame(
            ['version' => 2, 'updated_at' => '2026-09-15 11:00:00'],
            self::database()->fetchAssociative('SELECT version, updated_at FROM beffroi_user WHERE id = ?', [$this->person->id->toRfc4122()]),
        );
    }

    #[Test]
    public function aWriteThatRollsBackQueuesNoRaise(): void
    {
        // When
        try {
            self::atomicWrites()->atomically(function (): void {
                self::writes()->onTheGroup($this->group, [$this->membership()], [], new DateTimeImmutable('2026-09-15 11:00:00'));

                throw new RuntimeException('The unit rolls back.');
            });
        } catch (RuntimeException) {
        }

        // Then
        static::assertSame(0, DatabaseLane::waiting(self::database()));
    }

    private function membership(): GroupMembership
    {
        return new GroupMembership(Uuid::v7(), $this->group, $this->person, GroupSource::Local, new DateTimeImmutable('2026-09-15 11:00:00'));
    }

    private static function writes(): MembershipWrites
    {
        $users = self::getContainer()->get(UserRepositoryInterface::class);
        $memberships = self::getContainer()->get(GroupMembershipRepositoryInterface::class);
        $groups = self::getContainer()->get(GroupRepositoryInterface::class);
        static::assertInstanceOf(UserRepositoryInterface::class, $users);
        static::assertInstanceOf(GroupMembershipRepositoryInterface::class, $memberships);
        static::assertInstanceOf(GroupRepositoryInterface::class, $groups);

        return new MembershipWrites($users, $memberships, $groups, self::atomicWrites(), DatabaseLane::raises(self::database()));
    }

    private static function atomicWrites(): AtomicWritesInterface
    {
        $writes = self::getContainer()->get(AtomicWritesInterface::class);
        static::assertInstanceOf(AtomicWritesInterface::class, $writes);

        return $writes;
    }

    private static function versionOfThePerson(User $user): mixed
    {
        return self::database()->fetchOne('SELECT version FROM beffroi_user WHERE id = ?', [$user->id->toRfc4122()]);
    }

    private static function tenant(): Tenant
    {
        $provider = self::getContainer()->get('test.beffroi.tenant_provider');
        static::assertInstanceOf(TenantProvider::class, $provider);

        return $provider->provide();
    }

    private static function manager(): EntityManagerInterface
    {
        $manager = self::getContainer()->get('doctrine.orm.entity_manager');
        static::assertInstanceOf(EntityManagerInterface::class, $manager);

        return $manager;
    }

    private static function database(): Connection
    {
        $connection = self::getContainer()->get('doctrine.dbal.default_connection');
        static::assertInstanceOf(Connection::class, $connection);

        return $connection;
    }
}
