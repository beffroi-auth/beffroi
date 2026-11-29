<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctrine;

use Beffroi\Core\Application\Notification\ChannelChangeNotice;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Application\Group\UpstreamMemberships;
use Beffroi\Core\Application\Identity\IdentityLinker;
use Beffroi\Core\Application\Identity\JustInTimeProvisioning;
use Beffroi\Core\Application\Identity\UpstreamProvisioningRefusalReason;
use Beffroi\Core\Application\Identity\UpstreamProvisioningRefusedException;
use Beffroi\Core\Application\Identity\UserProvisioner;
use Beffroi\Core\Bridge\Uid\SymfonyUuidGenerator;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Group\GroupMapping;
use Beffroi\Core\Domain\Group\GroupSource;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\LinkedIdentity;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\UpstreamProvider;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Port\AtomicWritesInterface;
use Beffroi\Core\Port\GroupMembershipRepositoryInterface;
use Beffroi\Core\Port\GroupRepositoryInterface;
use Beffroi\Core\Port\GroupsOfAPersonInterface;
use Beffroi\Core\Port\LinkedIdentityRepositoryInterface;
use Beffroi\Core\Port\ReservedUsernamesInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Beffroi\Core\Tests\Fixture\RecordingEventDispatcher;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;
use function array_map;

final class JustInTimeProvisioningTest extends DatabaseTestCase
{
    private const string ADDRESS = 'alice@acme.example';

    #[Test]
    public function aPersonWhoseLinkedIdentityFailsToBeWrittenIsNotKept(): void
    {
        // Given
        $identities = new class(self::service('test.beffroi.linked_identities', LinkedIdentityRepositoryInterface::class)) implements
            LinkedIdentityRepositoryInterface {
            public private(set) int $refused = 0;

            public function __construct(
                private readonly LinkedIdentityRepositoryInterface $stored,
            ) {
            }

            public function find(Tenant $tenant, string $provider, string $subject): ?LinkedIdentity
            {
                return $this->stored->find($tenant, $provider, $subject);
            }

            public function save(LinkedIdentity $identity): void
            {
                ++$this->refused;

                throw new RuntimeException('The linked identity could not be written.');
            }
        };
        $clock = new MockClock(self::now());
        $provisioning = new JustInTimeProvisioning(
            $identities,
            self::users(),
            self::service('test.beffroi.user_provisioner', UserProvisioner::class),
            new IdentityLinker($identities, new SymfonyUuidGenerator(), $clock),
            new RecordingEventDispatcher(),
            $clock,
            self::service('test.beffroi.atomic_writes', AtomicWritesInterface::class),
            new SymfonyUuidGenerator(),
            self::service('test.beffroi.upstream_memberships', UpstreamMemberships::class),
            self::service('test.beffroi.users', ReservedUsernamesInterface::class),
            self::service('test.beffroi.channel_change_notice', ChannelChangeNotice::class),
            new HeldAddresses(self::users(), new AddressesOneAtATime()),
        );

        // When
        try {
            $provisioning->personNamedBy(
                self::tenant(),
                new UpstreamProvider('https://idp.acme.example/saml', [new EmailDomain('acme.example')], ['given_name']),
                'a7f3c2e1-alice',
                new EmailAddress(self::ADDRESS),
                [
                    'given_name' => 'Alice',
                ],
                self::context(),
            );
        } catch (RuntimeException) {
        }

        // Then
        static::assertSame(1, $identities->refused);
        static::assertSame([], self::users()->findAllByEmail(self::tenant(), new EmailAddress(self::ADDRESS)));
        static::assertSame([], self::entityManager()->getUnitOfWork()->getIdentityMap()[User::class] ?? []);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aFirstSignInThatLosesARaceAtTheTableIsRefusedAndLeavesNothingManaged(): void
    {
        // Given
        $alice = self::provisioning(self::linkedIdentities(), self::users())
            ->personNamedBy(
                self::tenant(),
                self::provider(),
                'a7f3c2e1-alice',
                new EmailAddress(self::ADDRESS),
                [],
                self::context(),
            );
        self::entityManager()->clear();
        $identities = new readonly class(self::linkedIdentities()) implements LinkedIdentityRepositoryInterface {
            public function __construct(
                private LinkedIdentityRepositoryInterface $stored,
            ) {
            }

            public function find(Tenant $tenant, string $provider, string $subject): ?LinkedIdentity
            {
                return null;
            }

            public function save(LinkedIdentity $identity): void
            {
                $this->stored->save($identity);
            }
        };
        $users = new readonly class(self::users()) implements UserRepositoryInterface {
            public function __construct(
                private UserRepositoryInterface $stored,
            ) {
            }

            public function find(Uuid $id): ?User
            {
                return $this->stored->find($id);
            }

            public function findBySubject(Tenant $tenant, Subject $subject): ?User
            {
                return $this->stored->findBySubject($tenant, $subject);
            }

            public function findByUsername(Tenant $tenant, string $username): ?User
            {
                return null;
            }

            public function findAllByEmail(Tenant $tenant, EmailAddress $email): array
            {
                return [];
            }

            public function save(User $user): void
            {
                $this->stored->save($user);
            }
        };

        // When
        try {
            self::provisioning($identities, $users)
                ->personNamedBy(
                    self::tenant(),
                    self::provider(),
                    'a7f3c2e1-alice',
                    new EmailAddress(self::ADDRESS),
                    [],
                    self::context(),
                );
            static::fail('The sign-in was not refused.');
        } catch (UpstreamProvisioningRefusedException $refusal) {
            // Then
            static::assertSame(UpstreamProvisioningRefusalReason::IdentityLinkedMeanwhile, $refusal->reason);
            static::assertSame([], self::entityManager()->getUnitOfWork()->getIdentityMap()[User::class] ?? []);
            static::assertSame([$alice->id->toRfc4122()], array_map(
                static fn (User $user): string => $user->id->toRfc4122(),
                self::users()->findAllByEmail(self::tenant(), new EmailAddress(self::ADDRESS)),
            ));
        }
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aSignInThatLosesARaceOnAMembershipIsRefusedAndLeavesNothingManaged(): void
    {
        // Given
        $staff = new Group(Uuid::v7(), self::tenant(), 'Staff', GroupSource::Local, self::now());
        self::service('test.beffroi.groups', GroupRepositoryInterface::class)->save($staff);
        $mapping = new GroupMapping(['staff' => $staff]);
        self::provisioning(self::linkedIdentities(), self::users())
            ->personNamedBy(
                self::tenant(),
                self::provider(),
                'a7f3c2e1-alice',
                new EmailAddress(self::ADDRESS),
                [],
                self::context(),
                null,
                $mapping,
                ['staff'],
            );
        self::entityManager()->clear();
        $notThereYet = new readonly class implements GroupsOfAPersonInterface {
            public function of(User $user): array
            {
                return [];
            }
        };
        $memberships = new UpstreamMemberships(
            $notThereYet,
            self::service('test.beffroi.group_memberships', GroupMembershipRepositoryInterface::class),
            new SymfonyUuidGenerator(),
            new MockClock(self::now()),
        );

        // When
        try {
            self::provisioning(self::linkedIdentities(), self::users(), $memberships)
                ->personNamedBy(
                    self::tenant(),
                    self::provider(),
                    'a7f3c2e1-alice',
                    new EmailAddress(self::ADDRESS),
                    [],
                    self::context(),
                    null,
                    new GroupMapping([
                        'staff' => self::service('test.beffroi.groups', GroupRepositoryInterface::class)
                            ->findByName(self::tenant(), 'Staff') ?? static::fail('The group is gone.'),
                    ]),
                    ['staff'],
                );
            static::fail('The sign-in was not refused.');
        } catch (UpstreamProvisioningRefusedException $refusal) {
            // Then
            static::assertSame(
                [UpstreamProvisioningRefusalReason::MembershipWrittenMeanwhile, []],
                [$refusal->reason, self::entityManager()->getUnitOfWork()->getIdentityMap()[User::class] ?? []],
            );
        }
    }

    /**
     * RFC 8265 §3.3.4, RFC 7644 §5: the name a pair the reindex set aside shares, which an upstream provider would take.
     */
    #[Test]
    public function aFirstSignInUnderTheUsernameAPairTheReindexSetAsideSharesIsRefused(): void
    {
        // Given
        self::personOf01('carol@acme.example', 'carol');
        self::personOf01('Carol@acme.example', 'other-carol');
        self::reindex();

        // When
        try {
            self::provisioning(self::linkedIdentities(), self::users())
                ->personNamedBy(
                    self::tenant(),
                    self::provider(),
                    'a7f3c2e1-carol',
                    new EmailAddress('carol@acme.example'),
                    [],
                    self::context(),
                );
            static::fail('The sign-in was not refused.');
        } catch (UpstreamProvisioningRefusedException $refusal) {
            // Then
            static::assertSame(UpstreamProvisioningRefusalReason::AddressHeld, $refusal->reason);
        }
    }

    private static function provisioning(
        LinkedIdentityRepositoryInterface $identities,
        UserRepositoryInterface $users,
        ?UpstreamMemberships $memberships = null,
    ): JustInTimeProvisioning {
        $clock = new MockClock(self::now());

        return new JustInTimeProvisioning(
            $identities,
            $users,
            self::service('test.beffroi.user_provisioner', UserProvisioner::class),
            new IdentityLinker($identities, new SymfonyUuidGenerator(), $clock),
            new RecordingEventDispatcher(),
            $clock,
            self::service('test.beffroi.atomic_writes', AtomicWritesInterface::class),
            new SymfonyUuidGenerator(),
            $memberships ?? self::service('test.beffroi.upstream_memberships', UpstreamMemberships::class),
            self::service('test.beffroi.users', ReservedUsernamesInterface::class),
            self::service('test.beffroi.channel_change_notice', ChannelChangeNotice::class),
            new HeldAddresses($users, new AddressesOneAtATime()),
        );
    }

    private static function provider(): UpstreamProvider
    {
        return new UpstreamProvider('https://idp.acme.example/saml', [new EmailDomain('acme.example')]);
    }

    private static function linkedIdentities(): LinkedIdentityRepositoryInterface
    {
        return self::service('test.beffroi.linked_identities', LinkedIdentityRepositoryInterface::class);
    }

    private static function users(): UserRepositoryInterface
    {
        return self::service('test.beffroi.users', UserRepositoryInterface::class);
    }
}
