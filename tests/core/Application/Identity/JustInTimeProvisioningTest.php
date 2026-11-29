<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity;

use Beffroi\Core\Tests\Fixture\RecordingCredentialChangeNotifier;
use Beffroi\Core\Tests\Fixture\ChannelChangeNotices;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Application\Identity\HeldAddresses;
use function array_map;
use function str_repeat;
use Beffroi\Core\Application\Identity\FederatedDomains;
use Beffroi\Core\Bridge\InMemory\InMemoryUpstreamProviders;
use Beffroi\Core\Application\Credential\ActiveCredentials;
use Beffroi\Core\Application\Credential\ActivePassword;
use Beffroi\Core\Application\Credential\BreachedPasswordRefusal;
use Beffroi\Core\Application\Credential\EnrolmentRefusal;
use Beffroi\Core\Application\Group\MembershipAlreadyHeldException;
use Beffroi\Core\Application\Group\UpstreamMemberships;
use Beffroi\Core\Application\Identity\IdentityAlreadyLinkedException;
use Beffroi\Core\Application\Identity\IdentityLinker;
use Beffroi\Core\Application\Identity\JustInTimeProvisioning;
use Beffroi\Core\Application\Identity\UpstreamProvisioningRefusalReason;
use Beffroi\Core\Application\Identity\UpstreamProvisioningRefusedException;
use Beffroi\Core\Application\Identity\UserAlreadyExistsException;
use Beffroi\Core\Application\Identity\UserProvisioner;
use Beffroi\Core\Bridge\InMemory\InMemoryGroupMembershipRepository;
use Beffroi\Core\Domain\Group\Group;
use Beffroi\Core\Domain\Group\GroupMapping;
use Beffroi\Core\Domain\Group\GroupMembership;
use Beffroi\Core\Domain\Group\GroupSource;
use Beffroi\Core\Bridge\InMemory\InMemoryCredentialRepository;
use Beffroi\Core\Bridge\InMemory\InMemoryLinkedIdentityRepository;
use Beffroi\Core\Bridge\InMemory\InMemoryUserRepository;
use Beffroi\Core\Bridge\Password\NativePasswordHasher;
use Beffroi\Core\Bridge\Uid\FixedUuidGenerator;
use Beffroi\Core\Bridge\Uid\SymfonyUuidGenerator;
use Beffroi\Core\Domain\Event\PersonProvisioned;
use Beffroi\Core\Domain\Event\GroupMembershipAdded;
use Beffroi\Core\Domain\Event\GroupMembershipRemoved;
use Beffroi\Core\Domain\Author\AnUpstreamProvider;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\LinkedIdentity;
use Beffroi\Core\Domain\Identity\Profile;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\UpstreamProvider;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Session\RequestContext;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\UsernameUniquenessPendingException;
use Beffroi\Core\Port\AtomicWritesInterface;
use Beffroi\Core\Port\GroupMembershipRepositoryInterface;
use Beffroi\Core\Port\LinkedIdentityRepositoryInterface;
use Beffroi\Core\Port\ReservedUsernamesInterface;
use Beffroi\Core\Port\UserRepositoryInterface;
use Beffroi\Core\Port\UuidGeneratorInterface;
use Beffroi\Core\Tests\Fixture\BreachedPasswordsOfARecord;
use Beffroi\Core\Tests\Fixture\FixedClaims;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Core\Tests\Fixture\RecordingEventDispatcher;
use Beffroi\Core\Tests\Fixture\ReservedUsernamesOfARecord;
use Beffroi\Core\Tests\Fixture\WritesAsTheyCome;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Closure;
use RuntimeException;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;

/**
 * Decisions 0002 and 0029
 */
final class JustInTimeProvisioningTest extends TestCase
{
    private const string PROVIDER = 'https://idp.acme.example/saml';

    private const string SUBJECT = 'a7f3c2e1-alice';

    private const string ADDRESS = 'alice@acme.example';

    /**
     * An address, and no username: a Roman numeral has a compatibility equivalent (RFC 8265 §3.6, example 10).
     */
    private const string NO_USERNAME = "henry\u{2163}@acme.example";

    private Tenant $tenant;

    private UpstreamProvider $provider;

    private InMemoryUserRepository $users;

    private InMemoryLinkedIdentityRepository $identities;

    private RecordingEventDispatcher $events;

    private MockClock $clock;

    private WritesAsTheyCome $writes;

    private UserProvisioner $provisioner;

    private IdentityLinker $linker;

    private JustInTimeProvisioning $provisioning;

    private InMemoryGroupMembershipRepository $memberships;

    private RecordingCredentialChangeNotifier $notifier;
    private AddressesOneAtATime $sections;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->provider = new UpstreamProvider(self::PROVIDER, [new EmailDomain('acme.example')], ['given_name', 'family_name', 'birthdate']);
        $this->users = new InMemoryUserRepository();
        $this->identities = new InMemoryLinkedIdentityRepository();
        $this->events = new RecordingEventDispatcher();
        $this->clock = new MockClock('2026-10-22T09:00:00+00:00');
        $this->writes = new WritesAsTheyCome();
        $this->sections = new AddressesOneAtATime($this->writes);
        $this->provisioner = $this->provisionerWriting($this->users);
        $this->linker = new IdentityLinker($this->identities, new SymfonyUuidGenerator(), $this->clock);
        $this->memberships = new InMemoryGroupMembershipRepository();
        $this->notifier = new RecordingCredentialChangeNotifier();
        $this->provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator());
    }

    #[Test]
    public function aFirstSignInCreatesThePersonTheProviderNames(): void
    {
        // When
        $alice = $this->signIn();

        // Then
        static::assertSame($alice, $this->users->find($alice->id));
        static::assertSame($this->tenant, $alice->tenant);
        static::assertSame(self::ADDRESS, $alice->username);
        static::assertSame(self::ADDRESS, $alice->email?->value);
        static::assertTrue($alice->emailVerified);
        static::assertEquals(new Profile(givenName: 'Alice', familyName: 'Liddell'), $alice->profile);
        static::assertEquals(UserSource::upstream(self::PROVIDER, ['email', 'given_name', 'family_name']), $alice->source);
        static::assertEquals($this->clock->now(), $alice->createdAt);
    }

    /**
     * RFC 7643 §3.1
     */
    #[Test]
    public function aFirstSignInCreatesThePersonWholeAtTheFirstVersionLastChangedWhenCreated(): void
    {
        // When
        $alice = $this->provisioning->personNamedBy(
            $this->tenant,
            $this->provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            ['given_name' => 'Alice'],
            Fixtures::context(),
            '+33 1 23 45 67 89',
        );

        // Then
        static::assertSame([1, $alice->createdAt], [$alice->version, $alice->updatedAt]);
    }

    #[Test]
    public function aFirstSignInLinksThePersonToTheSubjectTheProviderGave(): void
    {
        // When
        $alice = $this->signIn();

        // Then
        $identities = $this->identities->of($alice);
        static::assertCount(1, $identities);
        static::assertSame($identities[0], $this->identities->find($this->tenant, self::PROVIDER, self::SUBJECT));
        static::assertSame(
            [
                'given_name' => 'Alice',
                'family_name' => 'Liddell',
                'email' => self::ADDRESS,
            ],
            $identities[0]->claims,
        );
    }

    #[Test]
    public function aFirstSignInAnnouncesThePersonCreated(): void
    {
        // Given
        $context = Fixtures::context();

        // When
        $alice = $this->signIn(context: $context);

        // Then
        $announced = $this->events->of(PersonProvisioned::class);
        static::assertCount(1, $announced);
        static::assertSame($this->tenant, $announced[0]->tenant);
        static::assertSame($alice->subject, $announced[0]->person);
        static::assertSame(self::PROVIDER, $announced[0]->provider);
        static::assertEquals($this->clock->now(), $announced[0]->occurredAt);
        static::assertSame($context, $announced[0]->context);
    }

    #[Test]
    public function aFirstSignInWritesThePersonAndItsLinkedIdentityAsOneUnit(): void
    {
        // When
        $this->signIn();

        // Then
        static::assertSame(1, $this->writes->units);
    }

    #[Test]
    public function aFirstSignInHoldsWhatTheProviderFillsAndSaid(): void
    {
        // When
        $alice = $this->signIn();

        // Then
        static::assertFalse($alice->source->holds('birthdate'));
    }

    /**
     * Decision 0063, spec/scim.md P-14
     */
    #[Test]
    public function aFirstSignInWritesThePersonUnderTheLockOfTheirAddress(): void
    {
        // When
        $this->signIn();

        // Then
        static::assertSame([[self::ADDRESS], [1]], [$this->sections->entered, $this->sections->unitsWithin]);
    }

    /**
     * Decision 0063, spec/scim.md P-14
     */
    #[Test]
    public function aNewAddressALaterSignInSaysIsWrittenUnderItsLock(): void
    {
        // Given
        $this->signIn();

        // When
        $this->signIn('alice.liddell@acme.example');

        // Then
        static::assertSame(
            [[self::ADDRESS, 'alice.liddell@acme.example'], [1, 1]],
            [$this->sections->entered, $this->sections->unitsWithin],
        );
    }

    #[Test]
    public function aSecondSignInCreatesNothing(): void
    {
        // Given
        $alice = $this->signIn();

        // When
        $again = $this->signIn();

        // Then
        static::assertSame($alice, $again);
        static::assertCount(1, $this->identities->of($alice));
        static::assertCount(1, $this->events->of(PersonProvisioned::class));
    }

    #[Test]
    public function aSecondSignInWritesWhatTheProviderSaysNow(): void
    {
        // Given
        $alice = $this->signIn();
        $this->clock->sleep(3600);

        // When
        $this->signIn('alice.liddell@acme.example', [
            'given_name' => 'Alicia',
            'family_name' => 'Liddell-Hargreaves',
        ]);

        // Then
        static::assertSame('alice.liddell@acme.example', $alice->email?->value);
        static::assertTrue($alice->emailVerified);
        static::assertEquals(new Profile(givenName: 'Alicia', familyName: 'Liddell-Hargreaves'), $alice->profile);
        static::assertEquals($this->clock->now(), $alice->updatedAt);
        static::assertSame(
            [
                'given_name' => 'Alicia',
                'family_name' => 'Liddell-Hargreaves',
                'email' => 'alice.liddell@acme.example',
            ],
            $this->identities->of($alice)[0]->claims,
        );
    }

    /**
     * Decision 0049, decision 0066, CNIL délibération n° 2022-100 point 55
     */
    #[Test]
    public function anAddressTheProviderRewritesAtASignInIsToldToTheOneItReplaced(): void
    {
        // Given
        $this->signIn();

        // When
        $this->signIn('alice.liddell@acme.example');

        // Then
        static::assertSame([self::ADDRESS], $this->notifier->replacedValues());
    }

    /**
     * Decision 0049, RFC 5321 §2.4
     */
    #[Test]
    public function aSignInThatWritesTheAddressWithOtherCapitalsTellsNothing(): void
    {
        // Given
        $this->signIn();

        // When
        $this->signIn('Alice@Acme.example');

        // Then
        static::assertSame([[], []], [$this->notifier->told, $this->notifier->toldTheReplaced]);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function aSignInThatWritesTheAddressAsItWasTellsNothing(): void
    {
        // Given
        $this->signIn();

        // When
        $this->signIn();

        // Then
        static::assertSame([[], []], [$this->notifier->told, $this->notifier->toldTheReplaced]);
    }

    /**
     * @param array<string, string> $claims
     */
    #[Test]
    #[DataProvider('provideClaimsTheProviderLetsGo')]
    public function aClaimTheProviderNoLongerFillsOrSaysIsReleased(UpstreamProvider $provider, array $claims): void
    {
        // Given
        $alice = $this->signIn();

        // When
        $this->signIn(claims: $claims, provider: $provider);

        // Then
        static::assertEquals(UserSource::upstream(self::PROVIDER, ['email', 'family_name']), $alice->source);
        static::assertEquals(new Profile(givenName: 'Alice', familyName: 'Hargreaves'), $alice->profile);
    }

    /**
     * @return iterable<string, array{UpstreamProvider, array<string, string>}>
     */
    public static function provideClaimsTheProviderLetsGo(): iterable
    {
        $declared = new UpstreamProvider(self::PROVIDER, [new EmailDomain('acme.example')], ['given_name', 'family_name', 'birthdate']);
        yield 'a claim it no longer sends' => [
            $declared,
            [
                'family_name' => 'Hargreaves',
            ],
        ];
        yield 'a claim its declaration no longer names' => [
            new UpstreamProvider(self::PROVIDER, [new EmailDomain('acme.example')], ['family_name']),
            [
                'given_name' => 'Alicia',
                'family_name' => 'Hargreaves',
            ],
        ];
    }

    #[Test]
    public function aReleasedClaimCanBeDescribedByHand(): void
    {
        // Given
        $alice = $this->signIn();
        $this->signIn(claims: [
            'family_name' => 'Liddell',
        ]);

        // When
        $this->provisioner->setProfile($alice, new Profile(givenName: 'Ali', familyName: 'Liddell'));

        // Then
        static::assertEquals(new Profile(givenName: 'Ali', familyName: 'Liddell'), $alice->profile);
    }

    #[Test]
    public function aSignInThroughAProviderThatIsNotTheSourceOfThePersonRefreshesTheSnapshotOnly(): void
    {
        // Given
        $alice = $this->provisioner->create($this->tenant, 'alice', new EmailAddress('alice@home.example'));
        $this->linker->link($alice, self::PROVIDER, self::SUBJECT);

        // When
        $this->signIn();

        // Then
        static::assertSame('alice@home.example', $alice->email?->value);
        static::assertFalse($alice->emailVerified);
        static::assertEquals(Profile::empty(), $alice->profile);
        static::assertSame(
            [
                'given_name' => 'Alice',
                'family_name' => 'Liddell',
                'email' => self::ADDRESS,
            ],
            $this->identities->of($alice)[0]->claims,
        );
    }

    /**
     * Decision 0029
     */
    #[Test]
    public function anAddressOutsideTheDomainsOfTheProviderIsRefused(): void
    {
        // When
        $refusal = $this->failToSignIn('alice@initech.example');

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::OutsideItsDomains, $refusal->reason);
    }

    /**
     * RFC 8265 §3.3, §3.6
     */
    #[Test]
    public function aLaterSignInUnderAnAddressThatIsNoUsernameWritesTheAddressAndKeepsTheUsername(): void
    {
        // Given
        $alice = $this->signIn();

        // When
        $this->signIn(self::NO_USERNAME);

        // Then
        static::assertSame([self::NO_USERNAME, self::ADDRESS], [$alice->email?->value, $alice->username]);
    }

    /**
     * RFC 8265 §3.3.4
     */
    #[Test]
    public function aFirstSignInWhileTheUsernamesOfTheTenantAreNotAllComparedIsRefused(): void
    {
        // Given
        $users = new readonly class($this->users) implements UserRepositoryInterface {
            public function __construct(
                private InMemoryUserRepository $stored,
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
                return $this->stored->findByUsername($tenant, $username);
            }

            public function findAllByEmail(Tenant $tenant, EmailAddress $email): array
            {
                return $this->stored->findAllByEmail($tenant, $email);
            }

            public function save(User $user): void
            {
                throw new UsernameUniquenessPendingException('No person is created meanwhile.');
            }
        };
        $this->provisioner = $this->provisionerWriting($users);
        $this->provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), users: $users);

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::UsernameUniquenessPending, $refusal->reason);
    }

    /**
     * RFC 8265 §3.3, §3.6
     */
    #[Test]
    public function aFirstSignInWhoseAddressIsNoUsernameIsRefused(): void
    {
        // When
        $refusal = $this->failToSignIn(self::NO_USERNAME);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::UsernameRefused, $refusal->reason);
    }

    #[Test]
    #[DataProvider('provideAddressesBobHolds')]
    public function anAddressAnotherPersonHoldsIsRefused(string $address): void
    {
        // Given
        $this->provisioner->create($this->tenant, 'bob', new EmailAddress('bob@acme.example'), true);

        // When
        $refusal = $this->failToSignIn($address);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::AddressHeld, $refusal->reason);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAddressesBobHolds(): iterable
    {
        yield 'as it was written' => ['bob@acme.example'];
        yield 'its domain in another case' => ['bob@ACME.example'];
        yield 'its local part in another case' => ['Bob@acme.example'];
    }

    #[Test]
    public function anAddressAnotherPersonIsNamedByIsRefused(): void
    {
        // Given
        $this->provisioner->create($this->tenant, self::ADDRESS);

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::AddressHeld, $refusal->reason);
    }

    /**
     * RFC 8265 §3.3.4, decision 0065
     */
    #[Test]
    public function aFirstSignInUnderAReservedUsernameIsRefusedAsAnAddressHeld(): void
    {
        // Given
        $this->provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), reserved: new ReservedUsernamesOfARecord([self::ADDRESS]));

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::AddressHeld, $refusal->reason);
    }

    /**
     * RFC 8265 §3.3.4, decision 0065
     */
    #[Test]
    public function aLaterSignInUnderAReservedUsernameIsRefusedAsAnAddressHeld(): void
    {
        // Given
        $this->provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), reserved: new ReservedUsernamesOfARecord(['alicia@acme.example']));
        $this->signIn();

        // When
        $refusal = $this->failToSignIn('alicia@acme.example');

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::AddressHeld, $refusal->reason);
    }

    #[Test]
    public function aDrawnSubjectAPersonAlreadyHasIsRefused(): void
    {
        // Given
        $drawn = Uuid::fromString('5f0c7a5e-9b0e-4c8e-9a51-0d4b8d3c2a11');
        $this->provisioner->create($this->tenant, 'bob', subject: new Subject($drawn->toRfc4122()));
        $this->provisioning = $this->provisioningDrawing(new FixedUuidGenerator([$drawn]));

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::DrawnSubjectTaken, $refusal->reason);
    }

    #[Test]
    public function anIdentityLinkedMeanwhileIsRefusedWithoutNamingItsPerson(): void
    {
        // Given
        $bob = $this->provisioner->create($this->tenant, 'bob');
        $this->linker->link($bob, self::PROVIDER, self::SUBJECT);
        $this->provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), new class implements LinkedIdentityRepositoryInterface {
            public function find(Tenant $tenant, string $provider, string $subject): ?LinkedIdentity
            {
                return null;
            }

            public function save(LinkedIdentity $identity): void
            {
            }
        });

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::IdentityLinkedMeanwhile, $refusal->reason);
        static::assertNull($refusal->getPrevious());
    }

    /**
     * @param array<string, string> $claims
     */
    #[Test]
    #[DataProvider('provideRefusedFirstSignIns')]
    public function aRefusedFirstSignInCreatesNobody(string $address, array $claims): void
    {
        // Given
        $this->provisioner->create($this->tenant, 'bob', new EmailAddress('bob@acme.example'), true);
        $this->provisioner->create($this->tenant, 'carol@acme.example');

        // When
        try {
            $this->signIn($address, $claims);
        } catch (InvalidArgumentException|UpstreamProvisioningRefusedException) {
        }

        // Then
        static::assertNull($this->identities->find($this->tenant, self::PROVIDER, self::SUBJECT));
        static::assertSame([], $this->events->events);
        static::assertSame(0, $this->writes->units);
    }

    /**
     * @return iterable<string, array{string, array<string, string>}>
     */
    public static function provideRefusedFirstSignIns(): iterable
    {
        yield 'outside the domains of the provider' => ['alice@initech.example', []];
        yield 'held by another person' => ['bob@acme.example', []];
        yield 'the username of another person' => ['carol@acme.example', []];
        yield 'no username' => [self::NO_USERNAME, []];
        yield 'a claim the profile refuses' => [
            self::ADDRESS,
            [
                'given_name' => 'Alice',
                'family_name' => 'Liddell',
                'birthdate' => 'the first of May',
            ],
        ];
    }

    #[Test]
    public function anEmptySubjectIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('A person an upstream provider names carries the subject it gave.');

        // When
        $this->provisioning->personNamedBy($this->tenant, $this->provider, '', new EmailAddress(self::ADDRESS), [], Fixtures::context());
    }

    /**
     * Decision 0029
     */
    #[Test]
    #[DataProvider('provideAddressesASecondSignInCannotWrite')]
    public function aSecondSignInThatWouldWriteAnAddressTheProviderCannotWriteIsRefused(string $address, UpstreamProvisioningRefusalReason $reason): void
    {
        // Given
        $this->provisioner->create($this->tenant, 'bob', new EmailAddress('bob@acme.example'), true);
        $this->provisioner->create($this->tenant, 'carol@acme.example');
        $this->signIn();

        // When
        $refusal = $this->failToSignIn($address);

        // Then
        static::assertSame($reason, $refusal->reason);
    }

    /**
     * @return iterable<string, array{string, UpstreamProvisioningRefusalReason}>
     */
    public static function provideAddressesASecondSignInCannotWrite(): iterable
    {
        yield 'outside the domains of the provider' => ['alice@initech.example', UpstreamProvisioningRefusalReason::OutsideItsDomains];
        yield 'held by another person' => ['bob@acme.example', UpstreamProvisioningRefusalReason::AddressHeld];
        yield 'held by another person under another spelling' => ['Bob@acme.example', UpstreamProvisioningRefusalReason::AddressHeld];
        yield 'the username of another person' => ['carol@acme.example', UpstreamProvisioningRefusalReason::AddressHeld];
    }

    #[Test]
    #[DataProvider('provideRefusedSecondSignIns')]
    public function aRefusedSecondSignInWritesNothing(string $address): void
    {
        // Given
        $this->provisioner->create($this->tenant, 'bob', new EmailAddress('bob@acme.example'), true);
        $this->provisioner->create($this->tenant, 'carol@acme.example');
        $alice = $this->signIn();

        // When
        try {
            $this->signIn($address, [
                'given_name' => 'Alicia',
            ]);
        } catch (UpstreamProvisioningRefusedException) {
        }

        // Then
        static::assertSame(1, $this->writes->units);
        static::assertSame(self::ADDRESS, $alice->email?->value);
        static::assertSame(self::ADDRESS, $alice->username);
        static::assertEquals(new Profile(givenName: 'Alice', familyName: 'Liddell'), $alice->profile);
        static::assertEquals(UserSource::upstream(self::PROVIDER, ['email', 'given_name', 'family_name']), $alice->source);
        static::assertSame(self::ADDRESS, $this->identities->of($alice)[0]->claims['email']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRefusedSecondSignIns(): iterable
    {
        yield 'outside the domains of the provider' => ['alice@initech.example'];
        yield 'held by another person' => ['bob@acme.example'];
        yield 'the username of another person' => ['carol@acme.example'];
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aDisabledPersonIsRefused(): void
    {
        // Given
        $this->signIn()->disable($this->clock->now());

        // When
        $refusal = $this->failToSignIn(self::ADDRESS);

        // Then
        static::assertSame(UpstreamProvisioningRefusalReason::PersonDisabled, $refusal->reason);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aDisabledPersonIsWrittenNothing(): void
    {
        // Given
        $alice = $this->signIn();
        $alice->disable($this->clock->now());

        // When
        try {
            $this->signIn('alicia@acme.example', [
                'given_name' => 'Alicia',
            ]);
        } catch (UpstreamProvisioningRefusedException) {
        }

        // Then
        static::assertSame(1, $this->writes->units);
        static::assertSame(self::ADDRESS, $alice->email?->value);
        static::assertSame(self::ADDRESS, $alice->username);
        static::assertEquals(new Profile(givenName: 'Alice', familyName: 'Liddell'), $alice->profile);
        static::assertSame(self::ADDRESS, $this->identities->of($alice)[0]->claims['email']);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aDisabledPersonTheConsoleLinkedKeepsTheirSnapshot(): void
    {
        // Given
        $alice = $this->provisioner->create($this->tenant, 'alice', new EmailAddress('alice@home.example'));
        $this->linker->link($alice, self::PROVIDER, self::SUBJECT);
        $alice->disable($this->clock->now());

        // When
        try {
            $this->signIn();
        } catch (UpstreamProvisioningRefusedException) {
        }

        // Then
        static::assertSame([0, []], [$this->writes->units, $this->identities->of($alice)[0]->claims]);
    }

    #[Test]
    public function aNewAddressRenamesThePerson(): void
    {
        // Given
        $alice = $this->signIn();

        // When
        $this->signIn('alice.liddell@acme.example');

        // Then
        static::assertSame('alice.liddell@acme.example', $alice->username);
        static::assertSame($alice, $this->users->findByUsername($this->tenant, 'alice.liddell@acme.example'));
    }

    #[Test]
    public function theOldAddressOfARenamedPersonIsFreedForTheNextOne(): void
    {
        // Given
        $alice = $this->signIn();
        $this->signIn('alice.liddell@acme.example');

        // When
        $next = $this->signIn(subject: 'b81d4e02-the-next-alice');

        // Then
        static::assertFalse($next->id->equals($alice->id));
        static::assertSame(self::ADDRESS, $next->username);
    }

    #[Test]
    public function anAddressThePersonAlreadyHoldsIsNotAskedAgain(): void
    {
        // Given
        $alice = $this->signIn();
        $this->provisioner->create($this->tenant, 'alice-at-home', new EmailAddress(self::ADDRESS));

        // When
        $again = $this->signIn();

        // Then
        static::assertSame($alice, $again);
    }

    #[Test]
    #[DataProvider('provideSpellingsOfAlicesMailbox')]
    public function theMailboxThePersonHoldsSpeltAnotherWayIsWritten(string $address): void
    {
        // Given
        $alice = $this->signIn();
        $this->provisioner->create($this->tenant, 'alice-at-home', new EmailAddress(self::ADDRESS));

        // When
        $this->signIn($address);

        // Then
        static::assertSame($address, $alice->email?->value);
        static::assertSame($address, $alice->username);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideSpellingsOfAlicesMailbox(): iterable
    {
        yield 'its domain in another case' => ['alice@ACME.example'];
        yield 'its local part in another case' => ['Alice@acme.example'];
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function theGroupsTheProviderAssertsAreWrittenInTheUnitOfThePerson(): void
    {
        // Given
        $memberships = new class($this->memberships, $this->writes) implements GroupMembershipRepositoryInterface {
            /**
             * @var list<bool>
             */
            public private(set) array $inside = [];

            public function __construct(
                private readonly GroupMembershipRepositoryInterface $stored,
                private readonly WritesAsTheyCome $writes,
            ) {
            }

            public function save(GroupMembership $membership): void
            {
                $this->inside[] = $this->writes->open;
                $this->stored->save($membership);
            }

            public function remove(GroupMembership $membership): bool
            {
                return $this->stored->remove($membership);
            }
        };
        $provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), memberships: $memberships);

        // When
        $alice = $provisioning->personNamedBy(
            $this->tenant,
            $this->provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            [],
            Fixtures::context(),
            null,
            $this->members(),
            ['staff'],
        );

        // Then
        static::assertSame([true], $memberships->inside);
        static::assertSame(1, $this->writes->units);
        static::assertSame('Staff', $this->memberships->of($alice)[0]->group->name);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aPersonWhoseGroupsFailToBeWrittenIsNotAnnounced(): void
    {
        // Given
        $memberships = new class implements GroupMembershipRepositoryInterface {
            public function save(GroupMembership $membership): void
            {
                throw new RuntimeException('The membership could not be written.');
            }

            public function remove(GroupMembership $membership): bool
            {
                return false;
            }
        };
        $provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), memberships: $memberships);

        // When
        try {
            $provisioning->personNamedBy(
                $this->tenant,
                $this->provider,
                self::SUBJECT,
                new EmailAddress(self::ADDRESS),
                [],
                Fixtures::context(),
                null,
                $this->members(),
                ['staff'],
            );
        } catch (RuntimeException) {
        }

        // Then
        static::assertSame([], $this->events->events);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aFirstSignInAnnouncesTheGroupsTheProviderGrants(): void
    {
        // Given
        $members = $this->members();
        $context = Fixtures::context();

        // When
        $alice = $this->signInAsserting($members, ['staff'], context: $context);

        // Then
        $announced = $this->events->of(GroupMembershipAdded::class);
        static::assertCount(1, $announced);
        static::assertSame($this->tenant, $announced[0]->tenant);
        static::assertSame($alice->subject, $announced[0]->person);
        static::assertSame($members->groupsOf(['staff'])[0]->id, $announced[0]->groupId);
        static::assertSame('Staff', $announced[0]->group);
        static::assertEquals(new AnUpstreamProvider(self::PROVIDER), $announced[0]->author);
        static::assertEquals($this->clock->now(), $announced[0]->occurredAt);
        static::assertSame($context, $announced[0]->context);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aSignInAnnouncesTheGroupsTheProviderNoLongerAsserts(): void
    {
        // Given
        $members = $this->members();
        $alice = $this->signInAsserting($members, ['staff']);
        $this->clock->modify('+1 day');
        $context = Fixtures::context();

        // When
        $this->signInAsserting($members, [], context: $context);

        // Then
        $announced = $this->events->of(GroupMembershipRemoved::class);
        static::assertCount(1, $announced);
        static::assertSame($this->tenant, $announced[0]->tenant);
        static::assertSame($alice->subject, $announced[0]->person);
        static::assertSame($members->groupsOf(['staff'])[0]->id, $announced[0]->groupId);
        static::assertSame('Staff', $announced[0]->group);
        static::assertEquals(new AnUpstreamProvider(self::PROVIDER), $announced[0]->author);
        static::assertEquals($this->clock->now(), $announced[0]->occurredAt);
        static::assertSame($context, $announced[0]->context);
    }

    /**
     * beffroi/saml S-56, SAML Metadata §2.2.1
     */
    #[Test]
    public function theLongestEntityIdThatMapsGroupsNamesItselfTheAuthorOfTheMemberships(): void
    {
        // Given
        $entityId = 'https://idp.acme.example/' . str_repeat('a', 999);
        $provider = new UpstreamProvider($entityId, [new EmailDomain('acme.example')]);

        // When
        $this->provisioning->personNamedBy(
            $this->tenant,
            $provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            [],
            Fixtures::context(),
            null,
            $this->members(),
            ['staff'],
        );

        // Then
        $announced = $this->events->of(GroupMembershipAdded::class);
        static::assertCount(1, $announced);
        static::assertEquals(new AnUpstreamProvider($entityId), $announced[0]->author);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aSignInThatChangesNoMembershipAnnouncesNone(): void
    {
        // Given
        $members = $this->members();
        $this->signInAsserting($members, ['staff']);
        $events = new RecordingEventDispatcher();

        // When
        $this->signInAsserting($members, ['staff'], $this->provisioningDrawing(new SymfonyUuidGenerator(), events: $events));

        // Then
        static::assertSame([], $events->events);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aFirstSignInAnnouncesThePersonBeforeTheirGroups(): void
    {
        // When
        $this->signInAsserting($this->members(), ['staff']);

        // Then
        static::assertSame(
            [PersonProvisioned::class, GroupMembershipAdded::class],
            array_map(static fn (object $event): string => $event::class, $this->events->events),
        );
    }

    /**
     * beffroi/saml S-56
     *
     * @param list<string>|null $before
     * @param list<string>      $asserted
     */
    #[Test]
    #[DataProvider('provideSignInsThatChangeAMembership')]
    public function aMembershipIsAnnouncedOnceTheUnitOfTheSignInIsWritten(?array $before, array $asserted): void
    {
        // Given
        $members = $this->members();
        if ($before !== null) {
            $this->signInAsserting($members, $before);
        }
        $events = new class($this->writes) implements EventDispatcherInterface {
            /**
             * @var list<bool>
             */
            public private(set) array $insideTheUnit = [];

            public function __construct(
                private readonly WritesAsTheyCome $writes,
            ) {
            }

            public function dispatch(object $event): object
            {
                if ($event instanceof GroupMembershipAdded || $event instanceof GroupMembershipRemoved) {
                    $this->insideTheUnit[] = $this->writes->open;
                }

                return $event;
            }
        };

        // When
        $this->signInAsserting($members, $asserted, $this->provisioningDrawing(new SymfonyUuidGenerator(), events: $events));

        // Then
        static::assertSame([false], $events->insideTheUnit);
    }

    /**
     * @return iterable<string, array{list<string>|null, list<string>}>
     */
    public static function provideSignInsThatChangeAMembership(): iterable
    {
        yield 'a group granted at the first sign-in' => [null, ['staff']];
        yield 'a group taken away at a later sign-in' => [['staff'], []];
    }

    /**
     * beffroi/saml S-56
     *
     * @param list<string>|null $before
     * @param list<string>      $asserted
     */
    #[Test]
    #[DataProvider('provideSignInsThatChangeAMembership')]
    public function aSignInWhoseUnitIsTakenBackAnnouncesNoMembership(?array $before, array $asserted): void
    {
        // Given
        $members = $this->members();
        if ($before !== null) {
            $this->signInAsserting($members, $before);
        }
        $writes = new class implements AtomicWritesInterface {
            public function atomically(Closure $writes): mixed
            {
                $writes();

                throw new RuntimeException('The unit could not be committed.');
            }
        };
        $events = new RecordingEventDispatcher();

        // When
        try {
            $this->signInAsserting($members, $asserted, $this->provisioningDrawing(new SymfonyUuidGenerator(), events: $events, writes: $writes));
        } catch (RuntimeException) {
        }

        // Then
        static::assertSame([], [...$events->of(GroupMembershipAdded::class), ...$events->of(GroupMembershipRemoved::class)]);
    }

    /**
     * beffroi/saml S-45, S-56
     */
    #[Test]
    public function theTelephoneNumberTheProviderSaysIsWrittenUnverifiedAndHeld(): void
    {
        // When
        $alice = $this->provisioning->personNamedBy(
            $this->tenant,
            $this->provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            [],
            Fixtures::context(),
            '+33 1 23 45 67 89',
        );

        // Then
        static::assertSame(['+33 1 23 45 67 89', false, true], [$alice->phoneNumber, $alice->phoneNumberVerified, $alice->source->holds('phone_number')]);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aTelephoneNumberTheProviderNoLongerSaysIsReleased(): void
    {
        // Given
        $this->provisioning->personNamedBy(
            $this->tenant,
            $this->provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            [],
            Fixtures::context(),
            '+33 1 23 45 67 89',
        );

        // When
        $alice = $this->provisioning->personNamedBy($this->tenant, $this->provider, self::SUBJECT, new EmailAddress(self::ADDRESS), [], Fixtures::context());

        // Then
        static::assertSame(['+33 1 23 45 67 89', false], [$alice->phoneNumber, $alice->source->holds('phone_number')]);
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    #[DataProvider('provideRacesLostAtTheStore')]
    public function aFirstSignInThatLosesARaceAtTheStoreIsRefused(bool $atTheLinkedIdentity): void
    {
        // Given
        $violation = new RuntimeException('The unique constraint refused the row.');
        $identities = new readonly class($this->identities, $atTheLinkedIdentity, $violation) implements LinkedIdentityRepositoryInterface {
            public function __construct(
                private LinkedIdentityRepositoryInterface $stored,
                private bool $refuses,
                private RuntimeException $violation,
            ) {
            }

            public function find(Tenant $tenant, string $provider, string $subject): ?LinkedIdentity
            {
                return $this->stored->find($tenant, $provider, $subject);
            }

            public function save(LinkedIdentity $identity): void
            {
                if ($this->refuses) {
                    throw IdentityAlreadyLinkedException::linkedMeanwhile($this->violation);
                }
                $this->stored->save($identity);
            }
        };
        $users = new readonly class($this->users, ! $atTheLinkedIdentity, $violation) implements UserRepositoryInterface {
            public function __construct(
                private InMemoryUserRepository $stored,
                private bool $refuses,
                private RuntimeException $violation,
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
                return $this->stored->findByUsername($tenant, $username);
            }

            public function findAllByEmail(Tenant $tenant, EmailAddress $email): array
            {
                return $this->stored->findAllByEmail($tenant, $email);
            }

            public function save(User $user): void
            {
                if ($this->refuses) {
                    throw UserAlreadyExistsException::writtenMeanwhile($this->violation);
                }
                $this->stored->save($user);
            }
        };
        $this->linker = new IdentityLinker($identities, new SymfonyUuidGenerator(), $this->clock);
        $this->provisioner = $this->provisionerWriting($users);
        $provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), $identities, users: $users);

        // When
        try {
            $provisioning->personNamedBy($this->tenant, $this->provider, self::SUBJECT, new EmailAddress(self::ADDRESS), [], Fixtures::context());
            static::fail('The sign-in was not refused.');
        } catch (UpstreamProvisioningRefusedException $refusal) {
            // Then
            static::assertSame([UpstreamProvisioningRefusalReason::IdentityLinkedMeanwhile, null], [$refusal->reason, $refusal->getPrevious()]);
        }
    }

    /**
     * beffroi/saml S-56
     */
    #[Test]
    public function aSignInThatLosesARaceOnAMembershipIsRefused(): void
    {
        // Given
        $this->provisioning->personNamedBy($this->tenant, $this->provider, self::SUBJECT, new EmailAddress(self::ADDRESS), [], Fixtures::context());
        $memberships = new class implements GroupMembershipRepositoryInterface {
            public function save(GroupMembership $membership): void
            {
                throw MembershipAlreadyHeldException::writtenMeanwhile(new RuntimeException('The unique constraint refused the row.'));
            }

            public function remove(GroupMembership $membership): bool
            {
                return false;
            }
        };
        $provisioning = $this->provisioningDrawing(new SymfonyUuidGenerator(), memberships: $memberships);

        // When
        try {
            $provisioning->personNamedBy(
                $this->tenant,
                $this->provider,
                self::SUBJECT,
                new EmailAddress(self::ADDRESS),
                [],
                Fixtures::context(),
                null,
                $this->members(),
                ['staff'],
            );
            static::fail('The sign-in was not refused.');
        } catch (UpstreamProvisioningRefusedException $refusal) {
            // Then
            static::assertSame(
                [UpstreamProvisioningRefusalReason::MembershipWrittenMeanwhile, null, []],
                [$refusal->reason, $refusal->getPrevious(), $this->events->of(GroupMembershipAdded::class)],
            );
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function provideRacesLostAtTheStore(): iterable
    {
        yield 'the linked identity' => [true];
        yield 'the person' => [false];
    }

    private function provisionerWriting(UserRepositoryInterface $users): UserProvisioner
    {
        $credentials = new InMemoryCredentialRepository();

        return new UserProvisioner(
            $users,
            $credentials,
            new ActivePassword(new ActiveCredentials($credentials)),
            new NativePasswordHasher(),
            new BreachedPasswordRefusal(BreachedPasswordsOfARecord::holding([])),
            new EnrolmentRefusal(new FederatedDomains(new InMemoryUpstreamProviders())),
            new SymfonyUuidGenerator(),
            $this->clock,
            new FixedClaims(),
            ChannelChangeNotices::recordedBy(),
        );
    }

    private function provisioningDrawing(
        UuidGeneratorInterface $uuids,
        ?LinkedIdentityRepositoryInterface $identities = null,
        ?GroupMembershipRepositoryInterface $memberships = null,
        ?UserRepositoryInterface $users = null,
        ?EventDispatcherInterface $events = null,
        ?AtomicWritesInterface $writes = null,
        ?ReservedUsernamesInterface $reserved = null,
    ): JustInTimeProvisioning {
        return new JustInTimeProvisioning(
            $identities ?? $this->identities,
            $users ?? $this->users,
            $this->provisioner,
            $this->linker,
            $events ?? $this->events,
            $this->clock,
            $writes ?? $this->writes,
            $uuids,
            new UpstreamMemberships(
                $this->memberships,
                Fixtures::membershipWrites($users ?? $this->users, $memberships ?? $this->memberships),
                new SymfonyUuidGenerator(),
                $this->clock,
            ),
            $reserved ?? new ReservedUsernamesOfARecord(),
            ChannelChangeNotices::recordedBy($this->notifier),
            new HeldAddresses($users ?? $this->users, $this->sections),
        );
    }

    private function members(): GroupMapping
    {
        return new GroupMapping([
            'staff' => new Group(Uuid::v7(), $this->tenant, 'Staff', GroupSource::Local, Fixtures::now()),
        ]);
    }

    /**
     * @param list<string> $asserted
     */
    private function signInAsserting(
        GroupMapping $members,
        array $asserted,
        ?JustInTimeProvisioning $provisioning = null,
        ?RequestContext $context = null,
    ): User {
        return ($provisioning ?? $this->provisioning)->personNamedBy(
            $this->tenant,
            $this->provider,
            self::SUBJECT,
            new EmailAddress(self::ADDRESS),
            [],
            $context ?? Fixtures::context(),
            null,
            $members,
            $asserted,
        );
    }

    private function failToSignIn(string $address): UpstreamProvisioningRefusedException
    {
        try {
            $this->signIn($address);
        } catch (UpstreamProvisioningRefusedException $refusal) {
            static::assertSame('The person an upstream provider named is not one this provider creates or writes.', $refusal->getMessage());

            return $refusal;
        }

        static::fail('The sign-in was not refused.');
    }

    /**
     * @param array<string, string> $claims
     */
    private function signIn(
        string $address = self::ADDRESS,
        array $claims = [
            'given_name' => 'Alice',
            'family_name' => 'Liddell',
        ],
        ?RequestContext $context = null,
        ?UpstreamProvider $provider = null,
        string $subject = self::SUBJECT,
    ): User {
        return $this->provisioning->personNamedBy(
            $this->tenant,
            $provider ?? $this->provider,
            $subject,
            new EmailAddress($address),
            $claims,
            $context ?? Fixtures::context(),
        );
    }
}
