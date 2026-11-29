<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity;

use Beffroi\Core\Application\Credential\ActiveCredentials;
use Beffroi\Core\Application\Credential\ActivePassword;
use Beffroi\Core\Application\Credential\BreachedPasswordRefusal;
use Beffroi\Core\Application\Credential\EnrolmentRefusal;
use Beffroi\Core\Application\Identity\DirectoryProvisioning;
use Beffroi\Core\Application\Identity\DirectoryProvisioningRefusalReason;
use Beffroi\Core\Application\Identity\DirectoryProvisioningRefusedException;
use Beffroi\Core\Application\Identity\FederatedDomains;
use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Application\Identity\UserProvisioner;
use Beffroi\Core\Bridge\InMemory\InMemoryCredentialRepository;
use Beffroi\Core\Bridge\InMemory\InMemoryUpstreamProviders;
use Beffroi\Core\Bridge\InMemory\InMemoryUserRepository;
use Beffroi\Core\Bridge\Password\NativePasswordHasher;
use Beffroi\Core\Bridge\Uid\FixedUuidGenerator;
use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Domain\Event\PersonCreated;
use Beffroi\Core\Domain\Identity\Address;
use Beffroi\Core\Domain\Identity\Claim\Zoneinfo;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Port\UuidGeneratorInterface;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Tests\Fixture\BreachedPasswordsOfARecord;
use Beffroi\Core\Tests\Fixture\ChannelChangeNotices;
use Beffroi\Core\Tests\Fixture\FixedClaims;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Core\Tests\Fixture\RecordingEventDispatcher;
use Beffroi\Core\Tests\Fixture\WritesAsTheyCome;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_map;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;

/**
 * Decision 0063, spec/scim.md P-2, P-4, P-10, P-14
 */
final class DirectoryProvisioningTest extends TestCase
{
    private const string EXTERNAL_ID = '2819c223-7f76-453a-919d-413861904646';

    private Tenant $tenant;

    private Directory $directory;

    private InMemoryUserRepository $users;

    private RecordingEventDispatcher $events;

    private MockClock $clock;

    private WritesAsTheyCome $writes;

    private AddressesOneAtATime $sections;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->directory = new Directory('Entra ID', [new EmailDomain('acme.example')]);
        $this->users = new InMemoryUserRepository();
        $this->events = new RecordingEventDispatcher();
        $this->clock = new MockClock('2026-11-30T09:00:00+00:00');
        $this->writes = new WritesAsTheyCome();
        $this->sections = new AddressesOneAtATime($this->writes);
    }

    /**
     * Decision 0002
     */
    #[Test]
    public function aPersonADirectoryCreatesNamesItAsTheirSource(): void
    {
        // When
        $alice = $this->create('alice', 'alice@acme.example', ['given_name' => 'Alice']);

        // Then
        static::assertEquals(UserSource::directory('Entra ID', ['email', 'given_name']), $alice->source);
        static::assertSame($alice, $this->users->findByUsername($this->tenant, 'alice'));
    }

    #[Test]
    public function thePersonHoldsWhatTheDirectorySaidOfThem(): void
    {
        // When
        $alice = $this->create(
            'alice',
            'alice@acme.example',
            ['given_name' => 'Alice', 'family_name' => 'Liddell'],
            postal: new Address(locality: 'Oxford', country: 'GB'),
        );

        // Then
        static::assertSame(
            ['Alice', 'Liddell', 'Oxford'],
            [$alice->profile->givenName, $alice->profile->familyName, $alice->address?->locality],
        );
    }

    /**
     * Decision 0066
     */
    #[Test]
    public function theCreationIsAnActOfThePersonThatNamesTheDirectory(): void
    {
        // When
        $alice = $this->create('alice', 'alice@acme.example');

        // Then
        static::assertEquals(
            [new PersonCreated($this->tenant, $alice->subject, $alice->createdAt, Fixtures::context(), new ADirectory('Entra ID'))],
            $this->events->events,
        );
    }

    /**
     * spec/scim.md P-10, NIST SP 800-63B-4 §4.2.1.2
     */
    #[Test]
    public function noConfirmationIsSentByAWriteOfTheDirectory(): void
    {
        // When
        $this->create('guest', 'guest@partner.example', phoneNumber: '+33612345678');

        // Then
        static::assertSame([PersonCreated::class], array_map(static fn (object $event): string => $event::class, $this->events->events));
    }

    /**
     * spec/scim.md P-4
     */
    #[Test]
    public function theSubjectIsDrawnOpaqueAndIsNotTheExternalIdentifier(): void
    {
        // Given
        $drawn = Uuid::fromString('6f1c2a7e-4b8d-4c3e-9a1f-2d5e8b7c4a90');

        // When
        $person = $this->provisioning(new FixedUuidGenerator([$drawn]))->create(
            $this->tenant,
            $this->directory,
            self::EXTERNAL_ID,
            null,
            [],
            Fixtures::context(),
        );

        // Then
        static::assertSame($drawn->toRfc4122(), $person->subject->value);
    }

    /**
     * spec/scim.md P-10
     */
    #[Test]
    public function anAddressInsideTheDomainsOfTheDirectoryIsVerified(): void
    {
        // When
        $alice = $this->create('alice', 'alice@ACME.example');

        // Then
        static::assertSame('alice@ACME.example', $alice->verifiedEmail()?->value);
    }

    /**
     * spec/scim.md P-10, beffroi/saml S-44
     */
    #[Test]
    #[DataProvider('provideAddressesOutsideTheDomains')]
    public function anAddressOutsideTheDomainsOfTheDirectoryIsKeptUnverified(string $address): void
    {
        // When
        $guest = $this->create('guest', $address);

        // Then
        static::assertSame([$address, false], [$guest->email?->value, $guest->emailVerified]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAddressesOutsideTheDomains(): iterable
    {
        yield 'another domain' => ['guest@partner.example'];
        yield 'a domain under the declared one' => ['alice@mail.acme.example'];
    }

    /**
     * Decision 0063, spec/scim.md P-10
     */
    #[Test]
    public function aPhoneNumberTheDirectoryPushesIsNotVerified(): void
    {
        // When
        $alice = $this->create('alice', 'alice@acme.example', phoneNumber: '+33612345678');

        // Then
        static::assertSame(['+33612345678', false], [$alice->phoneNumber, $alice->phoneNumberVerified]);
    }

    /**
     * spec/scim.md P-2, RFC 7643 §4.1.1
     */
    #[Test]
    public function aUsernameAnotherPersonHoldsIsAConflict(): void
    {
        // Given
        $this->users->save(Fixtures::user($this->tenant, 'admin'));

        // When
        $reason = $this->refusalOf('admin', 'admin@acme.example');

        // Then
        static::assertSame(DirectoryProvisioningRefusalReason::UsernameHeld, $reason);
    }

    /**
     * Decision 0063, spec/scim.md P-2
     */
    #[Test]
    #[DataProvider('provideHoldersOfTheAddress')]
    public function anAddressAnotherPersonHoldsIsAConflict(string $username, ?string $address, UserSource $source): void
    {
        // Given
        $this->users->save(User::create(
            Uuid::v7(),
            $this->tenant,
            new Subject('holder-subject'),
            $username,
            Fixtures::now(),
            $address === null ? null : new EmailAddress($address),
            source: $source,
        ));

        // When
        $reason = $this->refusalOf('alice', 'alice@acme.example');

        // Then
        static::assertSame(DirectoryProvisioningRefusalReason::AddressHeld, $reason);
    }

    /**
     * @return iterable<string, array{string, string|null, UserSource}>
     */
    public static function provideHoldersOfTheAddress(): iterable
    {
        yield 'a local person, as a mailbox' => ['emergency', 'alice@acme.example', UserSource::local()];
        yield 'a local person, as a mailbox in another case' => ['emergency', 'Alice@Acme.Example', UserSource::local()];
        yield 'a person of the directory, as a quoted mailbox' => ['alice.liddell', '"alice"@acme.example', UserSource::directory('Entra ID', ['email'])];
        yield 'a local person, as a username' => ['alice@acme.example', null, UserSource::local()];
        yield 'a person of an upstream provider' => [
            'alice@acme.example',
            'alice@acme.example',
            UserSource::upstream('https://idp.acme.example/saml', ['email']),
        ];
        yield 'a person of the same directory' => ['alice.liddell', 'alice@acme.example', UserSource::directory('Entra ID', ['email'])];
        yield 'a person of another directory' => ['alice.liddell', 'alice@acme.example', UserSource::directory('Okta', ['email'])];
    }

    /**
     * A takeover is what the refusal prevents: the person who holds the address is left as they were.
     */
    #[Test]
    public function thePersonWhoHoldsTheAddressIsLeftAsTheyWere(): void
    {
        // Given
        $emergency = Fixtures::user($this->tenant, 'emergency');
        $emergency->changeEmail(new EmailAddress('it@acme.example'), true, Fixtures::now());
        $this->users->save($emergency);

        // When
        $this->refusalOf('it', 'it@acme.example');

        // Then
        static::assertEquals([$emergency], $this->users->findAllByEmail($this->tenant, new EmailAddress('it@acme.example')));
        static::assertTrue($emergency->source->isLocal());
    }

    /**
     * spec/scim.md P-14
     */
    #[Test]
    public function thePersonIsWrittenUnderTheLockOfTheirAddress(): void
    {
        // When
        $this->create('alice', 'alice@acme.example');

        // Then
        static::assertSame([
            ['alice@acme.example'],
            [1],
        ], [$this->sections->entered, $this->sections->unitsWithin]);
    }

    /**
     * OIDC Core §5.1
     */
    #[Test]
    public function aClaimSaidOutsideTheValuesItTakesIsRefusedBeforeAnyWrite(): void
    {
        // When
        try {
            $this->provisioning(claims: new FixedClaims([new Zoneinfo()]))->create(
                $this->tenant,
                $this->directory,
                'alice',
                new EmailAddress('alice@acme.example'),
                ['zoneinfo' => 'Mars/Olympus_Mons'],
                Fixtures::context(),
            );
            static::fail('A zone no clock names was accepted.');
        } catch (InvalidArgumentException) {
        }

        // Then
        static::assertSame([null, 0], [$this->users->findByUsername($this->tenant, 'alice'), $this->writes->units]);
    }

    /**
     * @param array<string, string> $claims
     */
    private function create(string $username, ?string $email, array $claims = [], ?string $phoneNumber = null, ?Address $postal = null): User
    {
        return $this->provisioning()->create(
            $this->tenant,
            $this->directory,
            $username,
            $email === null ? null : new EmailAddress($email),
            $claims,
            Fixtures::context(),
            $phoneNumber,
            $postal,
        );
    }

    private function refusalOf(string $username, string $address): ?DirectoryProvisioningRefusalReason
    {
        try {
            $this->create($username, $address);
        } catch (DirectoryProvisioningRefusedException $refusal) {
            return $refusal->reason;
        }

        return null;
    }

    private function provisioning(UuidGeneratorInterface $uuids = new FixedUuidGenerator(), FixedClaims $claims = new FixedClaims()): DirectoryProvisioning
    {
        $credentials = new InMemoryCredentialRepository();

        return new DirectoryProvisioning(
            $this->users,
            new UserProvisioner(
                $this->users,
                $credentials,
                new ActivePassword(new ActiveCredentials($credentials)),
                new NativePasswordHasher(),
                new BreachedPasswordRefusal(BreachedPasswordsOfARecord::holding([])),
                new EnrolmentRefusal(new FederatedDomains(new InMemoryUpstreamProviders())),
                $uuids,
                $this->clock,
                $claims,
                ChannelChangeNotices::recordedBy(),
            ),
            new HeldAddresses($this->users, $this->sections),
            $claims,
            $this->writes,
            $uuids,
            $this->events,
            $this->clock,
        );
    }
}
