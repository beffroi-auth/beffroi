<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity;

use Beffroi\Core\Tests\Fixture\ChannelChangeNotices;
use Beffroi\Core\Application\Credential\ActiveCredentials;
use Beffroi\Core\Application\Credential\ActivePassword;
use Beffroi\Core\Application\Credential\BreachedPasswordRefusal;
use Beffroi\Core\Application\Credential\EnrolmentRefusal;
use Beffroi\Core\Application\Identity\AddressAlreadyHeldException;
use Beffroi\Core\Application\Identity\FederatedDomains;
use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Application\Identity\PersonCreation;
use Beffroi\Core\Application\Identity\UserAlreadyExistsException;
use Beffroi\Core\Application\Identity\UserProvisioner;
use Beffroi\Core\Bridge\InMemory\InMemoryCredentialRepository;
use Beffroi\Core\Bridge\InMemory\InMemoryUpstreamProviders;
use Beffroi\Core\Bridge\InMemory\InMemoryUserRepository;
use Beffroi\Core\Bridge\Password\NativePasswordHasher;
use Beffroi\Core\Bridge\Uid\SymfonyUuidGenerator;
use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Domain\Author\AnAdministrator;
use Beffroi\Core\Domain\Author\AuthorInterface;
use Beffroi\Core\Domain\Author\TheHost;
use Beffroi\Core\Domain\Event\PersonCreated;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Tests\Fixture\BreachedPasswordsOfARecord;
use Beffroi\Core\Tests\Fixture\FixedClaims;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Core\Tests\Fixture\RecordingEventDispatcher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;

final class PersonCreationTest extends TestCase
{
    private Tenant $tenant;

    private InMemoryUserRepository $users;

    private RecordingEventDispatcher $events;

    private MockClock $clock;

    private PersonCreation $creation;

    private AddressesOneAtATime $sections;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->users = new InMemoryUserRepository();
        $this->events = new RecordingEventDispatcher();
        $this->clock = new MockClock('2026-11-17T12:00:00+00:00');
        $credentials = new InMemoryCredentialRepository();
        $this->sections = new AddressesOneAtATime();
        $this->creation = new PersonCreation(
            new UserProvisioner(
                $this->users,
                $credentials,
                new ActivePassword(new ActiveCredentials($credentials)),
                new NativePasswordHasher(),
                new BreachedPasswordRefusal(BreachedPasswordsOfARecord::holding([])),
                new EnrolmentRefusal(new FederatedDomains(new InMemoryUpstreamProviders())),
                new SymfonyUuidGenerator(),
                $this->clock,
                new FixedClaims([]),
                ChannelChangeNotices::recordedBy(),
            ),
            new HeldAddresses($this->users, $this->sections),
            $this->events,
        );
    }

    #[Test]
    public function thePersonIsCreatedWithWhatTheOperatorSaidOfThem(): void
    {
        // When
        $user = $this->creation->create(
            $this->tenant,
            'alice',
            new TheHost(),
            Fixtures::context($this->clock->now()),
            new EmailAddress('alice@example.com'),
            true,
        );

        // Then
        static::assertSame($user, $this->users->findByUsername($this->tenant, 'alice'));
        static::assertSame('alice@example.com', (string) $user->email);
        static::assertTrue($user->emailVerified);
    }

    /**
     * Decisions 0022 and 0066.
     */
    #[Test]
    #[DataProvider('provideAuthors')]
    public function theCreationIsAnActOfTheirAccountThatNamesItsAuthor(AuthorInterface $author): void
    {
        // When
        $user = $this->creation->create($this->tenant, 'alice', $author, Fixtures::context($this->clock->now()));

        // Then
        $acts = $this->events->of(PersonCreated::class);
        static::assertCount(1, $acts);
        static::assertSame($user->subject, $acts[0]->subject());
        static::assertEquals($this->clock->now(), $acts[0]->occurredAt);
        static::assertSame($author, $acts[0]->author());
    }

    /**
     * @return iterable<string, array{AuthorInterface}>
     */
    public static function provideAuthors(): iterable
    {
        yield 'the host' => [new TheHost()];
        yield 'an administrator' => [new AnAdministrator(new Subject('administrator-subject'))];
        yield 'a directory' => [new ADirectory('Entra ID')];
    }

    #[Test]
    public function aUsernameTakenAlreadyCreatesNobodyAndWritesNoAct(): void
    {
        // Given
        $this->creation->create($this->tenant, 'alice', new TheHost(), Fixtures::context($this->clock->now()));

        // When
        try {
            $this->creation->create($this->tenant, 'alice', new AnAdministrator(new Subject('administrator-subject')), Fixtures::context($this->clock->now()));
            static::fail('A username taken already is refused.');
        } catch (UserAlreadyExistsException) {
        }

        // Then
        static::assertCount(1, $this->events->of(PersonCreated::class));
    }

    /**
     * Decision 0063
     */
    #[Test]
    #[DataProvider('provideSourcesThatHoldAnAddressAlone')]
    public function anAddressAPersonOfAProviderOrOfADirectoryHoldsCreatesNobodyAndWritesNoAct(UserSource $source): void
    {
        // Given
        $this->users->save(User::create(
            Uuid::v7(),
            $this->tenant,
            new Subject('bob-subject'),
            'bob',
            $this->clock->now(),
            new EmailAddress('bob@acme.example'),
            true,
            $source,
        ));

        // When
        try {
            $this->creation->create($this->tenant, 'bobby', new TheHost(), Fixtures::context(), new EmailAddress('BOB@acme.example'));
        } catch (AddressAlreadyHeldException) {
        }

        // Then
        static::assertSame([null, []], [$this->users->findByUsername($this->tenant, 'bobby'), $this->events->events]);
    }

    /**
     * @return iterable<string, array{UserSource}>
     */
    public static function provideSourcesThatHoldAnAddressAlone(): iterable
    {
        yield 'a directory' => [UserSource::directory('Entra ID', ['email'])];
        yield 'an upstream provider' => [UserSource::upstream('https://idp.acme.example/saml', ['email'])];
    }

    /**
     * Decision 0064
     */
    #[Test]
    public function twoLocalPersonsShareAnAddress(): void
    {
        // Given
        $this->creation->create($this->tenant, 'alice', new TheHost(), Fixtures::context(), new EmailAddress('family@acme.example'));

        // When
        $this->creation->create($this->tenant, 'bob', new TheHost(), Fixtures::context(), new EmailAddress('family@acme.example'));

        // Then
        static::assertCount(2, $this->users->findAllByEmail($this->tenant, new EmailAddress('family@acme.example')));
    }

    /**
     * spec/scim.md P-14
     */
    #[Test]
    public function aPersonIsCreatedUnderTheLockOfTheirAddress(): void
    {
        // When
        $this->creation->create($this->tenant, 'alice', new TheHost(), Fixtures::context(), new EmailAddress('alice@acme.example'));

        // Then
        static::assertSame(['alice@acme.example'], $this->sections->entered);
    }
}
