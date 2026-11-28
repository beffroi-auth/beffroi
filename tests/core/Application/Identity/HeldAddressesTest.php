<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity;

use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Bridge\InMemory\InMemoryUserRepository;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * Decisions 0063 and 0064, spec/scim.md P-2
 */
final class HeldAddressesTest extends TestCase
{
    private const string ADDRESS = 'alice@acme.example';

    private Tenant $tenant;

    private InMemoryUserRepository $users;

    private AddressesOneAtATime $sections;

    private HeldAddresses $addresses;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->users = new InMemoryUserRepository();
        $this->sections = new AddressesOneAtATime();
        $this->addresses = new HeldAddresses($this->users, $this->sections);
    }

    #[Test]
    #[DataProvider('provideHeldAddresses')]
    public function anAddressAnotherPersonHoldsIsNotOneThisSourceMayHold(UserSource $holder, string $username, ?string $address, UserSource $source): void
    {
        // Given
        $this->holding($holder, $username, $address);

        // When / Then
        static::assertFalse($this->addresses->mayHold($this->tenant, new EmailAddress(self::ADDRESS), $source));
    }

    /**
     * @return iterable<string, array{UserSource, string, string|null, UserSource}>
     */
    public static function provideHeldAddresses(): iterable
    {
        yield 'a directory, an address a local person holds' => [UserSource::local(), 'alice', self::ADDRESS, UserSource::directory('Entra ID', ['email'])];
        yield 'a directory, an address a local person signs in with' => [
            UserSource::local(),
            self::ADDRESS,
            null,
            UserSource::directory('Entra ID', ['email']),
        ];
        yield 'a local person, an address a person of a directory holds' => [
            UserSource::directory('Entra ID', ['email']),
            'alice',
            self::ADDRESS,
            UserSource::local(),
        ];
        yield 'an upstream provider, an address a person of a directory holds' => [
            UserSource::directory('Entra ID', ['email']),
            'alice',
            self::ADDRESS,
            UserSource::upstream('workforce', ['email']),
        ];
    }

    #[Test]
    #[DataProvider('provideSharedAddresses')]
    public function anAddressNoDirectoryHoldsIsOneALocalPersonMayShare(UserSource $holder): void
    {
        // Given
        $this->holding($holder, 'alice', self::ADDRESS);

        // When / Then
        static::assertTrue($this->addresses->mayHold($this->tenant, new EmailAddress(self::ADDRESS), UserSource::local()));
    }

    /**
     * @return iterable<string, array{UserSource}>
     */
    public static function provideSharedAddresses(): iterable
    {
        yield 'a local person' => [UserSource::local()];
        yield 'a person of an upstream provider' => [UserSource::upstream('workforce', ['email'])];
    }

    #[Test]
    public function anAddressNobodyHoldsIsOneADirectoryMayHold(): void
    {
        // When / Then
        static::assertTrue($this->addresses->mayHold($this->tenant, new EmailAddress(self::ADDRESS), UserSource::directory('Entra ID', ['email'])));
    }

    #[Test]
    #[DataProvider('provideAddressesOfTheHolder')]
    public function theAddressOfThePersonWhoWouldHoldItIsNotCounted(string $username, ?string $address): void
    {
        // Given
        $alice = $this->holding(UserSource::directory('Entra ID', ['email']), $username, $address);

        // When / Then
        static::assertTrue($this->addresses->mayHold($this->tenant, new EmailAddress('Alice@Acme.Example'), $alice->source, $alice));
    }

    /**
     * @return iterable<string, array{string, string|null}>
     */
    public static function provideAddressesOfTheHolder(): iterable
    {
        yield 'as a mailbox' => ['alice', self::ADDRESS];
        yield 'as a username' => ['Alice@Acme.Example', null];
    }

    /**
     * spec/scim.md P-14
     */
    #[Test]
    public function writesThatGiveAnAddressRunUnderItsLock(): void
    {
        // When
        $written = $this->addresses->exclusively($this->tenant, self::ADDRESS, static fn (): string => 'written');

        // Then
        static::assertSame(['written', [self::ADDRESS]], [$written, $this->sections->entered]);
    }

    #[Test]
    public function writesThatGiveNoAddressTakeNoLock(): void
    {
        // When
        $written = $this->addresses->exclusively($this->tenant, null, static fn (): string => 'written');

        // Then
        static::assertSame(['written', []], [$written, $this->sections->entered]);
    }

    private function holding(UserSource $source, string $username, ?string $address): User
    {
        $holder = User::create(
            Uuid::v7(),
            $this->tenant,
            new Subject($username . '-subject'),
            $username,
            Fixtures::now(),
            $address === null ? null : new EmailAddress($address),
            source: $source,
        );
        $this->users->save($holder);

        return $holder;
    }
}
