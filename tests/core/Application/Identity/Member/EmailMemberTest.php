<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity\Member;

use Beffroi\Core\Application\Identity\AddressAlreadyHeldException;
use Beffroi\Core\Application\Identity\HeldAddresses;
use Beffroi\Core\Application\Identity\Member\EmailMember;
use Beffroi\Core\Bridge\InMemory\InMemoryUserRepository;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Tests\Fixture\AddressesOneAtATime;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * OIDC Core §5.1
 */
final class EmailMemberTest extends TestCase
{
    private Tenant $tenant;

    private InMemoryUserRepository $users;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->users = new InMemoryUserRepository();
    }

    #[Test]
    public function theAddressThePersonHoldsSaidAgainKeepsItsVerification(): void
    {
        // Given
        $alice = Fixtures::user();
        $alice->changeEmail(new EmailAddress('alice@acme.example'), true, Fixtures::now());

        // When
        $this->member()->say($alice, 'alice@acme.example', Fixtures::now());

        // Then
        static::assertTrue($alice->emailVerified);
    }

    #[Test]
    public function nullTakesTheAddressAway(): void
    {
        // Given
        $alice = Fixtures::user();
        $alice->changeEmail(new EmailAddress('alice@acme.example'), true, Fixtures::now());

        // When
        $this->member()->say($alice, null, Fixtures::now());

        // Then
        static::assertSame([null, false], [$alice->email, $alice->emailVerified]);
    }

    #[Test]
    public function whatIsNotAnAddressIsRefused(): void
    {
        // Given
        $alice = Fixtures::user();

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('"alice" is not a valid email address.');

        // When
        $this->member()->say($alice, 'alice', Fixtures::now());
    }

    /**
     * Decision 0063
     */
    #[Test]
    #[DataProvider('provideSourcesThatHoldAnAddressAlone')]
    public function anAddressAPersonOfAProviderOrOfADirectoryHoldsIsRefused(UserSource $source): void
    {
        // Given
        $this->holding('bob', $source);
        $alice = Fixtures::user($this->tenant);

        // Then
        $this->expectException(AddressAlreadyHeldException::class);
        $this->expectExceptionMessageIs('A person a directory or an upstream provider created holds this address, which no other person of the tenant holds.');

        // When
        $this->member()->say($alice, 'shared@acme.example', Fixtures::now());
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
    public function anAddressAnotherLocalPersonHoldsIsShared(): void
    {
        // Given
        $this->holding('bob', UserSource::local());
        $alice = Fixtures::user($this->tenant);

        // When
        $this->member()->say($alice, 'shared@acme.example', Fixtures::now());

        // Then
        static::assertSame('shared@acme.example', $alice->email?->value);
    }

    private function holding(string $username, UserSource $source): void
    {
        $this->users->save(User::create(
            Uuid::v7(),
            $this->tenant,
            new Subject($username . '-subject'),
            $username,
            Fixtures::now(),
            new EmailAddress('shared@acme.example'),
            source: $source,
        ));
    }

    private function member(): EmailMember
    {
        return new EmailMember(new HeldAddresses($this->users, new AddressesOneAtATime()));
    }
}
