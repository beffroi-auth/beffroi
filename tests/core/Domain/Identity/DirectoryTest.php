<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Identity;

use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Identity\Subject;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;
use function str_repeat;
use Symfony\Component\Uid\Uuid;

/**
 * Decision 0063
 */
final class DirectoryTest extends TestCase
{
    private const string NAME = 'Entra ID';

    #[Test]
    public function itHoldsEachOfItsDomainsOnce(): void
    {
        // When
        $directory = new Directory(self::NAME, [new EmailDomain('Acme.Example'), new EmailDomain('acme.test'), new EmailDomain('ACME.EXAMPLE')]);

        // Then
        static::assertEquals([new EmailDomain('acme.example'), new EmailDomain('acme.test')], $directory->domains->all);
    }

    /**
     * Decision 0066
     */
    #[Test]
    public function itAuthorsWhatItWritesUnderItsDeclaredName(): void
    {
        // When / Then
        static::assertEquals(new ADirectory(self::NAME), new Directory(self::NAME, [])->author);
    }

    /**
     * Decision 0066
     */
    #[Test]
    #[DataProvider('provideNamesNoAuthorHolds')]
    public function aNameNoAuthorHoldsIsRefused(string $name): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A directory is named by the name the deployment declares it under');

        // When
        new Directory($name, [new EmailDomain('acme.example')]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNamesNoAuthorHolds(): iterable
    {
        yield 'empty' => [''];
        yield 'blank' => ["\u{00A0} "];
        yield 'a right-to-left override, which reorders the page it is shown on' => ["Entra\u{202E}DI"];
        yield 'a line break' => ["Entra\nID"];
        yield 'longer than 255 characters' => [str_repeat('d', 256)];
    }

    /**
     * spec/scim.md P-10, RFC 4343 §3, UTS #46
     */
    #[Test]
    #[DataProvider('provideAddressesInsideItsDomains')]
    public function anAddressInsideItsDomainsIsOneItVerifies(string $address): void
    {
        // Given
        $directory = new Directory(self::NAME, [new EmailDomain('acme.example'), new EmailDomain('xn--bcher-kva.example')]);

        // When / Then
        static::assertTrue($directory->verifies(new EmailAddress($address)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAddressesInsideItsDomains(): iterable
    {
        yield 'a declared domain' => ['alice@acme.example'];
        yield 'a declared domain in another case' => ['alice@ACME.Example'];
        yield 'a domain outside ASCII, by its A-label in another case' => ['alice@XN--BCHER-KVA.example'];
    }

    /**
     * spec/scim.md P-10, beffroi/saml S-44
     */
    #[Test]
    #[DataProvider('provideAddressesOutsideItsDomains')]
    public function anAddressOutsideItsDomainsIsNoneItVerifies(string $address): void
    {
        // Given
        $directory = new Directory(self::NAME, [new EmailDomain('acme.example')]);

        // When / Then
        static::assertFalse($directory->verifies(new EmailAddress($address)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAddressesOutsideItsDomains(): iterable
    {
        yield 'another domain' => ['guest@partner.example'];
        yield 'a domain under a declared one' => ['alice@mail.acme.example'];
        yield 'a domain that ends with a declared one' => ['alice@notacme.example'];
        yield 'a declared domain under another one' => ['alice@acme.example.evil.test'];
        yield 'a domain no reading of the DNS takes' => ['alice@[192.0.2.1]'];
    }

    #[Test]
    public function aPersonItCreatedIsOneItIsTheSourceOf(): void
    {
        // Given
        $alice = self::createdBy(UserSource::directory(self::NAME, ['email']));

        // When / Then
        static::assertTrue(new Directory(self::NAME, [])->isTheSourceOf($alice));
    }

    #[Test]
    #[DataProvider('provideSourcesOfOthers')]
    public function aPersonItDidNotCreateIsNoneItIsTheSourceOf(UserSource $source): void
    {
        // Given
        $alice = self::createdBy($source);

        // When / Then
        static::assertFalse(new Directory(self::NAME, [])->isTheSourceOf($alice));
    }

    /**
     * @return iterable<string, array{UserSource}>
     */
    public static function provideSourcesOfOthers(): iterable
    {
        yield 'a local person' => [UserSource::local()];
        yield 'a person of the upstream provider of its name' => [UserSource::upstream(self::NAME, ['email'])];
        yield 'a person of another directory' => [UserSource::directory('Okta', ['email'])];
    }

    /**
     * Decision 0002
     */
    #[Test]
    public function itHoldsTheAddressAndWhatItSaid(): void
    {
        // When
        $source = new Directory(self::NAME, [])->source(['given_name' => 'Alice'], saidAPhoneNumber: true, saidAnAddress: true);

        // Then
        static::assertEquals(UserSource::directory(self::NAME, ['email', 'given_name', 'phone_number', 'address']), $source);
    }

    /**
     * Decision 0063, OIDC Core §5.1
     */
    #[Test]
    #[DataProvider('provideWhatIsNoClaimOfTheProfile')]
    public function whatIsNoClaimOfTheProfileIsNeitherHeldNorAccepted(string $said): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs(sprintf('The directory "Entra ID" says "%s", which is no claim of the profile.', $said));

        // When
        new Directory(self::NAME, [])->source([$said => 'what the directory sent']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWhatIsNoClaimOfTheProfile(): iterable
    {
        yield 'the address, which is held apart' => ['email'];
        yield 'the subject, which is drawn' => ['sub'];
        yield 'the verification of an address' => ['email_verified'];
        yield 'the groups' => ['groups'];
    }

    private static function createdBy(UserSource $source): User
    {
        return User::create(Uuid::v7(), Fixtures::tenant(), new Subject('alice-subject'), 'alice', Fixtures::now(), source: $source);
    }
}
