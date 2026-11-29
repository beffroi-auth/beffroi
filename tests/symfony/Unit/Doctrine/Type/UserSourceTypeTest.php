<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Doctrine\Type;

use App\Doctrine\Type\UserSourceType;
use Beffroi\Core\Application\Identity\StoredUserSource;
use Beffroi\Core\Domain\Identity\DirectoryCreatorKind;
use Beffroi\Core\Domain\Identity\UpstreamCreatorKind;
use Beffroi\Core\Domain\Identity\UserSource;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decision 0002
 */
final class UserSourceTypeTest extends TestCase
{
    private const string DOCUMENT = '{"provider":"https://idp.acme.example/saml","claims":["email","given_name"]}';

    protected function setUp(): void
    {
        UserSourceType::resolveWith(new StoredUserSource([new UpstreamCreatorKind(), new DirectoryCreatorKind()]));
    }

    #[Test]
    public function anUpstreamSourceGoesToTheDatabaseAsItsDocument(): void
    {
        // Given
        $source = UserSource::upstream('https://idp.acme.example/saml', ['email', 'given_name']);

        // When
        $written = new UserSourceType()->convertToDatabaseValue($source, new SQLitePlatform());

        // Then
        static::assertSame(self::DOCUMENT, $written);
    }

    #[Test]
    public function anUpstreamSourceComesBackEqual(): void
    {
        // When
        $read = new UserSourceType()->convertToPHPValue(self::DOCUMENT, new SQLitePlatform());

        // Then
        static::assertEquals(UserSource::upstream('https://idp.acme.example/saml', ['email', 'given_name']), $read);
    }

    /**
     * Decision 0063
     */
    #[Test]
    public function aDirectorySourceComesBackEqual(): void
    {
        // Given
        $source = UserSource::directory('Entra ID', ['email', 'given_name']);
        $type = new UserSourceType();

        // When
        $read = $type->convertToPHPValue($type->convertToDatabaseValue($source, new SQLitePlatform()), new SQLitePlatform());

        // Then
        static::assertEquals($source, $read);
    }

    #[Test]
    public function aLocalSourceIsANullColumn(): void
    {
        // When / Then
        static::assertNull(new UserSourceType()->convertToDatabaseValue(UserSource::local(), new SQLitePlatform()));
    }

    #[Test]
    public function aNullColumnIsALocalSource(): void
    {
        // When
        $read = new UserSourceType()->convertToPHPValue(null, new SQLitePlatform());

        // Then
        static::assertTrue($read->isLocal());
    }
}
