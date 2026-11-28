<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Identity;

use Beffroi\Core\Domain\Identity\CreatedByADirectory;
use Beffroi\Core\Domain\Identity\CreatedByAnUpstreamProvider;
use Beffroi\Core\Domain\Identity\CreatorInterface;
use Beffroi\Core\Domain\Identity\Profile;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decisions 0002 and 0063
 */
final class UserSourceTest extends TestCase
{
    #[Test]
    public function aLocalSourceNamesNoProviderAndHoldsNothing(): void
    {
        // When
        $source = UserSource::local();

        // Then
        static::assertTrue($source->isLocal());
        static::assertNull($source->creator);
        static::assertSame([], $source->claims);
    }

    #[Test]
    public function anUpstreamSourceNamesItsProviderAndTheClaimsItHolds(): void
    {
        // When
        $source = UserSource::upstream('https://idp.acme.example/saml', ['email', 'given_name']);

        // Then
        static::assertFalse($source->isLocal());
        static::assertSame([CreatedByAnUpstreamProvider::KIND, 'https://idp.acme.example/saml'], [$source->creator?->kind(), $source->creator?->name()]);
        static::assertSame(['email', 'given_name'], $source->claims);
    }

    #[Test]
    public function aDirectorySourceNamesItsDirectoryAndTheClaimsItHolds(): void
    {
        // When
        $source = UserSource::directory('Entra ID', ['email', 'given_name']);

        // Then
        static::assertSame([CreatedByADirectory::KIND, 'Entra ID'], [$source->creator?->kind(), $source->creator?->name()]);
        static::assertSame(['email', 'given_name'], $source->claims);
    }

    #[Test]
    #[DataProvider('provideOtherCreators')]
    public function aSourceIsCreatedByNoOtherCreator(UserSource $source, ?CreatorInterface $other): void
    {
        // When / Then
        static::assertFalse($source->isCreatedBy($other));
    }

    /**
     * @return iterable<string, array{UserSource, CreatorInterface|null}>
     */
    public static function provideOtherCreators(): iterable
    {
        yield 'a directory and the upstream provider of its name' => [UserSource::directory('workforce', []), new CreatedByAnUpstreamProvider('workforce')];
        yield 'an upstream provider and the directory of its name' => [UserSource::upstream('workforce', []), new CreatedByADirectory('workforce')];
        yield 'a directory and another directory' => [UserSource::directory('Entra ID', []), new CreatedByADirectory('Okta')];
        yield 'a directory and the tenant itself' => [UserSource::directory('Entra ID', []), null];
        yield 'the tenant itself and a directory' => [UserSource::local(), new CreatedByADirectory('Entra ID')];
    }

    #[Test]
    public function aSourceIsCreatedByTheCreatorOfItsKindAndName(): void
    {
        // When / Then
        static::assertTrue(UserSource::directory('Entra ID', ['email'])->isCreatedBy(new CreatedByADirectory('Entra ID')));
    }

    #[Test]
    public function aClaimIsHeldOnceInTheOrderItWasNamed(): void
    {
        // When
        $source = UserSource::upstream('workforce', ['family_name', 'email', 'family_name']);

        // Then
        static::assertSame(['family_name', 'email'], $source->claims);
    }

    /**
     * @param list<string> $claims
     */
    #[Test]
    #[DataProvider('provideWhatIsNotASource')]
    public function whatIsNotASourceIsRefused(?CreatorInterface $creator, array $claims, string $message): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs($message);

        // When
        new UserSource($creator, $claims);
    }

    /**
     * @return iterable<string, array{CreatorInterface|null, list<string>, string}>
     */
    public static function provideWhatIsNotASource(): iterable
    {
        yield 'an unnamed claim' => [new CreatedByAnUpstreamProvider('workforce'), ['email', ''], 'A claim the source of a person holds has a name.'];
        yield 'a local source holding a claim' => [null, ['email'], 'A local source holds no claim of the person it created.'];
    }

    #[Test]
    public function anUnnamedUpstreamProviderIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('An upstream provider that created a person is named.');

        // When
        UserSource::upstream('', []);
    }

    #[Test]
    public function aDirectoryUnderANameNoDirectoryIsDeclaredUnderIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A directory is named by the name the deployment declares it under');

        // When
        UserSource::directory(' ', []);
    }

    #[Test]
    public function aDescriptionThatChangesAClaimTheSourceHoldsIsRefusedNamingTheProvider(): void
    {
        // Given
        $source = UserSource::upstream('workforce', ['email', 'given_name', 'family_name']);

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The upstream provider "workforce" created this person and holds "given_name", "family_name": a manual description does not change what its source holds.');

        // When
        $source->assertLeaves(['nickname', 'given_name', 'family_name']);
    }

    #[Test]
    public function aDescriptionThatChangesAClaimADirectoryHoldsIsRefusedNamingTheDirectory(): void
    {
        // Given
        $source = UserSource::directory('Entra ID', ['email', 'given_name']);

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The directory "Entra ID" created this person and holds "given_name": a manual description does not change what its source holds.');

        // When
        $source->assertLeaves(['given_name']);
    }

    /**
     * NIST SP 800-63B-4 §4.2.1.2, spec/scim.md P-10
     */
    #[Test]
    #[DataProvider('provideVerifications')]
    public function aSourceHoldsTheVerificationOfAnAddressAsItsCreatorDoes(UserSource $source, bool $held): void
    {
        // When / Then
        static::assertSame($held, $source->holdsTheVerificationOf('phone_number'));
    }

    /**
     * @return iterable<string, array{UserSource, bool}>
     */
    public static function provideVerifications(): iterable
    {
        yield 'an upstream provider, which verified it' => [UserSource::upstream('workforce', ['phone_number']), true];
        yield 'a directory, whose number the person confirms' => [UserSource::directory('Entra ID', ['phone_number']), false];
        yield 'an upstream provider that does not hold it' => [UserSource::upstream('workforce', ['email']), false];
        yield 'the tenant itself' => [UserSource::local(), false];
    }

    /**
     * Decision 0063
     */
    #[Test]
    #[DataProvider('provideHoldersOfAnAddress')]
    public function aSourceHoldsTheAddressAloneWhenADirectoryCreatedThePerson(UserSource $source, bool $alone): void
    {
        // When / Then
        static::assertSame($alone, $source->holdsTheAddressAlone());
    }

    /**
     * @return iterable<string, array{UserSource, bool}>
     */
    public static function provideHoldersOfAnAddress(): iterable
    {
        yield 'a directory' => [UserSource::directory('Entra ID', ['email']), true];
        yield 'an upstream provider' => [UserSource::upstream('workforce', ['email']), false];
        yield 'the tenant itself' => [UserSource::local(), false];
    }

    /**
     * @param list<string> $changed
     */
    #[Test]
    #[DataProvider('provideDescriptionsASourceLeaves')]
    public function aDescriptionThatChangesNothingTheSourceHoldsIsLeftToItsAuthor(UserSource $source, array $changed): void
    {
        // When
        $source->assertLeaves($changed);

        // Then
        $this->expectNotToPerformAssertions();
    }

    /**
     * @return iterable<string, array{UserSource, list<string>}>
     */
    public static function provideDescriptionsASourceLeaves(): iterable
    {
        yield 'a claim an upstream provider does not hold' => [UserSource::upstream('workforce', ['email']), ['nickname']];
        yield 'any claim of a local person' => [UserSource::local(), ['email', 'given_name']];
        yield 'a description that changes nothing' => [UserSource::upstream('workforce', ['email']), []];
    }

    #[Test]
    public function anUpstreamSourceIsReadBackFromTheDocumentItWrote(): void
    {
        // Given
        $source = UserSource::upstream('https://idp.acme.example/saml', ['email', 'given_name']);

        // When
        $read = UserSource::fromDocument($source->toDocument());

        // Then
        static::assertEquals($source, $read);
    }

    #[Test]
    public function aDirectorySourceIsReadBackFromTheDocumentItWrote(): void
    {
        // Given
        $source = UserSource::directory('Entra ID', ['email', 'given_name']);

        // When
        $read = UserSource::fromDocument($source->toDocument());

        // Then
        static::assertEquals($source, $read);
    }

    #[Test]
    public function aDirectorySourceIsWrittenUnderTheKindOfItsCreator(): void
    {
        // When / Then
        static::assertSame(
            [
                'directory' => 'Entra ID',
                'claims' => ['email'],
            ],
            UserSource::directory('Entra ID', ['email'])->toDocument(),
        );
    }

    #[Test]
    public function aLocalSourceWritesNoDocument(): void
    {
        // When / Then
        static::assertNull(UserSource::local()->toDocument());
    }

    #[Test]
    public function noDocumentReadsBackAsALocalSource(): void
    {
        // When / Then
        static::assertTrue(UserSource::fromDocument(null)->isLocal());
    }

    /**
     * @param array<array-key, mixed> $document
     */
    #[Test]
    #[DataProvider('provideDocumentsThisObjectDidNotWrite')]
    public function aDocumentThisObjectDidNotWriteIsRefused(array $document, string $message): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs($message);

        // When
        UserSource::fromDocument($document);
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>, string}>
     */
    public static function provideDocumentsThisObjectDidNotWrite(): iterable
    {
        yield 'no provider' => [
            [
                'claims' => ['email'],
            ],
            'The document of a source names the upstream provider or the directory that created the person, and only one of them.',
        ];
        yield 'a provider and a directory' => [
            [
                'provider' => 'workforce',
                'directory' => 'workforce',
                'claims' => ['email'],
            ],
            'The document of a source names the upstream provider or the directory that created the person, and only one of them.',
        ];
        yield 'a provider that is not a string' => [
            [
                'provider' => 12,
                'claims' => [],
            ],
            'The member "provider" must be a string or absent.',
        ];
        yield 'claims that are not a list' => [
            [
                'provider' => 'workforce',
                'claims' => 'email',
            ],
            'The member "claims" must be a JSON list.',
        ];
        yield 'a claim that is not a name' => [
            [
                'provider' => 'workforce',
                'claims' => [12],
            ],
            'The claims the source of a person holds are names.',
        ];
    }

    #[Test]
    public function aDocumentNamingADirectoryUnderANameNoDirectoryIsDeclaredUnderIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A directory is named by the name the deployment declares it under');

        // When
        UserSource::fromDocument([
            'directory' => "Entra\u{202E}DI",
            'claims' => [],
        ]);
    }

    #[Test]
    public function anUpstreamSourceRewritesWhatItHoldsAsItsProviderSaysItNow(): void
    {
        // Given
        $source = UserSource::upstream('workforce', ['email', 'given_name', 'family_name']);
        $profile = new Profile(givenName: 'Alice', familyName: 'Liddell', nickname: 'ali');

        // When
        $rewritten = $source->rewrite($profile, [
            'given_name' => 'Alicia',
            'nickname' => 'what the provider does not hold',
        ]);

        // Then
        static::assertEquals(new Profile(givenName: 'Alicia', familyName: 'Liddell', nickname: 'ali'), $rewritten);
    }

    /**
     * OIDC Core §5.1
     */
    #[Test]
    public function anUpstreamSourceSayingAScriptAsAWebsiteIsRefused(): void
    {
        // Given
        $source = UserSource::upstream('workforce', ['website']);

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The website "javascript:alert(1)" must be an absolute https or http URL (OIDC Core section 5.1).');

        // When
        $source->rewrite(Profile::empty(), [
            'website' => 'javascript:alert(1)',
        ]);
    }

    #[Test]
    public function aLocalSourceRewritesNothing(): void
    {
        // Given
        $profile = new Profile(givenName: 'Alice');

        // When
        $rewritten = UserSource::local()->rewrite($profile, [
            'given_name' => 'Alicia',
        ]);

        // Then
        static::assertEquals($profile, $rewritten);
    }
}
