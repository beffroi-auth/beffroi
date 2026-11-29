<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Application\Identity;

use Beffroi\Core\Application\Identity\StoredUserSource;
use Beffroi\Core\Domain\Identity\CreatorInterface;
use Beffroi\Core\Domain\Identity\CreatorKindInterface;
use Beffroi\Core\Domain\Identity\DirectoryCreatorKind;
use Beffroi\Core\Domain\Identity\UpstreamCreatorKind;
use Beffroi\Core\Domain\Identity\UserSource;
use Beffroi\Core\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decisions 0002 and 0063
 */
final class StoredUserSourceTest extends TestCase
{
    private const string ONE_CREATOR = 'The document of a source names what created the person by one kind this provider writes, and by one only.';

    private StoredUserSource $sources;

    protected function setUp(): void
    {
        $this->sources = new StoredUserSource([new UpstreamCreatorKind(), new DirectoryCreatorKind()]);
    }

    #[Test]
    #[DataProvider('provideSources')]
    public function aSourceIsReadBackFromTheDocumentItWrote(UserSource $source): void
    {
        // When
        $read = $this->sources->of($source->toDocument());

        // Then
        static::assertEquals($source, $read);
    }

    /**
     * @return iterable<string, array{UserSource}>
     */
    public static function provideSources(): iterable
    {
        yield 'an upstream provider' => [UserSource::upstream('https://idp.acme.example/saml', ['email', 'given_name'])];
        yield 'a directory' => [UserSource::directory('Entra ID', ['email', 'given_name'])];
        yield 'the tenant itself' => [UserSource::local()];
    }

    /**
     * A name is held to the rule of its author where it is declared; what was written is read back as it was.
     */
    #[Test]
    public function aDirectoryIsReadBackUnderTheNameItWasWrittenUnder(): void
    {
        // When
        $read = $this->sources->of([
            'directory' => ' ',
            'claims' => [],
        ]);

        // Then
        static::assertSame(' ', $read->creator?->name());
    }

    #[Test]
    public function aKindOfCreatorTheWiringAddsIsReadBack(): void
    {
        // Given
        $sources = new StoredUserSource([
            new UpstreamCreatorKind(),
            new class implements CreatorKindInterface {
                public function kind(): string
                {
                    return 'federation';
                }

                public function named(string $name): CreatorInterface
                {
                    return new UpstreamCreatorKind()->named($name);
                }
            },
        ]);

        // When
        $read = $sources->of([
            'federation' => 'https://op.partner.example',
            'claims' => [],
        ]);

        // Then
        static::assertSame('https://op.partner.example', $read->creator?->name());
    }

    /**
     * @param array<array-key, mixed> $document
     */
    #[Test]
    #[DataProvider('provideDocumentsNoSourceWrote')]
    public function aDocumentNoSourceWroteIsRefused(array $document, string $message): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs($message);

        // When
        $this->sources->of($document);
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>, string}>
     */
    public static function provideDocumentsNoSourceWrote(): iterable
    {
        yield 'no creator' => [
            [
                'claims' => ['email'],
            ],
            self::ONE_CREATOR,
        ];
        yield 'a kind the wiring does not hold' => [
            [
                'federation' => 'https://op.partner.example',
                'claims' => [],
            ],
            self::ONE_CREATOR,
        ];
        yield 'two creators' => [
            [
                'provider' => 'workforce',
                'directory' => 'workforce',
                'claims' => ['email'],
            ],
            self::ONE_CREATOR,
        ];
        yield 'an empty name' => [
            [
                'directory' => '',
                'claims' => [],
            ],
            'A directory that created a person is named.',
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
    #[DataProvider('provideKindsThatClash')]
    public function aKindThatGivesItselfTheNameOfAnotherMemberRefusesTheConstruction(CreatorKindInterface $kind): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('A kind of creator gives itself the name');

        // When
        new StoredUserSource([new DirectoryCreatorKind(), $kind]);
    }

    /**
     * @return iterable<string, array{CreatorKindInterface}>
     */
    public static function provideKindsThatClash(): iterable
    {
        yield 'another kind' => [new DirectoryCreatorKind()];
        yield 'the claims' => [new class implements CreatorKindInterface {
            public function kind(): string
            {
                return 'claims';
            }

            public function named(string $name): CreatorInterface
            {
                return new DirectoryCreatorKind()->named($name);
            }
        }];
    }
}
