<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client;

use Beffroi\Oidc\Domain\Client\LanguageTag;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * RFC 5646 §2.1
 */
final class LanguageTagTest extends TestCase
{
    #[Test]
    #[DataProvider('provideWellFormedTags')]
    public function aWellFormedTagIsOne(string $tag): void
    {
        // When / Then
        static::assertTrue(LanguageTag::isWellFormed($tag));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWellFormedTags(): iterable
    {
        yield 'a language' => ['fr'];
        yield 'a language of three letters' => ['ast'];
        yield 'a language and a region' => ['fr-CA'];
        yield 'a language, a script and a region' => ['ja-Jpan-JP'];
        yield 'a region of three digits' => ['es-419'];
        yield 'a variant' => ['de-CH-1901'];
        yield 'an extended language subtag' => ['zh-yue-HK'];
        yield 'an extension' => ['en-a-bbb-x-a-ccc'];
        yield 'a private use subtag after a language' => ['en-US-x-twain'];
        yield 'a private use tag' => ['x-whatever'];
        yield 'an irregular grandfathered tag' => ['i-klingon'];
        yield 'an irregular grandfathered tag in upper case' => ['I-KLINGON'];
        yield 'two extended language subtags' => ['zh-min-nan'];
        yield 'a language of five letters' => ['abcde'];
        yield 'a language of eight letters' => ['abcdefgh'];
        yield 'in any case' => ['FR-ca'];
    }

    #[Test]
    #[DataProvider('provideIllFormedTags')]
    public function anIllFormedTagIsNone(string $tag): void
    {
        // When / Then
        static::assertFalse(LanguageTag::isWellFormed($tag));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideIllFormedTags(): iterable
    {
        yield 'nothing' => [''];
        yield 'a language of one letter' => ['f'];
        yield 'a language of nine letters' => ['abcdefghi'];
        yield 'an underscore' => ['fr_CA'];
        yield 'a trailing separator' => ['fr-'];
        yield 'two separators' => ['fr--CA'];
        yield 'a digit first' => ['1fr'];
        yield 'a singleton with nothing after it' => ['en-a'];
        yield 'a private use subtag with nothing after it' => ['en-x'];
        yield 'a subtag of nine characters' => ['en-abcdefghi'];
        yield 'a space' => ['fr CA'];
        yield 'a line feed after it' => ["fr\n"];
        yield 'a private use subtag of nine characters after a language' => ['en-x-abcdefghi'];
        yield 'a private use subtag of nine characters alone' => ['x-abcdefghi'];
        yield 'four extended language subtags' => ['zh-min-nan-yue-gan'];
    }

    #[Test]
    public function itComparesWithoutCase(): void
    {
        // When / Then
        static::assertSame('ja-jpan-jp', new LanguageTag('ja-Jpan-JP')->value);
    }

    #[Test]
    public function anIllFormedTagIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('"fr_CA" is no language tag (RFC 5646 section 2.1).');

        // When
        new LanguageTag('fr_CA');
    }
}
