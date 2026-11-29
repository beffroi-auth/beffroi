<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client;

use Beffroi\Oidc\Domain\Client\LanguageTagged;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * RFC 7591 §2.2, RFC 4647 §3.4
 */
final class LanguageTaggedTest extends TestCase
{
    #[Test]
    #[DataProvider('provideLocales')]
    public function itAnswersTheValueTheLocaleLooksUp(string $locale, string $expected): void
    {
        // Given
        $names = new LanguageTagged('Invoices', [
            'fr' => 'Factures',
            'fr-CA' => 'Factures du Québec',
            'ja-Jpan-JP' => '請求書',
        ]);

        // When / Then
        static::assertSame($expected, $names->in($locale));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideLocales(): iterable
    {
        yield 'the tag the locale names' => ['fr-CA', 'Factures du Québec'];
        yield 'a locale written as Symfony writes it' => ['fr_CA', 'Factures du Québec'];
        yield 'a locale in another case' => ['JA-jpan-jp', '請求書'];
        yield 'the language of a locale it has no tag for' => ['fr-BE', 'Factures'];
        yield 'a language it has no tag for' => ['de', 'Invoices'];
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    #[DataProvider('provideLocalesOfALanguage')]
    public function aLocaleOfALanguageTakesTheFirstTagOfThatLanguageWhenNoneMatches(string $locale, string $expected): void
    {
        // Given
        $names = new LanguageTagged('Invoices', [
            'fr-CA' => 'Factures du Québec',
            'fr-FR' => 'Factures',
            'pt-BR' => 'Faturas',
            'ja-Jpan-JP' => '請求書',
        ]);

        // When / Then
        static::assertSame($expected, $names->in($locale));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideLocalesOfALanguage(): iterable
    {
        yield 'French' => ['fr', 'Factures du Québec'];
        yield 'Japanese' => ['ja', '請求書'];
        yield 'English, which it has no tag of' => ['en', 'Invoices'];
    }

    /**
     * RFC 4647 §3.4
     */
    #[Test]
    public function aTagTheLookupFindsComesBeforeTheFirstTagOfTheLanguage(): void
    {
        // Given
        $names = new LanguageTagged('Invoices', [
            'fr-CA' => 'Factures du Québec',
            'fr' => 'Factures',
        ]);

        // When / Then
        static::assertSame('Factures', $names->in('fr'));
    }

    #[Test]
    public function anIllFormedTagIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('"fr_CA" is no language tag (RFC 5646 section 2.1).');

        // When
        new LanguageTagged('Invoices', [
            'fr_CA' => 'Factures',
        ]);
    }

    #[Test]
    public function aTagNamedTwiceIsRefused(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The language tag "fr" is named twice, and a tag is compared without case (RFC 7591 section 2.2).');

        // When
        new LanguageTagged('Invoices', [
            'fr' => 'Factures',
            'FR' => 'Des factures',
        ]);
    }

    #[Test]
    public function itKeepsItsTagsInLowerCase(): void
    {
        // When
        $names = new LanguageTagged('Invoices', [
            'fr-CA' => 'Factures du Québec',
        ]);

        // Then
        static::assertSame(['fr-ca' => 'Factures du Québec'], $names->tagged);
    }
}
