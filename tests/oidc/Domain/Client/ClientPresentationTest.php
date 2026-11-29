<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client;

use function array_map;
use Beffroi\Oidc\Domain\Client\ClientPresentation;
use Beffroi\Oidc\Domain\Client\ClientUri;
use Beffroi\Oidc\Domain\Client\LanguageTagged;
use Closure;
use function hrtime;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function range;

/**
 * OIDC Registration §2
 */
final class ClientPresentationTest extends TestCase
{
    /**
     * RFC 7591 §2.2
     */
    #[Test]
    public function inALanguageItIsNamedAsThatLanguageReadsIt(): void
    {
        // Given
        $presentation = new ClientPresentation(new LanguageTagged('Invoices', [
            'fr' => 'Factures',
        ]));

        // When / Then
        static::assertSame('Factures', $presentation->in('fr')->name);
    }

    /**
     * RFC 7591 §2.2
     *
     * @param Closure(ClientPresentation): (ClientUri|null) $shown
     */
    #[Test]
    #[DataProvider('providePages')]
    public function inALanguageItShowsThePageOfThatLanguage(string $page, Closure $shown): void
    {
        // Given
        $pages = [
            'uri' => null,
            'logoUri' => null,
            'policyUri' => null,
            'tosUri' => null,
        ];
        $pages[$page] = new LanguageTagged(new ClientUri('https://rp.example/' . $page), [
            'fr' => new ClientUri('https://rp.example/fr/' . $page),
        ]);
        $presentation = new ClientPresentation('Invoices', ...$pages);

        // When / Then
        static::assertSame('https://rp.example/fr/' . $page, $shown($presentation->in('fr'))?->value);
    }

    /**
     * @return iterable<string, array{string, Closure(ClientPresentation): (ClientUri|null)}>
     */
    public static function providePages(): iterable
    {
        yield 'client_uri' => ['uri', static fn (ClientPresentation $presentation): ?ClientUri => $presentation->uri];
        yield 'logo_uri' => ['logoUri', static fn (ClientPresentation $presentation): ?ClientUri => $presentation->logoUri];
        yield 'policy_uri' => ['policyUri', static fn (ClientPresentation $presentation): ?ClientUri => $presentation->policyUri];
        yield 'tos_uri' => ['tosUri', static fn (ClientPresentation $presentation): ?ClientUri => $presentation->tosUri];
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    public function inALanguageItKeepsItsContacts(): void
    {
        // Given
        $presentation = new ClientPresentation('Invoices', contacts: ['ops@rp.example']);

        // When / Then
        static::assertSame(['ops@rp.example'], $presentation->in('fr')->contacts);
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    public function aNameWrittenWithoutATagIsItsNameInEveryLanguage(): void
    {
        // Given
        $presentation = new ClientPresentation('Invoices');

        // When / Then
        static::assertSame('Invoices', $presentation->in('fr')->name);
    }

    #[Test]
    public function aContactNamedTwiceCountsOnceWhereItWasFirstNamed(): void
    {
        // When
        $presentation = new ClientPresentation('Contacts', contacts: ['ops@rp.example', 'dpo@rp.example', 'ops@rp.example']);

        // Then
        static::assertSame(['ops@rp.example', 'dpo@rp.example'], $presentation->contacts);
    }

    #[Test]
    public function itKeepsFiftyThousandDistinctContactsInLessThanASecond(): void
    {
        // Given
        $contacts = array_map(static fn (int $index): string => 'ops' . $index . '@rp.example', range(1, 50_000));

        // When
        $start = hrtime(true);
        $presentation = new ClientPresentation('Contacts', contacts: $contacts);
        $milliseconds = (hrtime(true) - $start) / 1_000_000;

        // Then
        static::assertCount(50_000, $presentation->contacts);
        static::assertLessThan(1_000, $milliseconds);
    }
}
