<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Domain\Event;

use Beffroi\Core\Domain\Event\LoadBudgetSpent;
use Beffroi\Core\Domain\Journal\JournalEntry;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function str_repeat;

final class LoadBudgetSpentTest extends TestCase
{
    /**
     * Decision 0014, decision 0062
     */
    #[Test]
    public function itSaysWhichBudgetItSpent(): void
    {
        // Given
        $event = new LoadBudgetSpent(Fixtures::now(), Fixtures::tenant(), Fixtures::context(), 'client', 'beffroi_protocol_token', 'oidc-demo');

        // When / Then
        static::assertSame('client', $event->refusalReason());
    }

    /**
     * Decision 0062
     */
    #[Test]
    #[DataProvider('provideRoutesAWordHolds')]
    public function itNamesTheRouteItRefused(string $route): void
    {
        // Given
        $event = new LoadBudgetSpent(Fixtures::now(), Fixtures::tenant(), Fixtures::context(), 'origin', $route, null);

        // When / Then
        static::assertSame($route, $event->refusedMethod());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRoutesAWordHolds(): iterable
    {
        yield 'a route of the provider' => ['beffroi_protocol_token'];
        yield 'a name of exactly a word' => [str_repeat('r', JournalEntry::WORD_LENGTH)];
    }

    /**
     * Decision 0062
     */
    #[Test]
    #[DataProvider('provideRoutesNamedPastAWord')]
    public function aRouteNamedPastAWordOfTheJournalNamesNone(string $route): void
    {
        // Given
        $event = new LoadBudgetSpent(Fixtures::now(), Fixtures::tenant(), Fixtures::context(), 'origin', $route, null);

        // When / Then
        static::assertNull($event->refusedMethod());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRoutesNamedPastAWord(): iterable
    {
        yield 'the former name of the route of S-65, which a refusal queued by 0.1.0 carries' => [
            'beffroi_protocol_saml_service_provider_metadata_for_identity_provider',
        ];
        yield 'a name one character past a word' => [str_repeat('r', JournalEntry::WORD_LENGTH + 1)];
    }

    /**
     * Decision 0062
     */
    #[Test]
    public function aRequestRoutedNowhereRefusedNoMethod(): void
    {
        // Given
        $event = new LoadBudgetSpent(Fixtures::now(), Fixtures::tenant(), Fixtures::context(), 'origin', '', null);

        // When / Then
        static::assertNull($event->refusedMethod());
    }

    /**
     * Decision 0014
     */
    #[Test]
    public function itNamesTheClientThatSpentTheBudget(): void
    {
        // When
        $event = new LoadBudgetSpent(Fixtures::now(), Fixtures::tenant(), Fixtures::context(), 'client', 'beffroi_protocol_token', 'oidc-demo');

        // Then
        static::assertSame('oidc-demo', $event->clientId);
    }
}
