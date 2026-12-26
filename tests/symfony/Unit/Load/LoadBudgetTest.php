<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Load;

use DateInterval;
use App\Load\LoadBudget;
use Beffroi\Core\Exception\LoadBudgetSpentException;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * Decision 0014
 */
final class LoadBudgetTest extends TestCase
{
    private const int LIMIT = 3;

    #[Test]
    #[DoesNotPerformAssertions]
    public function itTakesWhatTheWindowHasRoomFor(): void
    {
        // Given
        $budget = self::budget();

        // When / Then
        for ($request = 1; $request <= self::LIMIT; ++$request) {
            $budget->consume('198.51.100.7');
        }
    }

    #[Test]
    public function itRefusesTheRequestPastTheWindow(): void
    {
        // Given
        $budget = self::budget();
        for ($request = 1; $request <= self::LIMIT; ++$request) {
            $budget->consume('198.51.100.7');
        }

        // Then
        $this->expectException(LoadBudgetSpentException::class);

        // When
        $budget->consume('198.51.100.7');
    }

    /**
     * RFC 9110 §10.2.3
     */
    #[Test]
    public function aRefusalNamesItsBudgetAndTheDelayToWait(): void
    {
        // Given
        $budget = self::budget(1);
        $budget->consume('198.51.100.7');

        // When
        try {
            $budget->consume('198.51.100.7');
            static::fail('The budget is spent.');
        } catch (LoadBudgetSpentException $spent) {
            // Then
            static::assertSame(LoadBudget::ORIGIN, $spent->budget);
            static::assertGreaterThan(0, $spent->retryAfter);
            static::assertNull($spent->client);
        }
    }

    /**
     * Decision 0014
     */
    #[Test]
    #[DoesNotPerformAssertions]
    public function whatOneKeySpendsIsNotCountedOnAnother(): void
    {
        // Given
        $budget = self::budget(1);
        $budget->consume('198.51.100.7');

        // When / Then
        $budget->consume('198.51.100.8');
    }

    #[Test]
    public function aRefusalCarriesTheClientItWasCountedOn(): void
    {
        // Given
        $budget = self::budget(1);
        $budget->consume('a-tenant|a-client', 'a-client');

        // When
        try {
            $budget->consume('a-tenant|a-client', 'a-client');
            static::fail('The budget is spent.');
        } catch (LoadBudgetSpentException $spent) {
            // Then
            static::assertSame('a-client', $spent->client);
        }
    }

    #[Test]
    public function itIsNotBuiltForNoRequest(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIs('The "beffroi" configuration key "load.origin.limit" is a number of requests of at least 1, 0 given.');

        // When
        self::budget(0);
    }

    private static function budget(int $limit = self::LIMIT): LoadBudget
    {
        return new LoadBudget(LoadBudget::ORIGIN, $limit, new DateInterval('PT60S'), new InMemoryStorage());
    }
}
