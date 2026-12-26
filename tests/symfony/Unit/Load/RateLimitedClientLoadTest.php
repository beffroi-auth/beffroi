<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Load;

use DateInterval;
use App\Load\LoadBudget;
use App\Load\RateLimitedClientLoad;
use Beffroi\Core\Exception\LoadBudgetSpentException;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * Decision 0014
 */
final class RateLimitedClientLoadTest extends TestCase
{
    private const int BUDGET = 1;

    #[Test]
    public function aClientPastItsWindowIsRefused(): void
    {
        // Given
        $budget = self::budget();
        $tenant = Fixtures::tenant();
        $budget->consume($tenant, 'a-client');

        // When
        try {
            $budget->consume($tenant, 'a-client');
            static::fail('The budget of the client is spent.');
        } catch (LoadBudgetSpentException $spent) {
            // Then
            static::assertSame(LoadBudget::CLIENT, $spent->budget);
            static::assertSame('a-client', $spent->client);
        }
    }

    #[Test]
    #[DoesNotPerformAssertions]
    public function anotherClientOfTheSameTenantHasAWindowOfItsOwn(): void
    {
        // Given
        $budget = self::budget();
        $tenant = Fixtures::tenant();
        $budget->consume($tenant, 'a-client');

        // When / Then
        $budget->consume($tenant, 'another-client');
    }

    #[Test]
    #[DoesNotPerformAssertions]
    public function theSameClientOfAnotherTenantHasAWindowOfItsOwn(): void
    {
        // Given
        $budget = self::budget();
        $budget->consume(Fixtures::tenant(), 'a-client');

        // When / Then
        $budget->consume(Fixtures::tenant('other', 'https://id.other.example'), 'a-client');
    }

    private static function budget(): RateLimitedClientLoad
    {
        return new RateLimitedClientLoad(new LoadBudget(LoadBudget::CLIENT, self::BUDGET, new DateInterval('PT60S'), new InMemoryStorage()));
    }
}
