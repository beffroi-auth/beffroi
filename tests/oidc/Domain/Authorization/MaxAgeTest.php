<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Authorization;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Authorization\RequestedInteraction;
use Beffroi\Oidc\Domain\Authorization\MaxAge;
use Beffroi\Oidc\Tests\Fixture\Clients;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * OIDC Core §3.1.2.1, OIDC Registration §2
 */
final class MaxAgeTest extends TestCase
{
    #[Test]
    public function neitherARequestNorAClientThatNamesOneHoldsASessionToAnAge(): void
    {
        // Given
        $maxAge = MaxAge::of(null, Clients::public(Fixtures::tenant())->registration);
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-10 years'));

        // When / Then
        static::assertFalse($maxAge->isExceededBy($session, Fixtures::now()));
    }

    /**
     * @param int<0, max> $seconds
     */
    #[Test]
    #[DataProvider('provideLongAges')]
    public function aLongAgeIsNotExceededByASessionOfTenYears(int $seconds): void
    {
        // Given
        $maxAge = MaxAge::of($seconds, Clients::public(Fixtures::tenant())->registration);
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-10 years'));

        // When / Then
        static::assertFalse($maxAge->isExceededBy($session, Fixtures::now()));
    }

    /**
     * @return iterable<string, array{int<0, max>}>
     */
    public static function provideLongAges(): iterable
    {
        yield 'fourteen digits' => [10_000_000_000_000];
        yield 'five times ten to the seventeenth' => [500_000_000_000_000_000];
        yield 'the longest read' => [RequestedInteraction::LONGEST_MAX_AGE];
    }

    #[Test]
    public function theLongestAgeAClientRegistersIsNotExceededByASessionOfTenYears(): void
    {
        // Given
        $maxAge = MaxAge::of(null, Clients::public(Fixtures::tenant(), defaultMaxAge: RequestedInteraction::LONGEST_MAX_AGE)->registration);
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-10 years'));

        // When / Then
        static::assertFalse($maxAge->isExceededBy($session, Fixtures::now()));
    }
}
