<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctrine;

use App\Doctrine\PersonalData\TenantBlindIndexes;
use App\Lock\LockedAddresses;
use Beffroi\Core\Tests\Fixture\SectionsOneAtATime;
use PHPUnit\Framework\Attributes\Test;

/**
 * spec/scim.md P-14
 */
final class LockedAddressesTest extends DatabaseTestCase
{
    #[Test]
    public function twoSpellingsALookupFindsAlikeWaitForOneLock(): void
    {
        // Given
        $sections = new SectionsOneAtATime();
        $addresses = new LockedAddresses($sections, self::service('test.beffroi.blind_indexes', TenantBlindIndexes::class));

        // When
        $addresses->exclusivelyFor(self::tenant(), 'alice@acme.example', static fn (): null => null);
        $addresses->exclusivelyFor(self::tenant(), 'Alice@ACME.Example', static fn (): null => null);

        // Then
        static::assertSame($sections->entered[0], $sections->entered[1]);
    }

    #[Test]
    public function anotherAddressWaitsForAnotherLock(): void
    {
        // Given
        $sections = new SectionsOneAtATime();
        $addresses = new LockedAddresses($sections, self::service('test.beffroi.blind_indexes', TenantBlindIndexes::class));

        // When
        $addresses->exclusivelyFor(self::tenant(), 'alice@acme.example', static fn (): null => null);
        $addresses->exclusivelyFor(self::tenant(), 'bob@acme.example', static fn (): null => null);

        // Then
        static::assertNotSame($sections->entered[0], $sections->entered[1]);
    }

    /**
     * Decision 0011
     */
    #[Test]
    public function theNameOfTheLockHoldsNoAddressInClear(): void
    {
        // Given
        $sections = new SectionsOneAtATime();
        $addresses = new LockedAddresses($sections, self::service('test.beffroi.blind_indexes', TenantBlindIndexes::class));

        // When
        $addresses->exclusivelyFor(self::tenant(), 'alice@acme.example', static fn (): null => null);

        // Then
        static::assertStringNotContainsStringIgnoringCase('alice', $sections->entered[0] ?? '');
    }
}
