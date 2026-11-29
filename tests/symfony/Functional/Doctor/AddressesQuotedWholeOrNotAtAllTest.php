<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctor;

use App\Doctor\AddressesQuotedWholeOrNotAtAll;
use App\Doctrine\PersonalData\BlindIndexDerivations;
use App\Tests\Symfony\Functional\Doctrine\DatabaseTestCase;
use PHPUnit\Framework\Attributes\Test;
use function sprintf;
use function strpos;
use function substr;

final class AddressesQuotedWholeOrNotAtAllTest extends DatabaseTestCase
{
    /**
     * RFC 5322 §3.2.4
     */
    #[Test]
    public function aTenantWhoseLastReindexFoundNoAddressQuotedInPartIsGreen(): void
    {
        // When
        $finding = self::check()->finding();

        // Then
        static::assertSame(
            [true, [sprintf('No person of the tenant "%s" holds an address quoted in part.', self::tenant()->slug)]],
            [$finding->green, $finding->lines],
        );
    }

    /**
     * RFC 5322 §3.4.1: the persons whose address is read and folded as written until an administrator writes another.
     */
    #[Test]
    public function aTenantWhoseLastReindexFoundAddressesQuotedInPartIsRed(): void
    {
        // Given
        self::derivations()->record(self::tenant(), 0, 0, [], 2);

        // When
        $finding = self::check()->finding();

        // Then
        static::assertSame(
            [
                false,
                '2 person(s) whose address quotes a part of its local part, which no door writes any more: it is read and folded as written until an administrator writes another.',
            ],
            [$finding->green, substr($finding->lines[0] ?? '', (int) strpos($finding->lines[0] ?? '', '2 person(s)'))],
        );
    }

    #[Test]
    public function aTenantNoReindexOfThisBuildWalkedIsRed(): void
    {
        // Given
        self::entityManager()
            ->getConnection()
            ->executeStatement('DELETE FROM ' . BlindIndexDerivations::TABLE);

        // When
        $finding = self::check()->finding();

        // Then
        static::assertSame(
            [
                false,
                sprintf(
                    'No reindex of this build walked the persons of the tenant "%s", and the reindex names those whose address is quoted in part.',
                    self::tenant()->slug,
                ),
            ],
            [$finding->green, $finding->lines[0] ?? null],
        );
    }

    private static function check(): AddressesQuotedWholeOrNotAtAll
    {
        return self::service(AddressesQuotedWholeOrNotAtAll::class, AddressesQuotedWholeOrNotAtAll::class);
    }
}
