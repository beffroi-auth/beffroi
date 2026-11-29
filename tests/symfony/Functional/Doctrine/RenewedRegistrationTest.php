<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctrine;

use App\Tests\Symfony\Functional\Doctrine\PersonalData\SealedRows;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Port\ClientStoreInterface;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use PHPUnit\Framework\Attributes\Test;
use function sprintf;

/**
 * RFC 7592 §2.1, §2.2
 */
final class RenewedRegistrationTest extends DatabaseTestCase
{
    private const string ANSWERED = 'the-registration-access-token';

    private const string DRAWN_ANEW = 'the-token-this-request-drew';

    private const string DRAWN_BY_ANOTHER = 'the-token-another-request-drew';

    #[Test]
    public function aRenewalPresentedWithTheDigestTheRowHoldsIsWritten(): void
    {
        // Given
        $record = self::renewing();

        // When
        $written = self::renewals()->saveRenewed($record, DrawnSecret::digestOf(self::ANSWERED), DrawnSecret::digestOf(self::DRAWN_ANEW));

        // Then
        static::assertTrue($written);
    }

    #[Test]
    public function theRowHoldsTheDigestOfTheTokenItWasRenewedTo(): void
    {
        // Given
        self::renewals()->saveRenewed(self::renewing(), DrawnSecret::digestOf(self::ANSWERED), DrawnSecret::digestOf(self::DRAWN_ANEW));
        self::reload();

        // When
        $found = self::clients()->findRecord(self::tenant(), 'the-engine');

        // Then
        static::assertTrue($found?->isReadWith(DrawnSecret::digestOf(self::DRAWN_ANEW)));
    }

    #[Test]
    public function aRenewalPresentedWithADigestTheRowNoLongerHoldsIsNotWritten(): void
    {
        // Given
        $record = self::renewing();
        self::renewedByAnotherRequest($record);

        // When
        $written = self::renewals()->saveRenewed($record, DrawnSecret::digestOf(self::ANSWERED), DrawnSecret::digestOf(self::DRAWN_ANEW));

        // Then
        static::assertFalse($written);
    }

    #[Test]
    public function aRenewalThatLostLeavesTheRecordUnderTheDigestItHeld(): void
    {
        // Given
        $record = self::renewing();
        self::renewedByAnotherRequest($record);

        // When
        self::renewals()->saveRenewed($record, DrawnSecret::digestOf(self::ANSWERED), DrawnSecret::digestOf(self::DRAWN_ANEW));

        // Then
        static::assertTrue($record->isReadWith(DrawnSecret::digestOf(self::ANSWERED)));
    }

    #[Test]
    public function aRenewalThatLostWritesNothingOfTheRecordEvenAtALaterFlush(): void
    {
        // Given
        $record = self::renewing();
        $record->replaceWith(['redirect_uris' => ['https://engine.example.org/elsewhere']], [], $record->secret);
        self::renewedByAnotherRequest($record);
        self::renewals()->saveRenewed($record, DrawnSecret::digestOf(self::ANSWERED), DrawnSecret::digestOf(self::DRAWN_ANEW));

        // When
        self::entityManager()->flush();
        self::reload();

        // Then
        $found = self::clients()->findRecord(self::tenant(), 'the-engine');
        static::assertTrue($found?->isReadWith(DrawnSecret::digestOf(self::DRAWN_BY_ANOTHER)));
        static::assertSame(SealedRows::VALUES['beffroi_client']['metadata'], $found->metadata['client_name'] ?? null);
    }

    /**
     * The record as a request loaded it.
     */
    private static function renewing(): ClientRecord
    {
        new SealedRows(self::getContainer(), self::tenant(), self::now())->client();
        self::reload();
        $record = self::clients()->findRecord(self::tenant(), 'the-engine');
        static::assertInstanceOf(ClientRecord::class, $record);

        return $record;
    }

    private static function renewedByAnotherRequest(ClientRecord $record): void
    {
        $metadata = self::entityManager()->getClassMetadata(ClientRecord::class);
        self::entityManager()
            ->getConnection()
            ->executeStatement(
                sprintf(
                    'UPDATE %s SET %s = ? WHERE %s = ?',
                    $metadata->getTableName(),
                    $metadata->getColumnName('registrationAccessTokenDigest'),
                    $metadata->getColumnName('clientId'),
                ),
                [DrawnSecret::digestOf(self::DRAWN_BY_ANOTHER), $record->clientId],
            );
    }

    private static function clients(): ClientStoreInterface
    {
        return self::service('test.beffroi.client_store', ClientStoreInterface::class);
    }

    private static function renewals(): RenewedRegistrationStoreInterface
    {
        return self::service(RenewedRegistrationStoreInterface::class, RenewedRegistrationStoreInterface::class);
    }
}
