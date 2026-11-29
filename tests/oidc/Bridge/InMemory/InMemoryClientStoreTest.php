<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Bridge\InMemory;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientStore;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7592 §2.1, §2.2
 */
final class InMemoryClientStoreTest extends TestCase
{
    private InMemoryClientStore $clients;

    private ClientRecord $record;

    protected function setUp(): void
    {
        $this->clients = new InMemoryClientStore();
        $this->record = new ClientRecord(
            Uuid::v7(),
            Fixtures::tenant(),
            'drawn-identifier',
            [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            [],
            null,
            DrawnSecret::digestOf('the-token-it-was-answered'),
            Fixtures::now(),
        );
        $this->clients->save($this->record);
    }

    #[Test]
    public function aRenewalPresentedWithTheDigestTheStoreHoldsIsWritten(): void
    {
        // When
        $written = $this->clients->saveRenewed(
            $this->record,
            DrawnSecret::digestOf('the-token-it-was-answered'),
            DrawnSecret::digestOf('the-token-drawn-anew'),
        );

        // Then
        static::assertTrue($written);
    }

    #[Test]
    public function aRenewalPresentedWithAnotherDigestIsNotWritten(): void
    {
        // When
        $written = $this->clients->saveRenewed(
            $this->record,
            DrawnSecret::digestOf('a-token-another-request-was-answered'),
            DrawnSecret::digestOf('the-token-drawn-anew'),
        );

        // Then
        static::assertFalse($written);
    }

    #[Test]
    public function aSecondRenewalFromTheSameDigestIsNotWritten(): void
    {
        // Given
        $this->clients->saveRenewed($this->record, DrawnSecret::digestOf('the-token-it-was-answered'), DrawnSecret::digestOf('the-token-drawn-anew'));

        // When
        $written = $this->clients->saveRenewed(
            $this->record,
            DrawnSecret::digestOf('the-token-it-was-answered'),
            DrawnSecret::digestOf('the-token-drawn-anew'),
        );

        // Then
        static::assertFalse($written);
    }

    #[Test]
    public function aWrittenRenewalLeavesTheRecordUnderTheRenewedDigest(): void
    {
        // When
        $this->clients->saveRenewed($this->record, DrawnSecret::digestOf('the-token-it-was-answered'), DrawnSecret::digestOf('the-token-drawn-anew'));

        // Then
        static::assertTrue($this->record->isReadWith(DrawnSecret::digestOf('the-token-drawn-anew')));
    }

    #[Test]
    public function aRenewalNotWrittenLeavesTheRecordUnderTheDigestItHeld(): void
    {
        // When
        $this->clients->saveRenewed(
            $this->record,
            DrawnSecret::digestOf('a-token-another-request-was-answered'),
            DrawnSecret::digestOf('the-token-drawn-anew'),
        );

        // Then
        static::assertTrue($this->record->isReadWith(DrawnSecret::digestOf('the-token-it-was-answered')));
    }

    #[Test]
    public function aRemovedClientIsRenewedUnderNoDigest(): void
    {
        // Given
        $this->clients->remove($this->record);

        // When
        $written = $this->clients->saveRenewed(
            $this->record,
            DrawnSecret::digestOf('the-token-it-was-answered'),
            DrawnSecret::digestOf('the-token-drawn-anew'),
        );

        // Then
        static::assertFalse($written);
    }
}
