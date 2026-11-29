<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client\Registration;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Client\Registration\RegistrationAccessTokenRenewal;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientStore;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use Beffroi\Oidc\Tests\Fixture\Secrets;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7592 §2.1, §2.2, §3
 */
final class RegistrationAccessTokenRenewalTest extends TestCase
{
    private const string TOKEN = 'a-value-the-provider-handed-that-client';

    private Tenant $tenant;

    private InMemoryClientStore $clients;

    private ClientRecord $record;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->clients = new InMemoryClientStore();
        $this->record = new ClientRecord(
            Uuid::v7(),
            $this->tenant,
            'drawn-identifier',
            [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            [],
            null,
            DrawnSecret::digestOf(self::TOKEN),
            Fixtures::now(),
        );
        $this->clients->save($this->record);
    }

    #[Test]
    public function theTokenItAnswersIsTheOneTheClientIsKeptUnder(): void
    {
        // When
        $token = new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients)->renew($this->record, DrawnSecret::digestOf(self::TOKEN));

        // Then
        static::assertTrue($this->clients->findRecord($this->tenant, 'drawn-identifier')?->isReadWith(DrawnSecret::digestOf($token)));
    }

    #[Test]
    public function theTokenItAnswersIsDrawnAnew(): void
    {
        // When
        $token = new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients)->renew($this->record, DrawnSecret::digestOf(self::TOKEN));

        // Then
        static::assertTrue(DrawnSecret::isValue($token));
        static::assertNotSame(self::TOKEN, $token);
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function aRenewalAnotherRequestMadeFirstIsRefusedAsAnUnknownToken(): void
    {
        // Given
        $store = static::createStub(RenewedRegistrationStoreInterface::class);
        $store->method('saveRenewed')->willReturn(false);

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        new RegistrationAccessTokenRenewal(Secrets::drawer(), $store)->renew($this->record, DrawnSecret::digestOf(self::TOKEN));
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function ofTwoRenewalsFromOneTokenTheSecondIsRefused(): void
    {
        // Given
        $renewal = new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients);
        $renewal->renew($this->record, DrawnSecret::digestOf(self::TOKEN));

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $renewal->renew($this->record, DrawnSecret::digestOf(self::TOKEN));
    }

    #[Test]
    public function aRenewalRefusedAfterAnotherLeavesTheClientUnderTheTokenTheFirstAnswered(): void
    {
        // Given
        $renewal = new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients);
        $first = $renewal->renew($this->record, DrawnSecret::digestOf(self::TOKEN));

        // When
        try {
            $renewal->renew($this->record, DrawnSecret::digestOf(self::TOKEN));
        } catch (UnauthorizedClientConfigurationException) {
        }

        // Then
        static::assertTrue($this->clients->findRecord($this->tenant, 'drawn-identifier')?->isReadWith(DrawnSecret::digestOf($first)));
    }

    #[Test]
    public function theStoreIsAskedToWriteWhereTheRowStillHoldsTheDigestPresented(): void
    {
        // Given
        $store = $this->createMock(RenewedRegistrationStoreInterface::class);

        // Then
        $store->expects(static::once())->method('saveRenewed')->with($this->record, DrawnSecret::digestOf(self::TOKEN), static::anything())->willReturn(true);

        // When
        new RegistrationAccessTokenRenewal(Secrets::drawer(), $store)->renew($this->record, DrawnSecret::digestOf(self::TOKEN));
    }
}
