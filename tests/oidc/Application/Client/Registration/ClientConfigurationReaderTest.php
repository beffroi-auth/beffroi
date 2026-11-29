<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client\Registration;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationAccess;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationReader;
use Beffroi\Oidc\Application\Client\Registration\RegistrationAccessTokenRenewal;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientStore;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\HashedClientSecret;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Core\Domain\Credential\PasswordHash;
use Beffroi\Core\Bridge\Password\Algorithm\Argon2id;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Port\ClientConfigurationEndpointInterface;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use LogicException;
use Beffroi\Oidc\Application\Client\ClientMetadataReader;
use Beffroi\Oidc\Tests\Fixture\Endpoints;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\Secrets;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7592 §2.1
 */
final class ClientConfigurationReaderTest extends TestCase
{
    private const string TOKEN = 'a-value-the-provider-handed-that-client';

    private const string CLIENT_ID = 'drawn-identifier';

    private Tenant $tenant;

    private InMemoryClientStore $clients;

    private ?string $overtaking = null;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->keep([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);
    }

    #[Test]
    public function aClientSeesWhatItRegisteredAndWhereItReadsItself(): void
    {
        // When
        $response = $this->read('Bearer ' . self::TOKEN);

        // Then
        $parameters = $response->parameters();
        unset($parameters['registration_access_token']);
        static::assertSame(ClientInformationResponse::INFORMED, $response->statusCode);
        static::assertSame(
            [
                'client_id' => self::CLIENT_ID,
                'client_id_issued_at' => Fixtures::now()->getTimestamp(),
                'registration_client_uri' => 'https://id.acme.example/register/drawn-identifier',
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $parameters,
        );
    }

    /**
     * RFC 7592 §3, RFC 7591 §3.2.1
     */
    #[Test]
    public function aReadAnswersWhatTheProviderProvisionedForWhatTheClientLeftOut(): void
    {
        // When
        $response = $this->read('Bearer ' . self::TOKEN, reader: Registrations::reader());

        // Then
        $parameters = $response->parameters();
        static::assertSame(['authorization_code'], $parameters['grant_types'] ?? null);
        static::assertSame('client_secret_basic', $parameters['token_endpoint_auth_method'] ?? null);
        static::assertSame(self::CLIENT_ID, $parameters['client_name'] ?? null);
    }

    /**
     * RFC 7592 §3, RFC 7591 §3.2.1
     */
    #[Test]
    public function aReadOfAClientWithoutASecretAnswersWhatTheProviderProvisioned(): void
    {
        // Given
        $this->keep([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ], holdsASecret: false);

        // When
        $response = $this->read('Bearer ' . self::TOKEN, reader: Registrations::reader());

        // Then
        static::assertSame(self::CLIENT_ID, $response->parameters()['client_name'] ?? null);
    }

    /**
     * RFC 7592 §3
     */
    #[Test]
    public function aRowTheReaderRefusesIsAnsweredAsItIsKept(): void
    {
        // Given
        $this->keep([
            'redirect_uris' => ['https://rp.example/cb'],
            'a_member_of_a_later_specification' => 'anything',
        ]);

        // When
        $response = $this->read('Bearer ' . self::TOKEN, reader: Registrations::reader());

        // Then
        static::assertSame([], $response->provisioned);
    }

    /**
     * RFC 7591 §5, RFC 7592 §3
     */
    #[Test]
    public function aReadAnswersNoPageTheClientRegisteredItselfOffTheHostsOfItsRedirectUris(): void
    {
        // Given
        $this->keep([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_uri' => 'https://elsewhere.example/',
        ]);

        // When
        $response = $this->read('Bearer ' . self::TOKEN, reader: Registrations::reader());

        // Then
        static::assertArrayNotHasKey('client_uri', $response->parameters());
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    public function aPageAReadLeavesOutStaysInTheRow(): void
    {
        // Given
        $this->keep([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_uri' => 'https://elsewhere.example/',
        ]);

        // When
        $this->read('Bearer ' . self::TOKEN, reader: Registrations::reader());

        // Then
        static::assertSame('https://elsewhere.example/', $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata['client_uri'] ?? null);
    }

    #[Test]
    public function aClientIsNeverAnsweredItsSecretAgain(): void
    {
        // When
        $response = $this->read('Bearer ' . self::TOKEN);

        // Then
        static::assertArrayNotHasKey('client_secret', $response->parameters());
    }

    /**
     * RFC 7592 §2.1, §3
     */
    #[Test]
    public function aReadAnswersARegistrationAccessTokenDrawnAnew(): void
    {
        // When
        $response = $this->read('Bearer ' . self::TOKEN);

        // Then
        static::assertIsString($response->registrationAccessToken);
        static::assertNotSame(self::TOKEN, $response->registrationAccessToken);
    }

    /**
     * RFC 7592 §2.1
     */
    #[Test]
    public function theClientIsKeptUnderTheTokenAReadAnswers(): void
    {
        // When
        $response = $this->read('Bearer ' . self::TOKEN);

        // Then
        static::assertTrue(
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->isReadWith(DrawnSecret::digestOf($response->registrationAccessToken ?? '')),
        );
    }

    /**
     * RFC 7592 §2.1
     */
    #[Test]
    public function theTokenARenewalReplacedReadsNothing(): void
    {
        // Given
        $this->read('Bearer ' . self::TOKEN);

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $this->read('Bearer ' . self::TOKEN);
    }

    /**
     * RFC 7592 §2.1, Decision 0006
     */
    #[Test]
    public function aReadWhoseTokenAnotherRequestRenewedFirstIsRefusedAsAnyOther(): void
    {
        // Given
        $store = static::createStub(RenewedRegistrationStoreInterface::class);
        $store->method('saveRenewed')->willReturn(false);

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $this->read('Bearer ' . self::TOKEN, $store);
    }

    /**
     * RFC 7592 §2.1
     */
    #[Test]
    public function aReadThatCannotNameItsEndpointRenewsNothing(): void
    {
        // Given
        $endpoints = static::createStub(ClientConfigurationEndpointInterface::class);
        $endpoints->method('clientConfigurationFor')->willThrowException(new LogicException('The routes are not mounted under the issuer.'));

        // When
        try {
            new ClientConfigurationReader(
                new ClientConfigurationAccess($this->clients),
                $endpoints,
                new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients),
            )->read($this->tenant, self::CLIENT_ID, 'Bearer ' . self::TOKEN);
        } catch (LogicException) {
        }

        // Then
        static::assertTrue($this->clients->findRecord($this->tenant, self::CLIENT_ID)?->isReadWith(DrawnSecret::digestOf(self::TOKEN)));
    }

    /**
     * RFC 7592 §2.1, Decision 0006
     */
    #[Test]
    public function aReadAnotherReadOvertookBetweenItsAccessAndItsRenewalIsRefused(): void
    {
        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $this->readOvertaken();
    }

    /**
     * RFC 7592 §2.1
     */
    #[Test]
    public function aReadOvertakenLeavesTheClientUnderTheTokenTheOtherReadWasAnswered(): void
    {
        // When
        try {
            $this->readOvertaken();
        } catch (UnauthorizedClientConfigurationException) {
        }

        // Then
        static::assertTrue($this->clients->findRecord($this->tenant, self::CLIENT_ID)?->isReadWith(DrawnSecret::digestOf($this->overtaking ?? '')));
    }

    #[Test]
    public function aReaderBuiltWithoutARenewalAnswersNoToken(): void
    {
        // When
        $response = new ClientConfigurationReader(new ClientConfigurationAccess($this->clients), new Endpoints())->read(
            $this->tenant,
            self::CLIENT_ID,
            'Bearer ' . self::TOKEN,
        );

        // Then
        static::assertNull($response->registrationAccessToken);
    }

    #[Test]
    public function aRequestThatReadsNoClientReadsNothing(): void
    {
        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);

        // When
        $this->read(null);
    }

    /**
     * A read whose endpoint is named while another read, made with the same token, renews it.
     *
     * @throws UnauthorizedClientConfigurationException
     */
    private function readOvertaken(): void
    {
        $endpoints = static::createStub(ClientConfigurationEndpointInterface::class);
        $endpoints
            ->method('clientConfigurationFor')
            ->willReturnCallback(function (): string {
                $this->overtaking ??= $this->read('Bearer ' . self::TOKEN)->registrationAccessToken;

                return 'https://id.acme.example/register/' . self::CLIENT_ID;
            });

        new ClientConfigurationReader(
            new ClientConfigurationAccess($this->clients),
            $endpoints,
            new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients),
        )->read($this->tenant, self::CLIENT_ID, 'Bearer ' . self::TOKEN);
    }

    private function read(?string $header, ?RenewedRegistrationStoreInterface $store = null, ?ClientMetadataReader $reader = null): ClientInformationResponse
    {
        return new ClientConfigurationReader(
            new ClientConfigurationAccess($this->clients),
            new Endpoints(),
            new RegistrationAccessTokenRenewal(Secrets::drawer(), $store ?? $this->clients),
            $reader,
        )->read($this->tenant, self::CLIENT_ID, $header);
    }

    /**
     * @param array<string, mixed> $metadata
     */
    private function keep(array $metadata, bool $holdsASecret = true): void
    {
        $this->clients = new InMemoryClientStore();
        $this->clients->save(new ClientRecord(
            Uuid::v7(),
            $this->tenant,
            self::CLIENT_ID,
            $metadata,
            [],
            $holdsASecret ? new HashedClientSecret(new PasswordHash(new Argon2id(), 'the-hash-of-what-was-answered-once')) : null,
            DrawnSecret::digestOf(self::TOKEN),
            Fixtures::now(),
        ));
    }
}
