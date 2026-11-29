<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client\Registration;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationAccess;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationReader;
use Beffroi\Oidc\Application\Client\Registration\ClientConfigurationReplacement;
use Beffroi\Oidc\Application\Client\Registration\RegistrationAccessTokenRenewal;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientStore;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\ClientSecretInterface;
use Beffroi\Oidc\Domain\Client\HashedClientSecret;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Domain\Client\Registration\RegistrationRequest;
use Beffroi\Oidc\Domain\Client\SharedClientSecret;
use Beffroi\Oidc\Domain\Resource\ResourceIndicator;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Port\ClientConfigurationEndpointInterface;
use Beffroi\Oidc\Port\ClientRegistrationPolicyInterface;
use LogicException;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use Beffroi\Oidc\Port\ServedGrantsInterface;
use Beffroi\Oidc\Tests\Fixture\Endpoints;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Tests\Fixture\RegistrationPolicies;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\Secrets;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function sprintf;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7592 §2.2
 */
final class ClientConfigurationReplacementTest extends TestCase
{
    private const string TOKEN = 'a-value-the-provider-handed-that-client';

    private const string CLIENT_ID = 'drawn-identifier';

    private const string SECRET = 'a-secret-the-provider-handed-it-of-at-least-32-characters';

    private const string SIGNED_NAME = 'Invoice reader, attested';

    private const string STATEMENT = 'the-statement-the-registration-was-read-with';

    private Tenant $tenant;

    private InMemoryClientStore $clients;

    private string $digest;

    private bool $overtaken = false;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->clients = new InMemoryClientStore();
        $this->digest = DrawnSecret::digestOf(self::TOKEN);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aMemberTheRequestLeavesOutIsAMemberTheClientNoLongerRegisters(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'What it was called',
        ]);

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata,
        );
    }

    /**
     * RFC 7591 §2, RFC 7592 §2.2
     */
    #[Test]
    public function aMemberThisProviderDoesNotUnderstandIsLeftOutOfTheReplacement(): void
    {
        // Given
        $this->register();

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'a_member_of_a_later_specification' => 'anything',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata,
        );
    }

    /**
     * OIDC Registration §2, RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementRegistersTheApplicationTypeAndTheAlgorithmOfTheAssertionsItCarries(): void
    {
        // Given
        $this->register();

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['http://127.0.0.1/cb'],
            'application_type' => 'native',
            'token_endpoint_auth_signing_alg' => 'ES256',
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => ['http://127.0.0.1/cb'],
                'application_type' => 'native',
                'token_endpoint_auth_signing_alg' => 'ES256',
            ],
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata,
        );
    }

    /**
     * OIDC Registration §2, RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementThatLeavesOutTheApplicationTypeAndTheAlgorithmOfTheAssertionsDropsThem(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['http://127.0.0.1/cb'],
            'application_type' => 'native',
            'token_endpoint_auth_signing_alg' => 'ES256',
        ]);

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame(
            [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata,
        );
    }

    /**
     * RFC 7592 §2.2, §3
     */
    #[Test]
    public function aReplacementAnswersWhatTheProviderProvisionedForWhatItLeftOut(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame(self::CLIENT_ID, $response->parameters()['client_name'] ?? null);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function whatTheProviderAssignedStays(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/elsewhere'],
        ]);

        // Then
        static::assertSame(ClientInformationResponse::INFORMED, $response->statusCode);
        static::assertSame(Fixtures::now()->getTimestamp(), $response->parameters()['client_id_issued_at']);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    #[DataProvider('provideRequestsThatDoNotNameTheClient')]
    public function aRequestThatDoesNotNameTheClientItIsForIsRefused(mixed $named): void
    {
        // Given
        $this->register();
        $members = [
            'redirect_uris' => ['https://rp.example/cb'],
        ];
        if ($named !== null) {
            $members['client_id'] = $named;
        }

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('A client replacing its own registration names itself, and the client "drawn-identifier" is the one this endpoint answers for (RFC 7592 section 2.2).');

        // When
        $this->replace($members);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function provideRequestsThatDoNotNameTheClient(): iterable
    {
        yield 'a request that names none' => [null];

        yield 'a request that names another client' => ['another-drawn-identifier'];

        yield 'a request whose identifier is no string' => [42];
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    #[DataProvider('provideMembersTheProviderAssigned')]
    public function aRequestThatCarriesWhatTheProviderAssignedIsRefused(string $member, mixed $value): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs(sprintf(
            'The member "%s" of the client "drawn-identifier" is what the provider assigned, and a replacement does not carry it (RFC 7592 section 2.2).',
            $member,
        ));

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            $member => $value,
        ]);
    }

    /**
     * @return iterable<string, array{string, mixed}>
     */
    public static function provideMembersTheProviderAssigned(): iterable
    {
        yield 'the date the identifier was drawn on' => ['client_id_issued_at', 1_790_000_000];

        yield 'the date the secret expires on' => ['client_secret_expires_at', 0];

        yield 'the token it reads itself with' => ['registration_access_token', self::TOKEN];

        yield 'the URI it reads itself at' => ['registration_client_uri', 'https://id.acme.example/register/drawn-identifier'];
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aClientMayEchoBackTheSecretItHolds(): void
    {
        // Given
        $this->register(secret: $this->hashed());

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'client_secret' => self::SECRET,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);

        // Then
        static::assertNull($response->secret);
        static::assertInstanceOf(HashedClientSecret::class, $response->record->secret);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aSecretThatIsNotTheClientOwnIsRefused(): void
    {
        // Given
        $this->register(secret: $this->hashed());

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The "client_secret" of the client "drawn-identifier" is not the secret it holds (RFC 7592 section 2.2).');

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'client_secret' => 'a-secret-of-somebody-else-of-at-least-32-characters',
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);
    }

    #[Test]
    public function aClientThatHoldsNoSecretEchoesNone(): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(InvalidClientMetadataException::class);

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'client_secret' => self::SECRET,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientThatRegistersAMethodProvingASecretIsHandedOne(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);

        // Then
        static::assertIsString($response->secret);
        static::assertInstanceOf(HashedClientSecret::class, $response->record->secret);
    }

    #[Test]
    public function aClientThatRegistersAMethodProvingNoSecretKeepsNone(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ], $this->hashed());

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        // Then
        static::assertNull($response->record->secret);
    }

    /**
     * OIDC Core §9
     */
    #[Test]
    public function aClientThatRegistersTheMethodSigningWithItsSecretIsHandedOneItCanSignWith(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ], $this->hashed());

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_jwt',
        ]);

        // Then
        static::assertIsString($response->secret);
        static::assertInstanceOf(SharedClientSecret::class, $response->record->secret);
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aReplacementIsHeldToWhatTheTenantOffers(): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('which this tenant does not hand out tokens for (decision 0009)');

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'scope' => 'openid billing.read',
        ]);
    }

    /**
     * Decision 0012, RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementCannotHaveItsRequestObjectsReadUnsigned(): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('A client does not register "none" as its request_object_signing_alg');

        // When
        $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'request_object_signing_alg' => 'none',
        ]);
    }

    /**
     * Decision 0017, RFC 7592 §2.2
     */
    #[Test]
    public function thePolicyWritesTheExemptionAgainOnAReplacement(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ], RegistrationPolicies::controlled(true));

        // Then
        static::assertSame(
            [
                'requires_pkce' => false,
            ],
            $response->record->assigned,
        );
    }

    /**
     * Decision 0017
     */
    #[Test]
    public function aPolicyThatNoLongerExemptsWritesNothingOnAReplacement(): void
    {
        // Given
        $this->register(assigned: [
            'requires_pkce' => false,
        ], secret: $this->hashed());

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);

        // Then
        static::assertSame([], $response->record->assigned);
    }

    /**
     * RFC 7591 §3.1.1, RFC 7592 §3, Decision 0009
     *
     * @param array<string, mixed> $named
     */
    #[Test]
    #[DataProvider('provideWhatAReplacementSaysOfTheName')]
    public function aReplacementKeepsWhatTheStatementSigned(array $named): void
    {
        // Given
        $this->register(
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name' => self::SIGNED_NAME,
            ],
            attested: [
                'client_name' => self::SIGNED_NAME,
            ],
        );

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            ...$named,
        ]);

        // Then
        static::assertSame(self::SIGNED_NAME, $response->record->metadata['client_name'] ?? null);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideWhatAReplacementSaysOfTheName(): iterable
    {
        yield 'another name' => [[
            'client_name' => 'What the client typed',
        ]];

        yield 'no name at all' => [[]];
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §2.2
     *
     * @param array<string, mixed> $carried
     */
    #[Test]
    #[DataProvider('provideWhatAReplacementCarriesOfTheStatement')]
    public function aReplacementKeepsTheStatementTheRegistrationWasReadWith(array $carried): void
    {
        // Given
        $this->register(
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name' => self::SIGNED_NAME,
                'software_statement' => self::STATEMENT,
            ],
            attested: [
                'client_name' => self::SIGNED_NAME,
            ],
        );

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            ...$carried,
        ]);

        // Then
        static::assertSame(self::STATEMENT, $response->parameters()['software_statement'] ?? null);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideWhatAReplacementCarriesOfTheStatement(): iterable
    {
        yield 'the same statement' => [[
            'software_statement' => self::STATEMENT,
        ]];

        yield 'another statement' => [[
            'software_statement' => 'another-statement',
        ]];

        yield 'no statement at all' => [[]];
    }

    /**
     * RFC 7591 §3.1.1, RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementDropsAnUnverifiedStatementOnlyTheFirstReleaseKept(): void
    {
        // Given
        $this->register([
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => 'a-statement-nobody-verified',
        ]);

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => 'a-statement-nobody-verified',
        ]);

        // Then
        static::assertArrayNotHasKey('software_statement', $response->parameters());
    }

    /**
     * RFC 7591 §3.1.1, RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementOfAClientNoStatementAttestedKeepsNoStatement(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => 'a-statement-nobody-verified',
        ]);

        // Then
        static::assertArrayNotHasKey('software_statement', $response->parameters());
    }

    /**
     * Decision 0043
     */
    #[Test]
    public function aReplacementKeepsWhatTheInitialAccessTokenGave(): void
    {
        // Given
        $this->register(granted: [
            'resources' => ['https://api.example/invoices'],
        ]);

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'A new name',
        ]);

        // Then
        $registration = Registrations::reader()->read(self::CLIENT_ID, $response->record->asRegistered(), true);
        static::assertEquals([new ResourceIndicator('https://api.example/invoices')], $registration->resources);
    }

    /**
     * RFC 8693 §2.1, Decision 0043
     */
    #[Test]
    public function aReplacementIsHeldToWhatTheInitialAccessTokenGave(): void
    {
        // Given
        $this->register(
            [
                'grant_types' => ['urn:ietf:params:oauth:grant-type:token-exchange'],
            ],
            granted: [
                'token_exchange' => [
                    'subject_token_types' => ['urn:ietf:params:oauth:token-type:access_token'],
                ],
            ],
        );

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "drawn-identifier" declares a token_exchange and no grant that would exchange anything: register one of: urn:ietf:params:oauth:grant-type:token-exchange.');

        // When
        $this->replace(
            [
                'client_id' => self::CLIENT_ID,
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            grants: Grants::servedWithTokenExchange(),
        );
    }

    /**
     * RFC 7592 §2.2, §3
     */
    #[Test]
    public function aReplacementAnswersARegistrationAccessTokenDrawnAnew(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertIsString($response->registrationAccessToken);
        static::assertNotSame(self::TOKEN, $response->registrationAccessToken);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function theClientIsKeptUnderTheTokenAReplacementAnswers(): void
    {
        // Given
        $this->register();

        // When
        $response = $this->replace([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertTrue(
            $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->isReadWith(DrawnSecret::digestOf($response->registrationAccessToken ?? '')),
        );
    }

    /**
     * RFC 7592 §2.2, Decision 0006
     */
    #[Test]
    public function aReplacementWhoseTokenAnotherRequestRenewedFirstIsRefusedAsAnyOther(): void
    {
        // Given
        $this->register();
        $store = static::createStub(RenewedRegistrationStoreInterface::class);
        $store->method('saveRenewed')->willReturn(false);

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $this->replace(
            [
                'client_id' => self::CLIENT_ID,
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            store: $store,
        );
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementThatCannotNameItsEndpointRenewsNothing(): void
    {
        // Given
        $this->register();
        $endpoints = static::createStub(ClientConfigurationEndpointInterface::class);
        $endpoints->method('clientConfigurationFor')->willThrowException(new LogicException('The routes are not mounted under the issuer.'));

        // When
        try {
            new ClientConfigurationReplacement(
                new ClientConfigurationAccess($this->clients),
                Registrations::reader(),
                RegistrationPolicies::controlled(),
                Registrations::underThePolicy(),
                $this->clients,
                $endpoints,
                new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients),
            )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest([
                'client_id' => self::CLIENT_ID,
                'redirect_uris' => ['https://rp.example/cb'],
            ], 'Bearer ' . self::TOKEN));
        } catch (LogicException) {
        }

        // Then
        static::assertTrue($this->clients->findRecord($this->tenant, self::CLIENT_ID)?->isReadWith($this->digest));
    }

    /**
     * RFC 7592 §2.2, Decision 0006
     */
    #[Test]
    public function aReplacementAReadOvertookBetweenItsAccessAndItsRenewalIsRefused(): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);
        $this->expectExceptionMessageIs('invalid_token: The request does not carry the registration access token of this client (RFC 7592 section 2.3).');

        // When
        $this->replaceOvertaken();
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aReplacementOvertakenWritesNothingOfWhatItCarried(): void
    {
        // Given
        $this->register();

        // When
        try {
            $this->replaceOvertaken();
        } catch (UnauthorizedClientConfigurationException) {
        }

        // Then
        static::assertSame(['https://rp.example/cb'], $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata['redirect_uris'] ?? null);
    }

    #[Test]
    public function aReplacementBuiltWithoutARenewalIsWritten(): void
    {
        // Given
        $this->register();

        // When
        new ClientConfigurationReplacement(
            new ClientConfigurationAccess($this->clients),
            Registrations::reader(),
            RegistrationPolicies::controlled(),
            Registrations::underThePolicy(),
            $this->clients,
            new Endpoints(),
        )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/elsewhere'],
        ], 'Bearer ' . self::TOKEN));

        // Then
        static::assertSame(['https://rp.example/elsewhere'], $this->clients->findRecord($this->tenant, self::CLIENT_ID)?->metadata['redirect_uris'] ?? null);
    }

    #[Test]
    public function aReplacementBuiltWithoutARenewalAnswersNoToken(): void
    {
        // Given
        $this->register();

        // When
        $response = new ClientConfigurationReplacement(
            new ClientConfigurationAccess($this->clients),
            Registrations::reader(),
            RegistrationPolicies::controlled(),
            Registrations::underThePolicy(),
            $this->clients,
            new Endpoints(),
        )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/cb'],
        ], 'Bearer ' . self::TOKEN));

        // Then
        static::assertNull($response->registrationAccessToken);
    }

    #[Test]
    public function aRequestThatReadsNoClientReplacesNothing(): void
    {
        // Given
        $this->register();

        // Then
        $this->expectException(UnauthorizedClientConfigurationException::class);

        // When
        new ClientConfigurationReplacement(
            new ClientConfigurationAccess($this->clients),
            Registrations::reader(),
            RegistrationPolicies::controlled(),
            Registrations::underThePolicy(),
            $this->clients,
            new Endpoints(),
        )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest([
            'client_id' => self::CLIENT_ID,
        ]));
    }

    /**
     * @param array<string, mixed>|null $metadata
     * @param array<string, mixed> $assigned
     * @param array<string, mixed>|null $attested
     * @param array<string, mixed>|null $granted
     */
    private function register(
        ?array $metadata = null,
        ?ClientSecretInterface $secret = null,
        array $assigned = [],
        ?array $attested = null,
        ?array $granted = null,
    ): void {
        $this->clients->save(new ClientRecord(
            Uuid::v7(),
            $this->tenant,
            self::CLIENT_ID,
            $metadata ?? [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            $assigned,
            $secret,
            $this->digest,
            Fixtures::now(),
            attested: $attested,
            granted: $granted,
        ));
    }

    /**
     * @param array<string, mixed> $members
     */
    private function replace(
        array $members,
        ?ClientRegistrationPolicyInterface $policies = null,
        ?ServedGrantsInterface $grants = null,
        ?RenewedRegistrationStoreInterface $store = null,
    ): ClientInformationResponse {
        return new ClientConfigurationReplacement(
            new ClientConfigurationAccess($this->clients),
            Registrations::reader(grants: $grants),
            $policies ?? RegistrationPolicies::controlled(),
            Registrations::underThePolicy(Registrations::reader(grants: $grants)),
            $this->clients,
            new Endpoints(),
            new RegistrationAccessTokenRenewal(Secrets::drawer(), $store ?? $this->clients),
        )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest($members, 'Bearer ' . self::TOKEN));
    }

    /**
     * A replacement to other redirect URIs whose endpoint is named while a read, made with the same token, renews it.
     *
     * @throws UnauthorizedClientConfigurationException
     */
    private function replaceOvertaken(): void
    {
        $renewal = new RegistrationAccessTokenRenewal(Secrets::drawer(), $this->clients);
        $endpoints = static::createStub(ClientConfigurationEndpointInterface::class);
        $endpoints
            ->method('clientConfigurationFor')
            ->willReturnCallback(function () use ($renewal): string {
                if (! $this->overtaken) {
                    $this->overtaken = true;
                    new ClientConfigurationReader(new ClientConfigurationAccess($this->clients), new Endpoints(), $renewal)->read(
                        $this->tenant,
                        self::CLIENT_ID,
                        'Bearer ' . self::TOKEN,
                    );
                }

                return 'https://id.acme.example/register/' . self::CLIENT_ID;
            });

        new ClientConfigurationReplacement(
            new ClientConfigurationAccess($this->clients),
            Registrations::reader(),
            RegistrationPolicies::controlled(),
            Registrations::underThePolicy(),
            $this->clients,
            $endpoints,
            $renewal,
        )->replace($this->tenant, self::CLIENT_ID, new RegistrationRequest([
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => ['https://rp.example/elsewhere'],
        ], 'Bearer ' . self::TOKEN));
    }

    private function hashed(): HashedClientSecret
    {
        return new HashedClientSecret(new FakePasswordHasher()->hash(self::SECRET));
    }
}
