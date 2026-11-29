<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client\Registration;

use Beffroi\Oidc\Tests\Fixture\ClientAssertions;
use Beffroi\Oidc\Tests\Fixture\ClientEncryption;
use DateInterval;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Tests\Fixture\Algorithms;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Client\ClientIdentifierDrawer;
use Beffroi\Oidc\Application\Client\RegisteredClients;
use Beffroi\Oidc\Application\Client\Registration\ClientRegistrationHandler;
use Beffroi\Oidc\Application\Client\Registration\InitialAccessTokenAuthorization;
use Beffroi\Oidc\Application\Client\Registration\OpenRegistrationAuthorization;
use Beffroi\Oidc\Application\Client\Registration\RegistrationAuthorizations;
use Beffroi\Oidc\Application\Client\Registration\SoftwareStatementAuthorization;
use Beffroi\Oidc\Application\Client\Registration\SoftwareStatementVerifier;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientRepository;
use Beffroi\Oidc\Bridge\InMemory\InMemoryClientStore;
use Beffroi\Oidc\Bridge\InMemory\InMemoryInitialAccessTokenRepository;
use Beffroi\Oidc\Bridge\InMemory\InMemorySoftwareStatementReplayGuard;
use Beffroi\Oidc\Bridge\JwtLibrary\JwtLibraryCompactJwtReader;
use Beffroi\Oidc\Bridge\JwtLibrary\JwtLibraryJwtKeyVerifier;
use Beffroi\Oidc\Domain\Client\HashedClientSecret;
use Beffroi\Oidc\Domain\Client\Metadata\GrantedMembers;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Domain\Client\Registration\InitialAccessToken;
use Beffroi\Oidc\Domain\Client\Registration\RegistrationRequest;
use Beffroi\Oidc\Domain\Client\SharedClientSecret;
use Beffroi\Oidc\Domain\Resource\ResourceIndicator;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\ClientRegistrationNotOfferedException;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\UnauthorizedRegistrationException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
use Beffroi\Oidc\Port\ClientRegistrationPolicyInterface;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Port\ServedGrantsInterface;
use Beffroi\Oidc\Tests\Fixture\Endpoints;
use Beffroi\Oidc\Tests\Fixture\Policies;
use Beffroi\Oidc\Tests\Fixture\RegistrationPolicies;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\Secrets;
use Beffroi\Oidc\Tests\Fixture\SoftwareStatements;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7591 §3.1, Decision 0009, Decision 0043
 */
final class ClientRegistrationHandlerTest extends TestCase
{
    private const string TOKEN = 'a-value-the-tenant-handed-out';

    private Tenant $tenant;

    private InMemoryInitialAccessTokenRepository $tokens;

    private InMemoryClientStore $store;

    protected function setUp(): void
    {
        $this->tenant = Fixtures::tenant();
        $this->tokens = new InMemoryInitialAccessTokenRepository();
        $this->store = new InMemoryClientStore();
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aTenantThatRegistersNobodyHasNoEndpoint(): void
    {
        // Given
        $this->issue();

        // Then
        $this->expectException(ClientRegistrationNotOfferedException::class);
        $this->expectExceptionMessageIs('This tenant registers no client (decision 0009).');

        // When
        $this->handle(self::request(), RegistrationPolicies::closed());
    }

    #[Test]
    public function itAnswersTheIdentifierItDrewAndWhatItRegistered(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertSame($response->record->clientId, $response->parameters()['client_id']);
        static::assertSame(['https://rp.example/cb'], $response->parameters()['redirect_uris']);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientWhoseMethodProvesASecretIsHandedOne(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertIsString($response->secret);
        static::assertInstanceOf(HashedClientSecret::class, $response->record->secret);
    }

    #[Test]
    public function aPublicClientIsHandedNoSecret(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]));

        // Then
        static::assertNull($response->secret);
        static::assertNull($response->record->secret);
    }

    /**
     * OIDC Core §9
     */
    #[Test]
    public function aClientThatSignsWithItsSecretKeepsItWhole(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_jwt',
        ]));

        // Then
        static::assertInstanceOf(SharedClientSecret::class, $response->record->secret);
    }

    /**
     * Decision 0017
     */
    #[Test]
    public function thePolicyWritesThePkceExemptionOnAConfidentialClient(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request(), RegistrationPolicies::controlled(true));

        // Then
        static::assertSame(
            [
                'requires_pkce' => false,
            ],
            $response->record->assigned,
        );
    }

    /**
     * Decision 0017, RFC 9700 §2.1.1
     */
    #[Test]
    public function aPublicClientIsNeverExempted(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]), RegistrationPolicies::controlled(true));

        // Then
        static::assertSame([], $response->record->assigned);
    }

    #[Test]
    public function theRowKeepsWhatTheClientSent(): void
    {
        // Given
        $this->issue();
        $members = [
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'A client nobody declared',
        ];

        // When
        $this->handle(self::request($members));

        // Then
        static::assertSame($members, $this->store->records[0]->metadata);
    }

    /**
     * RFC 9701 §6, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredHowItsIntrospectionResponsesAreSecured(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'introspection_signed_response_alg' => 'ES256',
            'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
            'introspection_encrypted_response_enc' => 'A256GCM',
            'jwks' => [
                'keys' => [ClientEncryption::privateKey()->toPublic()->all()],
            ],
        ]));

        // Then
        $parameters = $response->parameters();
        static::assertSame('ES256', $parameters['introspection_signed_response_alg']);
        static::assertSame('ECDH-ES+A256KW', $parameters['introspection_encrypted_response_alg']);
        static::assertSame('A256GCM', $parameters['introspection_encrypted_response_enc']);
    }

    /**
     * OIDC Registration §2, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredTheDefaultsOfItsAuthenticationRequestsItRegistered(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'default_max_age' => 3600,
            'default_acr_values' => ['phr'],
            'require_auth_time' => true,
        ]));

        // Then
        $parameters = $response->parameters();
        static::assertSame(3600, $parameters['default_max_age']);
        static::assertSame(['phr'], $parameters['default_acr_values']);
        static::assertTrue($parameters['require_auth_time']);
    }

    /**
     * RFC 7591 §2, §3.2.1
     */
    #[Test]
    public function aClientIsNotAnsweredAMemberThisProviderDoesNotUnderstand(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'a_member_of_a_later_specification' => 'anything',
        ]));

        // Then
        static::assertArrayNotHasKey('a_member_of_a_later_specification', $response->parameters());
    }

    /**
     * RFC 7591 §2.2, §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredItsNameInEveryLanguageItRegistered(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'Invoices',
            'client_name#fr' => 'Factures',
            'client_name#ja-Jpan-JP' => '請求書',
        ]));

        // Then
        static::assertSame(
            ['Invoices', 'Factures', '請求書'],
            [
                $response->parameters()['client_name'] ?? null,
                $response->parameters()['client_name#fr'] ?? null,
                $response->parameters()['client_name#ja-Jpan-JP'] ?? null,
            ],
        );
    }

    /**
     * Decision 0043
     */
    #[Test]
    public function aMemberOfTheProviderIsStillRefusedFromTheClient(): void
    {
        // Given
        $this->issue();

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The member "resources" is not one a client registers: it is written by whoever declares a client, by the registration policy of the tenant or by the initial access token the tenant issued, and never asked for (decisions 0009 and 0043).');

        // When
        $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'resources' => ['https://invoices.example'],
            'a_member_of_a_later_specification' => 'anything',
        ]));
    }

    /**
     * OIDC Registration §2, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredItsApplicationType(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['http://127.0.0.1/cb'],
            'application_type' => 'native',
        ]));

        // Then
        static::assertSame('native', $response->parameters()['application_type']);
    }

    /**
     * OIDC Registration §2, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredTheAlgorithmOfItsAssertions(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_jwt',
            'token_endpoint_auth_signing_alg' => 'HS256',
        ]));

        // Then
        static::assertSame('HS256', $response->parameters()['token_endpoint_auth_signing_alg']);
    }

    /**
     * RFC 7591 §3.2.1, OIDC Registration §2
     */
    #[Test]
    public function aClientIsAnsweredWhatTheProviderProvisionedForWhatItLeftOut(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        $parameters = $response->parameters();
        static::assertSame(['authorization_code'], $parameters['grant_types'] ?? null);
        static::assertSame('client_secret_basic', $parameters['token_endpoint_auth_method'] ?? null);
        static::assertSame($response->record->clientId, $parameters['client_name'] ?? null);
        static::assertSame('web', $parameters['application_type'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1, decision 0043
     */
    #[Test]
    public function aClientIsAnsweredNoMemberOfTheProviderItWasGivenByDefault(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertArrayNotHasKey('access_token_format', $response->parameters());
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function whatTheClientSentIsAnsweredOverWhatTheProviderWouldHaveProvisioned(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'Invoice reader',
        ]));

        // Then
        static::assertSame('Invoice reader', $response->parameters()['client_name'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1, §5
     */
    #[Test]
    public function aClientIsNotAnsweredAPageItRegisteredOffTheHostsOfItsRedirectUris(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'logo_uri' => 'https://cdn.example/logo.png',
        ]));

        // Then
        static::assertArrayNotHasKey('logo_uri', $response->parameters());
    }

    #[Test]
    public function aRequestThatAuthorisesNothingRegistersNothing(): void
    {
        // Given
        $this->issue();

        // Then
        $this->expectException(UnauthorizedRegistrationException::class);

        // When
        $this->handle(new RegistrationRequest([
            'redirect_uris' => ['https://rp.example/cb'],
        ]));
    }

    /**
     * RFC 7591 §1.3, Decision 0009
     */
    #[Test]
    public function aTenantWhosePolicyIsOpenRegistersARequestThatPresentsNothing(): void
    {
        // When
        $response = $this->handle(new RegistrationRequest([
            'redirect_uris' => ['https://rp.example/cb'],
        ]), RegistrationPolicies::open());

        // Then
        static::assertSame(['https://rp.example/cb'], $response->parameters()['redirect_uris']);
    }

    /**
     * RFC 7591 §1.2
     */
    #[Test]
    public function theTokenIsSpentEvenWhenTheMetadataThatFollowedItDoesNotHold(): void
    {
        // Given
        $token = $this->issue();

        // When
        try {
            $this->handle(self::request([
                'redirect_uris' => ['https://rp.example/cb#fragment'],
            ]));
        } catch (UnreadableClientMetadataException) {
        }

        // Then
        static::assertTrue($token->isSpent());
        static::assertSame([], $this->store->records);
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aScopeTheTenantDoesNotOfferRegistersNothing(): void
    {
        // Given
        $this->issue();

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('which this tenant does not hand out tokens for (decision 0009)');

        // When
        $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'scope' => 'openid billing.read',
        ]));
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientRegisteredOnAStatementIsAnsweredItUnmodified(): void
    {
        // Given
        $policies = self::createStub(ClientRegistrationPolicyInterface::class);
        $policies->method('policyFor')->willReturn(Policies::attested([SoftwareStatements::authority()]));
        $statement = SoftwareStatements::statement((string) $this->tenant->issuer, Fixtures::now());

        // When
        $response = $this->handle(new RegistrationRequest([
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => $statement,
        ]), $policies);

        // Then
        static::assertSame($statement, $response->parameters()['software_statement'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredTheStatementVerifiedAndNotOneItCarries(): void
    {
        // Given
        $policies = self::createStub(ClientRegistrationPolicyInterface::class);
        $policies->method('policyFor')->willReturn(Policies::attested([SoftwareStatements::authority()]));
        $statement = SoftwareStatements::statement((string) $this->tenant->issuer, Fixtures::now(), [
            'software_statement' => 'a-statement-the-statement-carries',
        ]);

        // When
        $response = $this->handle(new RegistrationRequest([
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => $statement,
        ]), $policies);

        // Then
        static::assertSame($statement, $response->parameters()['software_statement'] ?? null);
    }

    /**
     * RFC 7591 §3.1.1
     */
    #[Test]
    public function aTenantWhoseModeReadsNoStatementAnswersNone(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'software_statement' => 'a-statement-nobody-verified',
        ]));

        // Then
        static::assertArrayNotHasKey('software_statement', $response->parameters());
    }

    /**
     * RFC 7591 §3.1.1, RFC 7592 §2.2
     */
    #[Test]
    public function aClientRegisteredOnAStatementKeepsWhatItSignedApart(): void
    {
        // Given
        $policies = self::createStub(ClientRegistrationPolicyInterface::class);
        $policies->method('policyFor')->willReturn(Policies::attested([SoftwareStatements::authority()]));

        // When
        $response = $this->handle(new RegistrationRequest([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'What the client typed',
            'software_statement' => SoftwareStatements::statement((string) $this->tenant->issuer, Fixtures::now()),
        ]), $policies);

        // Then
        static::assertSame(
            [
                'software_id' => SoftwareStatements::SOFTWARE_ID,
                'software_version' => '2.1.0',
                'client_name' => 'Invoice reader, attested',
            ],
            $response->record->attested,
        );
    }

    #[Test]
    public function aClientRegisteredOnAnInitialAccessTokenKeepsNothingApart(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertNull($response->record->attested);
    }

    /**
     * Decision 0043
     */
    #[Test]
    public function aClientRegisteredOnATokenKeepsWhatTheTokenGaveApart(): void
    {
        // Given
        $this->issue(self::invoices());

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertSame(self::invoices()->members(), $response->record->granted);
    }

    /**
     * Decision 0043
     */
    #[Test]
    public function aClientIsReadWithWhatItsTokenGaveIt(): void
    {
        // Given
        $this->issue(self::invoices());

        // When
        $response = $this->handle(self::request());

        // Then
        $registration = Registrations::reader()->read($response->record->clientId, $response->record->asRegistered(), true);
        static::assertEquals([new ResourceIndicator('https://api.example/invoices')], $registration->resources);
    }

    #[Test]
    public function aClientRegisteredOnATokenThatGivesNothingIsGivenNothing(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertNull($response->record->granted);
    }

    /**
     * OIDC Registration §2, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredHowItEncryptsItsRequestObjects(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'request_object_encryption_alg' => 'ECDH-ES+A256KW',
            'request_object_encryption_enc' => 'A256GCM',
        ]));

        // Then
        static::assertSame(
            ['ECDH-ES+A256KW', 'A256GCM'],
            [$response->parameters()['request_object_encryption_alg'] ?? null, $response->parameters()['request_object_encryption_enc'] ?? null],
        );
    }

    /**
     * CIBA Core §4, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredHowItSignsItsBackchannelRequests(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(
            self::request([
                'grant_types' => ['urn:openid:params:grant-type:ciba'],
                'backchannel_token_delivery_mode' => 'poll',
                'token_endpoint_auth_method' => 'private_key_jwt',
                'jwks' => ['keys' => [ClientAssertions::privateKey()->toPublic()->all()]],
                'backchannel_authentication_request_signing_alg' => 'ES256',
            ]),
            grants: Grants::servedWithCiba(),
        );

        // Then
        static::assertSame('ES256', $response->parameters()['backchannel_authentication_request_signing_alg'] ?? null);
    }

    /**
     * CIBA Core §4, RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientIsAnsweredWhetherItTakesAUserCode(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'backchannel_user_code_parameter' => true,
        ]));

        // Then
        static::assertTrue($response->parameters()['backchannel_user_code_parameter'] ?? null);
    }

    /**
     * RFC 7592 §2.2
     */
    #[Test]
    public function aClientIsNotAnsweredWhatItsTokenGaveIt(): void
    {
        // Given
        $this->issue(self::invoices());

        // When
        $response = $this->handle(self::request());

        // Then
        static::assertArrayNotHasKey('resources', $response->parameters());
    }

    /**
     * Decision 0038
     */
    #[Test]
    public function aClientATokenForTheAdministrationRegistersIsOneOfTheAdministration(): void
    {
        // Given
        $this->issue(administration: true);

        // When
        $response = $this->handle(self::request(self::keyBearing()));

        // Then
        static::assertTrue($response->record->administration);
    }

    /**
     * Decision 0038
     */
    #[Test]
    public function aClientOfTheAdministrationThatSharesASecretIsRefused(): void
    {
        // Given
        $this->issue(administration: true);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('is registered for the administration of the tenant, whose clients authenticate with a key');

        // When
        $this->handle(self::request([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]));
    }

    #[Test]
    public function aClientAnyOtherTokenRegistersIsNotOneOfTheAdministration(): void
    {
        // Given
        $this->issue();

        // When
        $response = $this->handle(self::request(self::keyBearing()));

        // Then
        static::assertFalse($response->record->administration);
    }

    private static function invoices(): GrantedMembers
    {
        return new GrantedMembers([
            'resources' => ['https://api.example/invoices'],
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private static function keyBearing(): array
    {
        return [
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'private_key_jwt',
            'jwks' => ['keys' => [ClientAssertions::privateKey()->toPublic()->all()]],
        ];
    }

    private function issue(?GrantedMembers $granted = null, bool $administration = false): InitialAccessToken
    {
        $token = new InitialAccessToken(
            Uuid::v7(),
            $this->tenant,
            DrawnSecret::digestOf(self::TOKEN),
            'The team that integrates',
            1,
            Fixtures::now(),
            Fixtures::now()->modify('+1 day'),
            $granted,
            $administration,
        );
        $this->tokens->save($token);

        return $token;
    }

    private function handle(
        RegistrationRequest $request,
        ?ClientRegistrationPolicyInterface $policies = null,
        ?ServedGrantsInterface $grants = null,
    ): ClientInformationResponse {
        $clock = new MockClock(Fixtures::now());

        return new ClientRegistrationHandler(
            $policies ?? RegistrationPolicies::controlled(),
            new RegistrationAuthorizations([
                new InitialAccessTokenAuthorization($this->tokens, $clock),
                new OpenRegistrationAuthorization(),
                new SoftwareStatementAuthorization(
                    new SoftwareStatementVerifier(
                        new JwtLibraryCompactJwtReader(),
                        new JwtLibraryJwtKeyVerifier(Algorithms::all()->manager()),
                        new InMemorySoftwareStatementReplayGuard(),
                        new DateInterval('PT5M'),
                        new DateInterval('PT30S'),
                    ),
                    $clock,
                ),
            ]),
            Registrations::underThePolicy($grants === null ? null : Registrations::reader(grants: $grants)),
            new ClientIdentifierDrawer(Secrets::drawer(), new RegisteredClients([new InMemoryClientRepository()])),
            Secrets::drawer(),
            $this->store,
            new Endpoints(),
            $clock,
        )->handle($this->tenant, $request);
    }

    /**
     * @param array<string, mixed>|null $members
     */
    private static function request(?array $members = null): RegistrationRequest
    {
        return new RegistrationRequest(
            $members ?? [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
            'Bearer ' . self::TOKEN,
        );
    }
}
