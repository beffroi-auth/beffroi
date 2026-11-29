<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Client;

use Beffroi\Core\Tests\Fixture\TextsThatAreNotPlain;
use Beffroi\Core\Tests\Fixture\RsaModuli;
use Beffroi\Core\Bridge\JwtLibrary\JoseContentEncryptionAlgorithms;
use Beffroi\Core\Bridge\JwtLibrary\JoseSignatureAlgorithms;
use Beffroi\Core\Tests\Fixture\A128CbcHs256;
use Beffroi\Core\Tests\Fixture\Algorithms;
use Beffroi\Oidc\Domain\Client\ResponseFormat;
use Beffroi\Oidc\Application\Claims\AssignedSubjectIdentifiers;
use Beffroi\Oidc\Application\Client\ClientAuthenticationMethods;
use Beffroi\Oidc\Application\Client\ClientMetadataReader;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\ClientUri;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Domain\Client\Metadata\AttestedMembers;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadata;
use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadataSourceInterface;
use Beffroi\Oidc\Domain\Client\Metadata\DeclaredMembers;
use Beffroi\Oidc\Domain\Client\Metadata\DeploymentDefaults;
use Beffroi\Oidc\Domain\Client\Metadata\RegisteredMembers;
use Beffroi\Oidc\Domain\Client\Metadata\SpecifiedDefaults;
use Beffroi\Oidc\Domain\Client\ClientRegistration;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
use Beffroi\Oidc\Tests\Fixture\ClientEncryption;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Tests\Fixture\Methods;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\Subjects;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_map;
use function ksort;
use function implode;
use function range;
use function sprintf;
use function str_repeat;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7591 §2, OIDC Registration §2
 */
final class ClientMetadataReaderTest extends TestCase
{
    /**
     * RFC 8252 §7.1
     */
    private const string PRIVATE_USE = 'com.example.app:/oauth2redirect/example-provider';

    /**
     * RFC 7517 §5
     *
     * @var array<string, mixed>
     */
    private const array JWKS = [
        'keys' => [[
            'kty' => 'EC',
            'crv' => 'P-256',
            'kid' => 'one',
            'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
            'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
        ]],
    ];

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aClientThatRegistersNothingTakesTheGrantOfTheSpecification(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame(['authorization_code'], array_map(static fn (object $grant): string => (string) $grant, $registration->grantTypes));
    }

    /**
     * RFC 8252 §8.3, RFC 7591 §3.2.2
     */
    #[Test]
    public function aPublicClientSentBackToLocalhostInPlainHttpIsRefusedItsRedirectUri(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['http://localhost/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata);
            static::fail('The registration was read.');
        } catch (InvalidRedirectUriException $exception) {
            // Then
            static::assertSame('redirect_uris', $exception->member);
            static::assertSame(
                'The client "drawn" is public and sends its browser back to "http://localhost/cb" in plain HTTP: a public client registers the loopback interface by its IP literal, 127.0.0.1 or [::1], and never by a name (RFC 8252 section 8.3).',
                $exception->getMessage(),
            );
        }
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientThatNamesNoApplicationTypeIsAWebApplication(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame('web', $registration->applicationType->name());
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientIsTheApplicationTypeItRegisters(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['http://127.0.0.1/cb'],
            'application_type' => 'native',
        ]);

        // Then
        static::assertSame('native', $registration->applicationType->name());
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientWhoseMethodSignsNoAssertionRegistersAnAlgorithmTheTokenEndpointAnnounces(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_signing_alg' => 'RS256',
        ]);

        // Then
        static::assertSame('RS256', $registration->assertionSigningAlgorithm);
    }

    /**
     * OIDC Registration §2
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideAssertionAlgorithmsAMethodVerifies')]
    public function aClientSignsItsAssertionsWithTheAlgorithmItRegisters(array $members, string $algorithm, bool $secretIsHeld): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            ...$members,
            'token_endpoint_auth_signing_alg' => $algorithm,
        ]);

        // When
        $registration = Registrations::reader()->read('drawn', $metadata, $secretIsHeld);

        // Then
        static::assertSame($algorithm, $registration->assertionSigningAlgorithm);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, bool}>
     */
    public static function provideAssertionAlgorithmsAMethodVerifies(): iterable
    {
        yield 'a key' => [
            [
                'token_endpoint_auth_method' => 'private_key_jwt',
                'jwks' => self::JWKS,
            ],
            'ES256',
            false,
        ];
        yield 'a shared secret' => [
            [
                'token_endpoint_auth_method' => 'client_secret_jwt',
            ],
            'HS256',
            true,
        ];
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aClientThatRegistersNothingTakesTheMethodOfTheSpecification(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame('client_secret_basic', $registration->authenticationMethod->name());
    }

    #[Test]
    public function aDeclarationThatWritesNothingTakesTheDefaultsOfADeployment(): void
    {
        // When
        $registration = Registrations::reader()->read('oidc-demo', self::declared([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]));

        // Then
        static::assertSame(
            ['authorization_code', 'refresh_token'],
            array_map(static fn (object $grant): string => (string) $grant, $registration->grantTypes),
        );
    }

    /**
     * RFC 7591 §3.1.1
     */
    #[Test]
    public function theSourceInFrontWinsTheMemberTheSourceBehindAlsoCarries(): void
    {
        // Given
        $metadata = new ClientMetadata([
            new RegisteredMembers([
                'client_name' => 'What the statement says',
            ]),
            new RegisteredMembers([
                'client_name' => 'What the client says',
                'redirect_uris' => ['https://rp.example/cb'],
            ]),
            new SpecifiedDefaults(),
        ]);

        // When
        $registration = Registrations::reader()->read('drawn', $metadata, true);

        // Then
        static::assertSame('What the statement says', $registration->presentation->name);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function itReadsWhatAUserIsShownOfTheClient(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'An application',
            'client_uri' => 'https://rp.example/',
            'logo_uri' => 'https://rp.example/logo.png',
            'policy_uri' => 'https://rp.example/privacy',
            'tos_uri' => 'https://rp.example/terms',
            'contacts' => ['support@rp.example', 'support@rp.example'],
        ]);

        // Then
        static::assertSame('An application', $registration->presentation->name);
        static::assertSame('https://rp.example/', (string) $registration->presentation->uri);
        static::assertSame('https://rp.example/logo.png', (string) $registration->presentation->logoUri);
        static::assertSame('https://rp.example/privacy', (string) $registration->presentation->policyUri);
        static::assertSame('https://rp.example/terms', (string) $registration->presentation->tosUri);
        static::assertSame(['support@rp.example'], $registration->presentation->contacts);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientThatRegistersNoNameIsShownUnderItsIdentifier(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertSame('drawn', $registration->presentation->name);
    }

    /**
     * OIDC Core §8, §8.1, §4
     */
    #[Test]
    public function itReadsWhatTheSubjectAndAThirdPartyLoginAreResolvedFrom(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'subject_type' => 'public',
            'sector_identifier_uri' => 'https://rp.example/sector.json',
            'initiate_login_uri' => 'https://rp.example/start',
        ]);

        // Then
        static::assertSame('public', $registration->subjectType);
        static::assertSame('https://rp.example/sector.json', (string) $registration->sectorIdentifierUri);
        static::assertSame('https://rp.example/start', (string) $registration->initiateLoginUri);
    }

    /**
     * OIDC Core §6.2, OIDC Registration §2
     */
    #[Test]
    public function aRequestUriMayCarryTheFragmentOfTheSpecification(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'request_uris' => ['https://rp.example/request.jwt#ZmFrZS1oYXNoLW9mLXRoZS1jb250ZW50'],
        ]);

        // Then
        static::assertSame(
            ['https://rp.example/request.jwt#ZmFrZS1oYXNoLW9mLXRoZS1jb250ZW50'],
            array_map(static fn (object $uri): string => (string) $uri, $registration->requestUris),
        );
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function theMembersThatAcceptPlainHttpOnALoopbackHostStillDo(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'jwks_uri' => 'http://localhost:8000/jwks.json',
            'frontchannel_logout_uri' => 'http://localhost:8000/logout',
        ]);

        // Then
        static::assertSame('http://localhost:8000/jwks.json', (string) $registration->jwksUri);
        static::assertSame('http://localhost:8000/logout', (string) $registration->frontChannelLogoutUri);
    }

    /**
     * OIDC Core §8
     */
    #[Test]
    public function aClientThatRegistersNoSubjectTypeRegistersNone(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertNull($registration->subjectType);
    }

    /**
     * RFC 9449 §5.2
     */
    #[Test]
    public function aClientThatAlwaysUsesDpopRegistersIt(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'dpop_bound_access_tokens' => true,
        ]);

        // When
        $registration = Registrations::reader()->read('drawn', $metadata, true);

        // Then
        static::assertTrue($registration->requiresDpopBoundTokens);
    }

    /**
     * RFC 8705 §3.4
     */
    #[Test]
    public function aClientWhoseTokensAreBoundToItsCertificateRegistersIt(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'tls_client_certificate_bound_access_tokens' => true,
        ]);

        // When
        $registration = Registrations::reader()->read('drawn', $metadata, true);

        // Then
        static::assertTrue($registration->requiresCertificateBoundTokens);
    }

    /**
     * RFC 8705 §3.4, RFC 7591 §3.2.2
     */
    #[Test]
    public function aTokenBoundToACertificateIsRefusedWhereNoMethodReadsOne(): void
    {
        // Given
        $reader = Registrations::reader(methods: new ClientAuthenticationMethods([Methods::clientSecretBasic(), Methods::none()]));
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'tls_client_certificate_bound_access_tokens' => true,
        ]);

        // When
        try {
            $reader->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (InvalidClientMetadataException $exception) {
            // Then
            static::assertSame('tls_client_certificate_bound_access_tokens', $exception->member);
        }
    }

    #[Test]
    public function aDeclarationWithAMemberNobodyReadsIsRefused(): void
    {
        // Given
        $metadata = self::declared([
            'redirect_uris' => ['https://rp.example/cb'],
            'a_member_of_a_later_specification' => 'anything',
        ]);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "oidc-demo" has unknown keys: a_member_of_a_later_specification.');

        // When
        Registrations::reader()->read('oidc-demo', $metadata, true);
    }

    /**
     * RFC 9101 §10.5, decision 0012
     */
    #[Test]
    public function aDeclarationThatRequiresSignedRequestObjectsAndReadsThemUnsignedIsRefused(): void
    {
        // Given
        $metadata = self::declared([
            'redirect_uris' => ['https://rp.example/cb'],
            'require_signed_request_object' => true,
            'request_object_signing_alg' => 'none',
        ]);

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('registers no request_object_signing_alg under which an unsigned one is read');

        // When
        Registrations::reader()->read('drawn', $metadata, true);
    }

    /**
     * RFC 9701 §6
     */
    #[Test]
    public function aClientThatRegistersNoIntrospectionAlgorithmLeavesItToTheKeysOfTheTenant(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertTrue($registration->introspectionResponse->isSigned);
        static::assertNull($registration->introspectionResponse->signature);
        static::assertFalse($registration->introspectionResponse->isEncrypted());
    }

    /**
     * OIDC Registration §2, JARM §3, RFC 9701 §6
     *
     * @param callable(ClientRegistration): ResponseFormat $format
     */
    #[Test]
    #[DataProvider('provideEncryptedDocuments')]
    public function anEncryptionWithoutItsContentAlgorithmTakesTheDefaultTheProviderIsWiredWith(string $prefix, callable $format): void
    {
        // Given
        $reader = Registrations::reader(contentEncryption: new JoseContentEncryptionAlgorithms([Algorithms::a256Gcm(), new A128CbcHs256()]));

        // When
        $registration = $reader->read(
            'drawn',
            self::registered([
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks_uri' => 'https://rp.example/jwks.json',
                $prefix . '_encrypted_response_alg' => 'ECDH-ES+A256KW',
            ]),
            true,
        );

        // Then
        static::assertSame('A128CBC-HS256', $format($registration)->encryption?->method->name());
    }

    /**
     * @return iterable<string, array{string, callable(ClientRegistration): ResponseFormat}>
     */
    public static function provideEncryptedDocuments(): iterable
    {
        yield 'ID tokens' => ['id_token', static fn (ClientRegistration $registration): ResponseFormat => $registration->idToken];
        yield 'UserInfo responses' => ['userinfo', static fn (ClientRegistration $registration): ResponseFormat => $registration->userInfo];
        yield 'authorization responses' => [
            'authorization',
            static fn (ClientRegistration $registration): ResponseFormat => $registration->authorizationResponse,
        ];
        yield 'introspection responses' => [
            'introspection',
            static fn (ClientRegistration $registration): ResponseFormat => $registration->introspectionResponse,
        ];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function anEncryptionOfItsRequestObjectsWithoutItsContentAlgorithmIsReadWhenTheDefaultIsWired(): void
    {
        // Given
        $reader = Registrations::reader(contentEncryption: new JoseContentEncryptionAlgorithms([Algorithms::a256Gcm(), new A128CbcHs256()]));

        // When
        $registration = $reader->read(
            'drawn',
            self::registered([
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => 'ECDH-ES+A256KW',
            ]),
            true,
        );

        // Then
        static::assertSame('drawn', $registration->clientId);
    }

    /**
     * OIDC Registration §2, JARM §3, RFC 9701 §6
     */
    #[Test]
    #[DataProvider('provideEncryptedDocumentPrefixes')]
    public function anEncryptionWithoutItsContentAlgorithmIsRefusedWhenTheDefaultIsNotWired(string $prefix): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'jwks_uri' => 'https://rp.example/jwks.json',
            $prefix . '_encrypted_response_alg' => 'ECDH-ES+A256KW',
        ]);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (InvalidClientMetadataException $exception) {
            // Then
            static::assertSame($prefix . '_encrypted_response_enc', $exception->member);
            static::assertSame(
                sprintf(
                    'The client "drawn" registers %s_encrypted_response_alg without %s_encrypted_response_enc, whose default A128CBC-HS256 this provider is not wired with: register one of: A256GCM.',
                    $prefix,
                    $prefix,
                ),
                $exception->getMessage(),
            );
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideEncryptedDocumentPrefixes(): iterable
    {
        foreach (self::provideEncryptedDocuments() as $documents => [$prefix]) {
            yield $documents => [$prefix];
        }
    }

    /**
     * RFC 9701 §6
     */
    #[Test]
    public function itReadsTheAlgorithmAClientRegistersForItsIntrospectionResponses(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'introspection_signed_response_alg' => 'ES256',
        ]);

        // Then
        static::assertSame('ES256', $registration->introspectionResponse->signature?->name());
    }

    /**
     * RFC 9701 §6
     */
    #[Test]
    public function itReadsTheEncryptionAClientRegistersForItsIntrospectionResponses(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
            'introspection_encrypted_response_enc' => 'A256GCM',
            'jwks' => [
                'keys' => [ClientEncryption::privateKey()->toPublic()->all()],
            ],
        ]);

        // Then
        static::assertSame('ECDH-ES+A256KW', $registration->introspectionResponse->encryption?->algorithm->name());
        static::assertSame('A256GCM', $registration->introspectionResponse->encryption->method->name());
        static::assertTrue($registration->introspectionResponse->isSigned);
    }

    /**
     * RFC 7591 §3.2.1, OIDC Registration §2
     */
    #[Test]
    public function itSaysWhatItProvisionedForWhatTheClientDidNotRegister(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        ksort($provisioned);
        static::assertSame(
            [
                'application_type' => 'web',
                'authorization_signed_response_alg' => 'RS256',
                'client_name' => 'drawn',
                'grant_types' => ['authorization_code'],
                'id_token_signed_response_alg' => 'RS256',
                'response_types' => ['code'],
                'scope' => 'openid',
                'subject_type' => 'public',
                'token_endpoint_auth_method' => 'client_secret_basic',
            ],
            $provisioned,
        );
    }

    /**
     * RFC 7591 §2.2, §3.2.1, decision 0009
     *
     * @param list<ClientMetadataSourceInterface> $sources
     */
    #[Test]
    #[DataProvider('provideNamesInALanguageOnly')]
    public function itProvisionsNoNameForAClientNamedInALanguageOnly(array $sources): void
    {
        // Given
        $metadata = new ClientMetadata([
            ...$sources,
            new RegisteredMembers([
                'redirect_uris' => ['https://rp.example/cb'],
            ]),
            new SpecifiedDefaults(),
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertArrayNotHasKey('client_name', $provisioned);
    }

    /**
     * @return iterable<string, array{list<ClientMetadataSourceInterface>}>
     */
    public static function provideNamesInALanguageOnly(): iterable
    {
        yield 'signed by an authority in French' => [[new AttestedMembers(['client_name#fr' => 'Lecteur de factures'])]];

        yield 'sent by the client in French' => [[new RegisteredMembers(['client_name#fr' => 'Lecteur de factures'])]];
    }

    /**
     * RFC 7591 §3.2.1, OIDC Core §8
     */
    #[Test]
    public function itProvisionsTheFirstKindOfSubjectTheProviderAssigns(): void
    {
        // Given
        $reader = Registrations::reader(subjects: new AssignedSubjectIdentifiers([Subjects::pairwiseKind(), Subjects::publicKind()]));
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // When
        $provisioned = $reader->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertSame('pairwise', $provisioned['subject_type'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function itProvisionsNothingTheClientRegistered(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'application_type' => 'web',
            'authorization_signed_response_alg' => 'PS256',
            'client_name' => 'Invoice reader',
            'grant_types' => ['authorization_code'],
            'id_token_signed_response_alg' => 'PS256',
            'response_types' => ['code'],
            'scope' => 'openid profile',
            'subject_type' => 'public',
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertSame([], $provisioned);
    }

    /**
     * RFC 7591 §3.2.1, OIDC Registration §2
     */
    #[Test]
    public function itProvisionsTheContentEncryptionItTakesForAnAlgorithmAlone(): void
    {
        // Given
        $reader = Registrations::reader(contentEncryption: new JoseContentEncryptionAlgorithms([Algorithms::a256Gcm(), new A128CbcHs256()]));
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'id_token_encrypted_response_alg' => 'ECDH-ES+A256KW',
            'jwks_uri' => 'https://rp.example/jwks.json',
        ]);

        // When
        $provisioned = $reader->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertSame('A128CBC-HS256', $provisioned['id_token_encrypted_response_enc'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1, OIDC Registration §2, JARM §3
     */
    #[Test]
    #[DataProvider('provideDocumentsSignedByDefault')]
    public function itProvisionsTheAlgorithmItSignsADocumentWithByDefault(string $member): void
    {
        // Given
        $reader = Registrations::reader(algorithms: new JoseSignatureAlgorithms([Algorithms::es256(), Algorithms::rs256()]));
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // When
        $provisioned = $reader->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertSame('ES256', $provisioned[$member] ?? null);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideDocumentsSignedByDefault(): iterable
    {
        yield 'an ID token' => ['id_token_signed_response_alg'];

        yield 'an authorization response' => ['authorization_signed_response_alg'];
    }

    /**
     * RFC 7591 §3.2.1, RFC 9701 §6, OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideDocumentsSignedWithNoFixedAlgorithm')]
    public function itProvisionsNoAlgorithmForADocumentWithoutAFixedOne(string $member): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertArrayNotHasKey($member, $provisioned);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideDocumentsSignedWithNoFixedAlgorithm(): iterable
    {
        yield 'an introspection response, signed under a key the tenant holds when it is signed' => ['introspection_signed_response_alg'];

        yield 'a UserInfo response, unsigned' => ['userinfo_signed_response_alg'];
    }

    /**
     * RFC 7591 §2, OIDC Registration §2
     */
    #[Test]
    public function itProvisionsNoResponseTypeForAClientTheUserIsNeverSentBackTo(): void
    {
        // Given
        $metadata = self::registered([
            'grant_types' => ['client_credentials'],
        ]);

        // When
        $provisioned = Registrations::reader(Grants::servedWithClientCredentials())->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertArrayNotHasKey('response_types', $provisioned);
    }

    /**
     * RFC 7591 §3.2.1, RFC 8705 §3.4
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideMethodsThatBindTheCertificate')]
    public function itProvisionsCertificateBoundTokensForAMethodThatBindsTheCertificate(array $members): void
    {
        // Given
        $metadata = self::registered(
            $members
            + [
                'redirect_uris' => ['https://rp.example/cb'],
            ],
        );

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata)->provisioned;

        // Then
        static::assertTrue($provisioned['tls_client_certificate_bound_access_tokens'] ?? null);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideMethodsThatBindTheCertificate(): iterable
    {
        yield 'tls_client_auth' => [[
            'token_endpoint_auth_method' => 'tls_client_auth',
            'tls_client_auth_subject_dn' => 'C=FR,O=Beffroi Test,CN=beffroi mtls client',
        ]];

        yield 'self_signed_tls_client_auth' => [[
            'token_endpoint_auth_method' => 'self_signed_tls_client_auth',
            'jwks_uri' => 'https://rp.example/jwks.json',
        ]];
    }

    /**
     * RFC 7591 §3.2.1, RFC 8705 §3.4
     */
    #[Test]
    public function itProvisionsCertificateBoundTokensOverAFalseAMethodThatBindsTheCertificateIsSentWith(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'tls_client_auth',
            'tls_client_auth_subject_dn' => 'C=FR,O=Beffroi Test,CN=beffroi mtls client',
            'tls_client_certificate_bound_access_tokens' => false,
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata)->provisioned;

        // Then
        static::assertTrue($provisioned['tls_client_certificate_bound_access_tokens'] ?? null);
    }

    /**
     * RFC 7591 §3.2.1, RFC 8705 §3.4
     */
    #[Test]
    public function itProvisionsNoCertificateBindingTheClientRegistered(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'tls_client_auth',
            'tls_client_auth_subject_dn' => 'C=FR,O=Beffroi Test,CN=beffroi mtls client',
            'tls_client_certificate_bound_access_tokens' => true,
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata)->provisioned;

        // Then
        static::assertArrayNotHasKey('tls_client_certificate_bound_access_tokens', $provisioned);
    }

    /**
     * RFC 7591 §3.2.1, decision 0043
     */
    #[Test]
    public function itProvisionsNoMemberOfTheProvider(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // When
        $provisioned = Registrations::reader()->readWithWhatItProvisions('drawn', $metadata, true)->provisioned;

        // Then
        static::assertArrayNotHasKey('access_token_format', $provisioned);
    }

    /**
     * RFC 7591 §5
     *
     * @param array<string, mixed> $members
     * @param list<string> $unshown
     */
    #[Test]
    #[DataProvider('providePagesShownOrNot')]
    public function itNamesThePagesAClientRegistersItselfThatItDoesNotShow(array $members, array $unshown): void
    {
        // When
        $named = Registrations::reader()->unshownPagesIn('drawn', self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            ...$members,
        ]));

        // Then
        static::assertSame($unshown, $named);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, list<string>}>
     */
    public static function providePagesShownOrNot(): iterable
    {
        yield 'a logo on another host' => [['logo_uri' => 'https://cdn.example/logo.png'], ['logo_uri']];
        yield 'a policy on the host of a redirect URI' => [['policy_uri' => 'https://rp.example/policy'], []];
        yield 'two pages off, one on' => [
            [
                'client_uri' => 'https://elsewhere.example/',
                'tos_uri' => 'https://rp.example/tos',
                'policy_uri' => 'https://elsewhere.example/policy',
            ],
            ['client_uri', 'policy_uri'],
        ];
        yield 'no page' => [[], []];

        yield 'a logo in French on another host' => [['logo_uri#fr' => 'https://cdn.example/logo-fr.png'], ['logo_uri#fr']];

        yield 'terms in German on the host of a redirect URI' => [['tos_uri#de' => 'https://rp.example/agb'], []];

        yield 'a page and its translation, both off' => [
            [
                'policy_uri' => 'https://elsewhere.example/policy',
                'policy_uri#fr' => 'https://elsewhere.example/politique',
            ],
            ['policy_uri', 'policy_uri#fr'],
        ];
    }

    /**
     * RFC 7591 §2.3, §5
     */
    #[Test]
    public function aPageAnAuthorityAttestsOffTheHostsIsNotNamed(): void
    {
        // Given
        $metadata = new ClientMetadata([
            new AttestedMembers([
                'logo_uri' => 'https://cdn.example/logo.png',
            ]),
            new RegisteredMembers([
                'redirect_uris' => ['https://rp.example/cb'],
            ]),
            new SpecifiedDefaults(),
        ]);

        // When / Then
        static::assertSame([], Registrations::reader()->unshownPagesIn('drawn', $metadata));
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function itNamesTheMembersItDoesNotUnderstand(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'a_member_of_a_later_specification' => 'anything',
        ]);

        // When
        $unknown = Registrations::reader()->unknownIn($metadata);

        // Then
        static::assertSame(['a_member_of_a_later_specification'], $unknown);
    }

    /**
     * CIBA Core §4
     */
    #[Test]
    public function itReadsTheAlgorithmAClientSignsItsBackchannelRequestsWith(): void
    {
        // When
        $registration = Registrations::reader(grants: Grants::servedWithCiba())->read(
            'drawn',
            self::registered([
                'grant_types' => ['urn:openid:params:grant-type:ciba'],
                'backchannel_token_delivery_mode' => 'poll',
                'jwks' => self::JWKS,
                'backchannel_authentication_request_signing_alg' => 'ES256',
            ]),
            true,
        );

        // Then
        static::assertSame('ES256', $registration->backchannelAuthenticationRequestSigning?->name());
    }

    /**
     * CIBA Core §4
     */
    #[Test]
    public function aClientThatRegistersNoBackchannelSigningAlgorithmHasNone(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertNull($registration->backchannelAuthenticationRequestSigning);
    }

    /**
     * RFC 7591 §3.2.2
     *
     * @param array<string, mixed> $members
     * @param class-string<UnreadableClientMetadataException> $refusal
     */
    #[Test]
    #[DataProvider('provideRefusedRegistrations')]
    public function aRegistrationThatDoesNotHoldTogetherIsRefusedWithTheCodeOfTheSpecification(
        array $members,
        string $refusal,
        ?string $member,
        string $message,
    ): void {
        // Given
        $metadata = self::registered($members);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (UnreadableClientMetadataException $exception) {
            // Then
            static::assertInstanceOf($refusal, $exception);
            static::assertSame($member, $exception->member);
            static::assertStringContainsString($message, $exception->getMessage());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, class-string<UnreadableClientMetadataException>, string|null, string}>
     */
    public static function provideRefusedRegistrations(): iterable
    {
        yield 'a DPoP binding that is no boolean' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'dpop_bound_access_tokens' => 'true',
            ],
            InvalidClientMetadataException::class,
            'dpop_bound_access_tokens',
            'must be a boolean',
        ];
        yield 'a redirect URI of a private-use scheme without a period (RFC 8252 section 8.4)' => [
            [
                'redirect_uris' => ['myapp:/callback'],
                'token_endpoint_auth_method' => 'none',
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            '(RFC 8252 section 8.4, RFC 7595 section 3.8)',
        ];
        yield 'a redirect URI of a private-use scheme with an authority (RFC 8252 section 7.1)' => [
            [
                'redirect_uris' => ['com.example.app://callback'],
                'token_endpoint_auth_method' => 'none',
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            '(RFC 8252 section 7.1, RFC 3986 section 3.2)',
        ];
        yield 'a redirect URI of a private-use scheme with a fragment (RFC 6749 section 3.1.2)' => [
            [
                'redirect_uris' => ['com.example.app:/callback#x'],
                'token_endpoint_auth_method' => 'none',
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            'must not carry a fragment (RFC 6749 section 3.1.2)',
        ];
        yield 'a post-logout redirect URI of a private-use scheme without a period' => [
            [
                'redirect_uris' => [self::PRIVATE_USE],
                'post_logout_redirect_uris' => ['myapp:/signed-out'],
                'token_endpoint_auth_method' => 'none',
            ],
            InvalidRedirectUriException::class,
            'post_logout_redirect_uris',
            '(RFC 8252 section 8.4, RFC 7595 section 3.8)',
        ];
        yield 'an introspection algorithm the provider is not wired with' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'introspection_signed_response_alg' => 'HS256',
            ],
            InvalidClientMetadataException::class,
            'introspection_signed_response_alg',
            'The introspection_signed_response_alg option of the client "drawn" must be one of: RS256, PS256, ES256, EdDSA.',
        ];
        yield 'an introspection encryption without its algorithm' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'introspection_encrypted_response_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            'introspection_encrypted_response_alg',
            'registers introspection_encrypted_response_enc without introspection_encrypted_response_alg',
        ];
        yield 'an introspection response encrypted to a client that publishes no key' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
                'introspection_encrypted_response_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            null,
            'registers an encrypted response, which is addressed to a key of the client',
        ];
        yield 'an introspection response encrypted to a key reserved for signing' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
                'introspection_encrypted_response_enc' => 'A256GCM',
                'jwks' => [
                    'keys' => [[...ClientEncryption::privateKey()->toPublic()->all(), 'use' => 'sig']],
                ],
            ],
            InvalidClientMetadataException::class,
            'jwks',
            'holds no EC key that is not reserved for signing',
        ];
        yield 'an application type OIDC Registration section 2 does not define' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'application_type' => 'desktop',
            ],
            InvalidClientMetadataException::class,
            'application_type',
            'The application_type option of the client "drawn" must be one of: web, native.',
        ];
        yield 'a native application sent back over HTTPS' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'application_type' => 'native',
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            'The client "drawn" is a native application and registers "https://rp.example/cb": a native client is sent back to a URI of a private-use scheme, or in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).',
        ];
        yield 'no signature on the assertions of a method that signs none yet' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'token_endpoint_auth_signing_alg' => 'none',
            ],
            InvalidClientMetadataException::class,
            'token_endpoint_auth_signing_alg',
            'The token_endpoint_auth_signing_alg option of the client "drawn" must be one of: RS256, PS256, ES256, EdDSA, HS256.',
        ];
        yield 'an assertion algorithm the token endpoint does not announce' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'token_endpoint_auth_signing_alg' => 'ES512',
            ],
            InvalidClientMetadataException::class,
            'token_endpoint_auth_signing_alg',
            'The token_endpoint_auth_signing_alg option of the client "drawn" must be one of: RS256, PS256, ES256, EdDSA, HS256.',
        ];
        yield 'a key signing the assertions of a shared secret' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'token_endpoint_auth_method' => 'client_secret_jwt',
                'token_endpoint_auth_signing_alg' => 'ES256',
            ],
            InvalidClientMetadataException::class,
            'token_endpoint_auth_signing_alg',
            'The client "drawn" authenticates with client_secret_jwt, which verifies an assertion signed with HS256, and registers "ES256" as its token_endpoint_auth_signing_alg (OIDC Registration section 2).',
        ];
        yield 'a default max age that is no integer' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_max_age' => '3600',
            ],
            InvalidClientMetadataException::class,
            'default_max_age',
            'must be a number of seconds, an integer from 0 to 999999999999999999',
        ];
        yield 'a default max age with a fraction' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_max_age' => 3600.5,
            ],
            InvalidClientMetadataException::class,
            'default_max_age',
            'must be a number of seconds',
        ];
        yield 'a negative default max age' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_max_age' => -1,
            ],
            InvalidClientMetadataException::class,
            'default_max_age',
            'must be a number of seconds',
        ];
        yield 'a default max age longer than a max_age is read' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_max_age' => 1_000_000_000_000_000_000,
            ],
            InvalidClientMetadataException::class,
            'default_max_age',
            'must be a number of seconds',
        ];
        yield 'default acr values that are no list' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_acr_values' => 'phr',
            ],
            InvalidClientMetadataException::class,
            'default_acr_values',
            'must be a list of strings',
        ];
        yield 'an empty default acr value' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'default_acr_values' => ['phr', ''],
            ],
            InvalidClientMetadataException::class,
            'default_acr_values',
            'The default_acr_values option of the client "drawn" names no empty acr value (OIDC Registration section 2).',
        ];
        yield 'a require_auth_time that is no boolean' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'require_auth_time' => 'true',
            ],
            InvalidClientMetadataException::class,
            'require_auth_time',
            'must be a boolean',
        ];
        yield 'a content encryption of its request objects without a key encryption (OIDC Registration §2)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_alg',
            'registers request_object_encryption_enc without request_object_encryption_alg',
        ];
        yield 'a key encryption of its request objects without a content encryption the provider serves by default (OIDC Registration §2)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => 'RSA-OAEP-256',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_enc',
            'registers request_object_encryption_alg without request_object_encryption_enc',
        ];
        yield 'a key encryption of its request objects the provider is not wired with' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => 'RSA1_5',
                'request_object_encryption_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_alg',
            'The request_object_encryption_alg option of the client "drawn" must be one of: ECDH-ES+A256KW, RSA-OAEP-256.',
        ];
        yield 'a key encryption of its request objects derived from a secret, which the provider does not open' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => 'dir',
                'request_object_encryption_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_alg',
            'The request_object_encryption_alg option of the client "drawn" must be one of: ECDH-ES+A256KW, RSA-OAEP-256.',
        ];
        yield 'a content encryption of its request objects the provider is not wired with' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => 'ECDH-ES+A256KW',
                'request_object_encryption_enc' => 'A128CBC-HS256',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_enc',
            'The request_object_encryption_enc option of the client "drawn" must be one of: A256GCM.',
        ];
        yield 'a key encryption of its request objects that is no string' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'request_object_encryption_alg' => ['ECDH-ES+A256KW'],
                'request_object_encryption_enc' => 'A256GCM',
            ],
            InvalidClientMetadataException::class,
            'request_object_encryption_alg',
            'must be a string',
        ];
        yield 'a backchannel request signed with none (CIBA Core §4)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks' => self::JWKS,
                'backchannel_authentication_request_signing_alg' => 'none',
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'The backchannel_authentication_request_signing_alg option of the client "drawn" must be one of: ',
        ];
        yield 'a backchannel request signed with an algorithm the provider does not announce (CIBA Core §4)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks' => self::JWKS,
                'backchannel_authentication_request_signing_alg' => 'HS256',
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'The backchannel_authentication_request_signing_alg option of the client "drawn" must be one of: ',
        ];
        yield 'a backchannel signing algorithm that is no string' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks' => self::JWKS,
                'backchannel_authentication_request_signing_alg' => ['ES256'],
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'must be a string',
        ];
        yield 'a backchannel signing algorithm and no backchannel delivery mode (CIBA Core §4)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks' => self::JWKS,
                'backchannel_authentication_request_signing_alg' => 'ES256',
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'and no backchannel token delivery mode',
        ];
        yield 'a backchannel signing algorithm and no key to verify it with (CIBA Core §4)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'backchannel_token_delivery_mode' => 'poll',
                'backchannel_authentication_request_signing_alg' => 'ES256',
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'therefore publishes its keys',
        ];
        yield 'a backchannel signing algorithm its request_object_signing_alg does not read (CIBA Core §7.1.1)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'backchannel_token_delivery_mode' => 'poll',
                'jwks' => self::JWKS,
                'request_object_signing_alg' => 'RS256',
                'backchannel_authentication_request_signing_alg' => 'ES256',
            ],
            InvalidClientMetadataException::class,
            'backchannel_authentication_request_signing_alg',
            'which its request_object_signing_alg does not accept',
        ];
        yield 'a support of user_code that is no boolean (CIBA Core §4)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'backchannel_user_code_parameter' => 'true',
            ],
            InvalidClientMetadataException::class,
            'backchannel_user_code_parameter',
            'must be a boolean',
        ];
        yield 'a name in a language that is no plain text' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name#fr' => "Fact\u{202E}ures",
            ],
            InvalidClientMetadataException::class,
            'client_name#fr',
            'must be plain text of at most 100 characters',
        ];
        yield 'an empty name in a language' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name#fr' => '',
            ],
            InvalidClientMetadataException::class,
            'client_name#fr',
            'The client_name#fr option of the client "drawn" is a name, and no name is empty.',
        ];
        yield 'a page in a language that is no URI' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'logo_uri#fr' => 'logo.png',
            ],
            InvalidClientMetadataException::class,
            'logo_uri#fr',
            'is not an absolute URI',
        ];
        yield 'a language named twice' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name#fr' => 'Factures',
                'client_name#FR' => 'Des factures',
            ],
            InvalidClientMetadataException::class,
            'client_name#FR',
            'registers its client_name in the language "fr" twice',
        ];
        yield 'a redirect URI with a fragment (oidcc-registration-regfrag)' => [
            [
                'redirect_uris' => ['https://rp.example/cb#part'],
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            'must not carry a fragment',
        ];
        yield 'a logo served in plain HTTP' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'logo_uri' => 'http://rp.example/logo.png',
            ],
            InvalidClientMetadataException::class,
            'logo_uri',
            'must use HTTPS',
        ];
        yield 'a policy served in plain HTTP' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'policy_uri' => 'http://rp.example/privacy',
            ],
            InvalidClientMetadataException::class,
            'policy_uri',
            'must use HTTPS',
        ];
        yield 'terms served in plain HTTP' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'tos_uri' => 'http://rp.example/terms',
            ],
            InvalidClientMetadataException::class,
            'tos_uri',
            'must use HTTPS',
        ];
        yield 'a home page served in plain HTTP' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_uri' => 'http://rp.example/',
            ],
            InvalidClientMetadataException::class,
            'client_uri',
            'must use HTTPS',
        ];
        yield 'keys published inline and behind a URL' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'jwks' => self::JWKS,
                'jwks_uri' => 'https://rp.example/jwks.json',
            ],
            InvalidClientMetadataException::class,
            null,
            'either inline in "jwks" or behind a "jwks_uri", never both',
        ];
        yield 'an RSA key of 1024 bits (RFC 7518 section 3.3)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'token_endpoint_auth_method' => 'private_key_jwt',
                'jwks' => [
                    'keys' => [[
                        'kty' => 'RSA',
                        'kid' => 'weak',
                        'n' => RsaModuli::ofBits(1024),
                        'e' => 'AQAB',
                    ]],
                ],
            ],
            InvalidClientMetadataException::class,
            'jwks',
            'carries a modulus "n" of 2048 bits at least',
        ];
        yield 'a response type this provider does not answer with' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'response_types' => ['id_token token'],
            ],
            InvalidClientMetadataException::class,
            'response_types',
            'response_types option of the client "drawn" must be one of: code',
        ];
        yield 'a scope that is no scope token' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'scope' => 'openid "quoted"',
            ],
            InvalidClientMetadataException::class,
            'scope',
            'is not a scope token',
        ];
        yield 'a kind of subject this provider assigns none' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'subject_type' => 'pairwise',
            ],
            InvalidClientMetadataException::class,
            'subject_type',
            'subject_type option of the client "drawn" must be one of: public',
        ];
        yield 'a redirection URI that carries a fragment (oidcc-redirect-uri-regfrag)' => [
            [
                'redirect_uris' => ['https://rp.example/cb#frag'],
            ],
            InvalidRedirectUriException::class,
            'redirect_uris',
            'must not carry a fragment',
        ];
        yield 'a login begun by a third party over plain HTTP (oidcc-3rd_party-init-login-nohttps)' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'initiate_login_uri' => 'http://rp.example/start',
            ],
            InvalidClientMetadataException::class,
            'initiate_login_uri',
            'must use HTTPS, on a loopback host as anywhere else',
        ];
        yield 'a login begun by a third party over plain HTTP on a loopback host' => [
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'initiate_login_uri' => 'http://localhost:8443/test/a/beffroi/initiate-login',
            ],
            InvalidClientMetadataException::class,
            'initiate_login_uri',
            'must use HTTPS, on a loopback host as anywhere else',
        ];
    }

    /**
     * OIDC Registration §2
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideRefusedRegistrationsOfAKey')]
    public function aRegistrationOfAKeyThatDoesNotHoldTogetherIsRefused(array $members, string $member, string $message): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'private_key_jwt',
            ...$members,
        ]);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata);
            static::fail('The registration was read.');
        } catch (InvalidClientMetadataException $exception) {
            // Then
            static::assertSame($member, $exception->member);
            static::assertSame($message, $exception->getMessage());
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function provideRefusedRegistrationsOfAKey(): iterable
    {
        yield 'no signature on the assertions of a key' => [
            [
                'jwks' => self::JWKS,
                'token_endpoint_auth_signing_alg' => 'none',
            ],
            'token_endpoint_auth_signing_alg',
            'The token_endpoint_auth_signing_alg option of the client "drawn" must be one of: RS256, PS256, ES256, EdDSA, HS256.',
        ];
        yield 'a shared secret signing the assertions of a key' => [
            [
                'jwks' => self::JWKS,
                'token_endpoint_auth_signing_alg' => 'HS256',
            ],
            'token_endpoint_auth_signing_alg',
            'The client "drawn" authenticates with private_key_jwt, which verifies an assertion signed with RS256, PS256, ES256, EdDSA, and registers "HS256" as its token_endpoint_auth_signing_alg (OIDC Registration section 2).',
        ];
        yield 'RSA keys alone for assertions under ES256' => [
            [
                'jwks' => [
                    'keys' => [[
                        'kty' => 'RSA',
                        'kid' => 'rsa',
                        'n' => RsaModuli::ofBits(2048),
                        'e' => 'AQAB',
                    ]],
                ],
                'token_endpoint_auth_signing_alg' => 'ES256',
            ],
            'jwks',
            'The client "drawn" signs its assertions under "ES256" and publishes no key that verifies one: its "jwks" holds no EC key that is not reserved for encryption or for another algorithm (OIDC Registration section 2).',
        ];
    }

    /**
     * OIDC Core §8
     */
    #[Test]
    public function aKindOfSubjectTheProviderAssignsIsRegistered(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
        ]);

        // When
        $registration = Registrations::reader(subjects: Subjects::bothKinds())->read('drawn', $metadata);

        // Then
        static::assertSame('pairwise', $registration->subjectType);
    }

    /**
     * OIDC Core §8.1
     */
    #[Test]
    public function aClientOfAKindThatNeedsASectorAndNamesNoneIsRefused(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://one.example/cb', 'https://other.example/cb'],
            'token_endpoint_auth_method' => 'none',
            'subject_type' => 'pairwise',
        ]);

        // When
        try {
            Registrations::reader(subjects: Subjects::bothKinds())->read('drawn', $metadata);
            static::fail('The registration was read.');
        } catch (InvalidClientMetadataException $exception) {
            // Then
            static::assertSame('sector_identifier_uri', $exception->member);
            static::assertStringContainsString('registers redirection and login URIs on one.example and other.example', $exception->getMessage());
        }
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientThatRegistersNoKindNamesNone(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'none',
        ]);

        // When
        $registration = Registrations::reader(subjects: Subjects::bothKinds())->read('drawn', $metadata);

        // Then
        static::assertNull($registration->subjectType);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aResponseTypeNoGrantOfTheRegistrationAnswersWithIsRefused(): void
    {
        // Given
        $metadata = self::registered([
            'grant_types' => ['client_credentials'],
            'response_types' => ['code'],
        ]);

        // When
        try {
            Registrations::reader(grants: Grants::servedWithClientCredentials())->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (UnreadableClientMetadataException $exception) {
            // Then
            static::assertSame('response_types', $exception->member);
            static::assertStringContainsString('registers the response type "code" and no grant that would answer with one', $exception->getMessage());
        }
    }

    #[Test]
    public function aRefusalSaysWhichSourceCarriedTheValue(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'logo_uri' => 'http://rp.example/logo.png',
        ]);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (UnreadableClientMetadataException $exception) {
            // Then
            static::assertSame('the registration the client sent', $exception->source);
        }
    }

    #[Test]
    public function aGrantNothingServesIsRefusedInARegistrationAsInADeclaration(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'grant_types' => ['client_credentials'],
        ]);

        // Then
        $this->expectException(UnreadableClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('must be one of: authorization_code, refresh_token');

        // When
        Registrations::reader()->read('drawn', $metadata);
    }

    /**
     * RFC 7591 §2, §3.2.1
     */
    #[Test]
    public function aMethodThatProvesASecretNeedsTheProviderToHoldOne(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);

        // Then
        $this->expectException(UnreadableClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('therefore needs a secret');

        // When
        Registrations::reader()->read('drawn', $metadata);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideNamesThatAreNotPlainText')]
    public function aNameThatIsNotPlainTextIsRefused(string $name): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('must be plain text of at most 100 characters');

        // When
        self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => $name,
        ]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNamesThatAreNotPlainText(): iterable
    {
        yield 'a line feed' => ["Acme\n\nYour account is locked, call +33 1 23 45 67 89"];
        yield 'a right-to-left override' => ["Acme \u{202E}gnp.exe"];
        yield 'a zero-width space' => ["Ac\u{200B}me"];
        yield 'a line separator' => ["Acme\u{2028}Your account is locked"];
        yield 'a hundred and one characters' => [str_repeat('é', ClientMetadataReader::MAX_NAME_LENGTH + 1)];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aNameOfAHundredCharactersIsRead(): void
    {
        // Given
        $name = 'Ministère de l’Intérieur ' . str_repeat('é', ClientMetadataReader::MAX_NAME_LENGTH - 25);

        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => $name,
        ]);

        // Then
        static::assertSame($name, $registration->presentation->name);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aRegisteredListOfMoreThanAHundredValuesIsRefused(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The redirect_uris option of the client "drawn" lists 100 values at most.');

        // When
        self::read([
            'redirect_uris' => self::uris(ClientMetadataReader::MOST_VALUES + 1),
        ]);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    #[DataProvider('provideLists')]
    public function aDeclaredListOfMoreThanAHundredValuesIsRefused(string $member): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs(sprintf('The %s option of the client "drawn" lists 100 values at most.', $member));

        // When
        Registrations::reader()->read(
            'drawn',
            self::declared([
                'redirect_uris' => ['https://rp.example/cb'],
                $member => self::uris(ClientMetadataReader::MOST_VALUES + 1),
            ]),
            true,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideLists(): iterable
    {
        yield 'redirect_uris' => ['redirect_uris'];
        yield 'post_logout_redirect_uris' => ['post_logout_redirect_uris'];
        yield 'request_uris' => ['request_uris'];
        yield 'contacts' => ['contacts'];
        yield 'grant_types' => ['grant_types'];
        yield 'response_types' => ['response_types'];
        yield 'resources' => ['resources'];
        yield 'authorization_details_types' => ['authorization_details_types'];
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aListOfAHundredValuesIsRead(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => self::uris(ClientMetadataReader::MOST_VALUES),
        ]);

        // Then
        static::assertCount(ClientMetadataReader::MOST_VALUES, $registration->redirectUris);
    }

    /**
     * RFC 7591 §2, RFC 6749 §3.3
     */
    #[Test]
    public function aScopeOfMoreThanAHundredScopesIsRefused(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('names 100 scopes at most');

        // When
        self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'scope' => implode(' ', array_map(static fn (int $index): string => 'scope.' . $index, range(1, 101))),
        ]);
    }

    #[Test]
    public function aRegistrationWhoseSecretTheProviderHoldsIsRead(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'token_endpoint_auth_method' => 'client_secret_basic',
        ]);

        // Then
        static::assertTrue($registration->registersASecret);
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageTheClientRegistersOnTheHostOfItsRedirectionIsShown(string $member): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => 'https://rp.example/' . $member,
        ]);

        // Then
        static::assertSame('https://rp.example/' . $member, (string) self::pageOf($registration, $member));
    }

    /**
     * RFC 8252 §7.1, RP-Initiated Logout §2
     */
    #[Test]
    public function aClientRegistersTheUrisOfAPrivateUseSchemeItIsSentBackTo(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => [self::PRIVATE_USE],
            'post_logout_redirect_uris' => ['com.example.app:/oauth2redirect/signed-out'],
        ]);

        // Then
        static::assertSame([self::PRIVATE_USE], array_map(static fn (RedirectUri $uri): string => $uri->value, $registration->redirectUris));
        static::assertSame(
            ['com.example.app:/oauth2redirect/signed-out'],
            array_map(static fn (RedirectUri $uri): string => $uri->value, $registration->postLogoutRedirectUris),
        );
    }

    /**
     * RFC 7591 §5, RFC 8252 §7.1
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageAClientSentBackToAPrivateUseSchemeAloneRegistersIsReadAsNone(string $member): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => [self::PRIVATE_USE],
            $member => 'https://app.example.com/' . $member,
        ]);

        // Then
        static::assertNull(self::pageOf($registration, $member));
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageTheClientRegistersOnAnotherHostIsReadAsNone(string $member): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => 'https://cdn.rp.example/' . $member,
        ]);

        // Then
        static::assertNull(self::pageOf($registration, $member));
    }

    /**
     * RFC 7591 §5
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageADeploymentDeclaresOnAnotherHostIsShown(string $member): void
    {
        // When
        $registration = Registrations::reader()->read(
            'declared',
            new ClientMetadata([
                new DeclaredMembers([
                    'redirect_uris' => ['https://rp.example/cb'],
                    $member => 'https://cdn.rp.example/' . $member,
                ]),
                new DeploymentDefaults(),
            ]),
            true,
        );

        // Then
        static::assertSame('https://cdn.rp.example/' . $member, (string) self::pageOf($registration, $member));
    }

    /**
     * RFC 7591 §2.3, §5
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageAnAuthorityAttestsOnAnotherHostIsShown(string $member): void
    {
        // When
        $registration = Registrations::reader()->read(
            'attested',
            new ClientMetadata([
                new AttestedMembers([
                    $member => 'https://cdn.rp.example/' . $member,
                ]),
                new RegisteredMembers([
                    'redirect_uris' => ['https://rp.example/cb'],
                ]),
                new SpecifiedDefaults(),
            ]),
            true,
        );

        // Then
        static::assertSame('https://cdn.rp.example/' . $member, (string) self::pageOf($registration, $member));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function providePages(): iterable
    {
        yield 'its logo' => ['logo_uri'];
        yield 'its home page' => ['client_uri'];
        yield 'its policy' => ['policy_uri'];
        yield 'its terms' => ['tos_uri'];
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    public function aNameTheClientRegistersInALanguageIsItsNameInThatLanguage(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name' => 'Invoices',
            'client_name#fr' => 'Factures',
        ]);

        // Then
        static::assertSame('Factures', $registration->presentation->in('fr')->name);
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageTheClientRegistersInALanguageIsItsPageInThatLanguage(string $member): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            $member . '#fr' => 'https://rp.example/fr/' . $member,
        ]);

        // Then
        static::assertSame('https://rp.example/fr/' . $member, (string) self::pageOf($registration, $member, 'fr'));
    }

    /**
     * RFC 7591 §2.2, §5
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageTheClientRegistersInALanguageOnAnotherHostLeavesTheOneWithoutATag(string $member): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => 'https://rp.example/' . $member,
            $member . '#fr' => 'https://cdn.rp.example/fr/' . $member,
        ]);

        // Then
        static::assertSame('https://rp.example/' . $member, (string) self::pageOf($registration, $member, 'fr'));
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    #[DataProvider('provideMembersInALanguageUnderstood')]
    public function aMemberInALanguageIsUnderstoodForAHumanReadableMember(string $member): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => 'https://rp.example/page',
        ]);

        // When / Then
        static::assertSame([], Registrations::reader()->unknownIn($metadata));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideMembersInALanguageUnderstood(): iterable
    {
        yield 'its name' => ['client_name#fr'];
        yield 'its home page' => ['client_uri#fr-CA'];
        yield 'its logo' => ['logo_uri#ja-Jpan-JP'];
        yield 'its policy' => ['policy_uri#es-419'];
        yield 'its terms' => ['tos_uri#DE'];
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    #[DataProvider('provideMembersInALanguageNotUnderstood')]
    public function aMemberInALanguageIsNotUnderstoodForAnyOtherMemberOrAnyOtherTag(string $member): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => 'anything',
        ]);

        // When / Then
        static::assertSame([$member], Registrations::reader()->unknownIn($metadata));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideMembersInALanguageNotUnderstood(): iterable
    {
        yield 'a member that is not read by a person' => ['scope#fr'];
        yield 'a member nobody reads' => ['a_member_of_a_later_specification#fr'];
        yield 'a tag written as Symfony writes a locale' => ['client_name#fr_CA'];
        yield 'no tag' => ['client_name#'];
        yield 'two tags' => ['client_name#fr#CA'];
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, Decision 0009
     */
    #[Test]
    public function aNameTheClientSendsInALanguageGivesWayToTheNameAnAuthoritySigned(): void
    {
        // When
        $registration = self::attested(
            [
                'client_name' => 'Acme Budget',
            ],
            [
                'client_name#fr' => 'Budget de confiance',
            ],
        );

        // Then
        static::assertSame('Acme Budget', $registration->presentation->in('fr')->name);
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, Decision 0009
     */
    #[Test]
    #[DataProvider('providePages')]
    public function aPageTheClientSendsInALanguageGivesWayToThePageAnAuthoritySigned(string $member): void
    {
        // When
        $registration = self::attested(
            [
                $member => 'https://cdn.rp.example/' . $member,
            ],
            [
                $member . '#fr' => 'https://rp.example/fr/' . $member,
            ],
        );

        // Then
        static::assertSame('https://cdn.rp.example/' . $member, (string) self::pageOf($registration, $member, 'fr'));
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, Decision 0009
     */
    #[Test]
    public function aNameTheClientSendsGivesWayToTheNameAnAuthoritySignedInALanguage(): void
    {
        // When
        $registration = self::attested(
            [
                'client_name#fr' => 'Budget de confiance',
            ],
            [
                'client_name' => 'A name the client chose',
            ],
        );

        // Then
        static::assertSame('attested', $registration->presentation->name);
    }

    /**
     * RFC 7591 §2, §2.2, §3.2.1, Decision 0009
     */
    #[Test]
    public function aTagTheClientSendsInAnotherCaseThanASignedOneGivesWayRatherThanBeingRefused(): void
    {
        // When
        $registration = self::attested(
            [
                'client_name#fr' => 'Budget de confiance',
            ],
            [
                'client_name#FR' => 'Un autre budget',
            ],
        );

        // Then
        static::assertSame('Budget de confiance', $registration->presentation->in('fr')->name);
    }

    /**
     * RFC 7591 §2, §3.2.1, Decision 0009
     */
    #[Test]
    public function itNamesTheVariantsTheClientSentOfAMemberAnAuthoritySigned(): void
    {
        // Given
        $metadata = new ClientMetadata([
            new AttestedMembers([
                'client_name' => 'Acme Budget',
            ]),
            new RegisteredMembers([
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name' => 'A name the client chose',
                'client_name#de' => 'Acme Haushalt',
                'logo_uri#de' => 'https://rp.example/de/logo.png',
            ]),
        ]);

        // When / Then
        static::assertSame(['client_name#de'], Registrations::reader()->overriddenIn($metadata));
    }

    /**
     * RFC 7591 §2.2, §2.3
     */
    #[Test]
    public function aClientReadBackKeepsTheNameItsStatementSignedInEveryLanguage(): void
    {
        // Given
        $record = new ClientRecord(
            Uuid::v7(),
            Fixtures::tenant(),
            'attested',
            [
                'redirect_uris' => ['https://rp.example/cb'],
                'client_name' => 'Acme Budget',
                'client_name#fr' => 'Budget de confiance',
            ],
            [],
            null,
            DrawnSecret::digestOf('a-registration-access-token'),
            Fixtures::now(),
            attested: [
                'client_name' => 'Acme Budget',
            ],
        );

        // When
        $registration = Registrations::reader()->read('attested', $record->asRegistered(), true);

        // Then
        static::assertSame('Acme Budget', $registration->presentation->in('fr')->name);
    }

    /**
     * RFC 7591 §2.2, decision 0061
     */
    #[Test]
    public function theLanguagesOfAMemberAreCountedBeforeAnyIsRead(): void
    {
        // Given
        $members = [
            'redirect_uris' => ['https://rp.example/cb'],
            'client_name#x-0' => "Not\u{202E}plain",
        ];
        foreach (range(1, ClientMetadataReader::MOST_VALUES) as $language) {
            $members['client_name#x-' . $language] = 'A name';
        }

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "drawn" registers its client_name in 100 languages at most.');

        // When
        self::read($members);
    }

    /**
     * RFC 7591 §2.2, decision 0061
     */
    #[Test]
    public function aNameInAsManyLanguagesAsAListHoldsIsRead(): void
    {
        // Given
        $members = [
            'redirect_uris' => ['https://rp.example/cb'],
        ];
        foreach (range(1, ClientMetadataReader::MOST_VALUES) as $language) {
            $members['client_name#x-' . $language] = 'A name ' . $language;
        }

        // When
        $registration = self::read($members);

        // Then
        static::assertCount(ClientMetadataReader::MOST_VALUES, $registration->presentation->names->tagged);
    }

    /**
     * RFC 7591 §2.2, decision 0061
     */
    #[Test]
    public function aNameInMoreLanguagesThanAListHoldsIsRefused(): void
    {
        // Given
        $members = [
            'redirect_uris' => ['https://rp.example/cb'],
        ];
        foreach (range(1, ClientMetadataReader::MOST_VALUES + 1) as $language) {
            $members['client_name#x-' . $language] = 'A name';
        }

        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "drawn" registers its client_name in 100 languages at most.');

        // When
        self::read($members);
    }

    private static function pageOf(ClientRegistration $registration, string $member, ?string $locale = null): ?ClientUri
    {
        $presentation = $locale === null ? $registration->presentation : $registration->presentation->in($locale);

        return match ($member) {
            'logo_uri' => $presentation->logoUri,
            'client_uri' => $presentation->uri,
            'policy_uri' => $presentation->policyUri,
            default => $presentation->tosUri,
        };
    }

    /**
     * RFC 7591 §2, §3.2.1
     *
     * @param array<string, mixed> $members
     */
    private static function read(array $members): ClientRegistration
    {
        return Registrations::reader()->read('drawn', self::registered($members), true);
    }

    /**
     * @return list<string>
     */
    private static function uris(int $count): array
    {
        return array_map(static fn (int $index): string => 'https://rp.example/cb/' . $index, range(1, $count));
    }

    /**
     * @param array<string, mixed> $signed
     * @param array<string, mixed> $sent
     */
    private static function attested(array $signed, array $sent): ClientRegistration
    {
        return Registrations::reader()->read(
            'attested',
            new ClientMetadata([
                new AttestedMembers($signed),
                new RegisteredMembers([
                    'redirect_uris' => ['https://rp.example/cb'],
                    ...$sent,
                ]),
                new SpecifiedDefaults(),
            ]),
            true,
        );
    }

    /**
     * @param array<string, mixed> $members
     */
    private static function registered(array $members): ClientMetadata
    {
        return Registrations::registered($members);
    }

    /**
     * @param array<string, mixed> $members
     */
    private static function declared(array $members): ClientMetadata
    {
        return Registrations::declared($members);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    #[DataProvider('provideSoftwareThatIsNotPlainText')]
    public function aSoftwareMemberThatIsNotPlainTextIsRefused(string $member, string $value): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains(sprintf('The %s option of the client', $member));

        // When
        self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            $member => $value,
        ]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideSoftwareThatIsNotPlainText(): iterable
    {
        foreach (['software_id', 'software_version'] as $member) {
            foreach (TextsThatAreNotPlain::around('4.2') as $case => [$value]) {
                yield $member . ', ' . $case => [$member, $value];
            }
            yield $member . ', longer than a line may be' => [$member, str_repeat('a', 256)];
        }
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    #[DataProvider('provideContactsThatAreNotPlainText')]
    public function aContactThatIsNotPlainTextIsRefused(string $contact): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIsOrContains('must list plain texts of at most 255 characters');

        // When
        self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'contacts' => ['support@rp.example', $contact],
        ]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideContactsThatAreNotPlainText(): iterable
    {
        yield from TextsThatAreNotPlain::around('ops@rp.example');
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function theSoftwareOfAClientIsReadAsItWrote(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'software_id' => '4NRB1-0XZABZI9E6-5SM3R',
            'software_version' => '2.1 (build 2026-11-23)',
        ]);

        // Then
        static::assertSame('4NRB1-0XZABZI9E6-5SM3R', $registration->softwareId);
        static::assertSame('2.1 (build 2026-11-23)', $registration->softwareVersion);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideDefaultMaxAges')]
    public function theDefaultMaxAgeOfAClientIsReadAsItWrote(int $seconds): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'default_max_age' => $seconds,
        ]);

        // Then
        static::assertSame($seconds, $registration->defaultMaxAge);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function provideDefaultMaxAges(): iterable
    {
        yield 'none at all' => [0];
        yield 'an hour' => [3600];
        yield 'the longest a max_age is read' => [999_999_999_999_999_999];
    }

    /**
     * OIDC Registration §2, RFC 7591 §3.2.2
     */
    #[Test]
    public function aRefusedDefaultMaxAgeNamesWhereItWasRead(): void
    {
        // Given
        $metadata = self::registered([
            'redirect_uris' => ['https://rp.example/cb'],
            'default_max_age' => -1,
        ]);

        // When
        try {
            Registrations::reader()->read('drawn', $metadata, true);
            static::fail('The registration was read.');
        } catch (UnreadableClientMetadataException $exception) {
            // Then
            static::assertSame('default_max_age', $exception->member);
            static::assertSame('the registration the client sent', $exception->source);
        }
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientThatRegistersNoDefaultMaxAgeHasNone(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
        ]);

        // Then
        static::assertNull($registration->defaultMaxAge);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function theDefaultAcrValuesOfAClientAreReadInItsOrder(): void
    {
        // When
        $registration = self::read([
            'redirect_uris' => ['https://rp.example/cb'],
            'default_acr_values' => ['phr', '1', 'phr'],
        ]);

        // Then
        static::assertSame(['phr', '1'], $registration->defaultAcrValues);
    }
}
