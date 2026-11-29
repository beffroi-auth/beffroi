<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit;

use DateTimeImmutable;
use App\Configuration\ClientRegistrationSection;
use Beffroi\Oidc\Domain\Client\Registration\ClientRegistrationPolicy;
use function sprintf;
use App\Configuration\TokensSection;
use App\DependencyInjection\BeffroiExtension;
use App\Tenant\TenantFactory;
use Beffroi\Core\Tests\Fixture\Predicates;
use Beffroi\Core\Domain\Session\AuthenticationContextPolicy;
use App\Key\KeyAge;
use Beffroi\Oidc\Application\Discovery\JwksHandler;
use Beffroi\Oidc\Application\Token\GrantNames;
use Beffroi\Oidc\Bridge\Configuration\ClientDefinition;
use Beffroi\Oidc\Domain\Client\Metadata\DeploymentDefaults;
use Beffroi\Oidc\Tests\Fixture\Registrations;
use Beffroi\Oidc\Tests\Fixture\ClientAssertions;
use Beffroi\Oidc\Tests\Fixture\ClientEncryption;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Domain\Client\ClientRegistration;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use Closure;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function preg_match;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Config\Definition\ArrayNode;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\NodeInterface;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Config\Definition\PrototypedArrayNode;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Architecture §5.1
 */
final class BeffroiExtensionConfigurationTest extends TestCase
{
    private const array MINIMAL = [
        'tenant' => [
            'issuer' => 'https://op.test',
        ],
        'keys' => [
            'kms' => 'op',
            'key_id' => 'signing',
        ],
    ];

    /**
     * Architecture §9
     */
    #[Test]
    public function theDefaultsAreThoseOfTheArchitecture(): void
    {
        // When
        $config = self::process(self::MINIMAL);

        // Then
        static::assertSame(
            [
                'issuer' => 'https://op.test',
                'slug' => 'default',
                'name' => null,
                'look' => [
                    'logo_uri' => null,
                    'primary_color' => null,
                    'primary_content_color' => null,
                ],
                'self_served_claims' => [],
                'authentication_classes' => [],
                'scopes' => [],
                // nobody administers a tenant whose deployment did not say who does, and nothing is reserved (decision 0038)
                'administrators' => [],
                'administration_resource' => null,
                'passkey_attestation' => 'none',
                'passkey_attestation_roots' => [],
                'passkey_attestation_own_roots' => [],
                'passkey_compromised_models' => [],
            ],
            $config['tenant'],
        );
        static::assertSame(
            [
                'kms' => 'op',
                'key_id' => 'signing',
                'data_key_secrets' => ['%kernel.secret%'],
                'storage' => '%kernel.project_dir%/var/keys',
                'jwks_max_age' => JwksHandler::DEFAULT_MAX_AGE,
                'staging_delay' => null,
                'age' => KeyAge::DEFAULT_SECONDS,
            ],
            $config['keys'],
        );
        static::assertSame(
            [
                'metadata_storage' => '%kernel.project_dir%/var/webauthn',
            ],
            $config['webauthn'],
        );
        static::assertSame(
            [
                'authorization_code_ttl' => 60,
                'access_token_ttl' => 600,
                'id_token_ttl' => 600,
                'request_uri_ttl' => 60,
                'device_code_ttl' => 600,
                'device_code_interval' => 5,
                'backchannel_authentication_ttl' => 300,
                'backchannel_authentication_max_requested_expiry' => 1800,
                'backchannel_authentication_interval' => 5,
                'refresh_token_ttl' => 2592000,
                'refresh_token_absolute_ttl' => 7776000,
            ],
            $config['tokens'],
        );
        static::assertSame(
            [
                'mode' => null,
                'keep_a_client_unused_for' => ClientRegistrationSection::DEFAULT_KEEP_A_CLIENT_UNUSED_FOR,
                'keep_a_client_never_used_for' => ClientRegistrationSection::DEFAULT_KEEP_A_CLIENT_NEVER_USED_FOR,
                'sector_identifier_timeout' => ClientRegistrationSection::DEFAULT_SECTOR_IDENTIFIER_TIMEOUT,
                'sector_identifier_max_size' => ClientRegistrationSection::DEFAULT_SECTOR_IDENTIFIER_MAX_SIZE,
                'statement_issuers' => [],
                'statement_max_lifetime' => ClientRegistrationSection::DEFAULT_STATEMENT_MAX_LIFETIME,
                'statement_leeway' => ClientRegistrationSection::DEFAULT_STATEMENT_LEEWAY,
                'default_scope' => null,
                'exempt_confidential_clients_from_pkce' => false,
            ],
            $config['client_registration'],
        );
        static::assertSame([], $config['clients']);
    }

    /**
     * Decision 0010
     */
    #[Test]
    public function aTenantThatNamesNoClassSpeaksTheDefaultPolicyOfTheCore(): void
    {
        // Given
        $factory = new TenantFactory('https://op.test', 'default', null, new MockClock('2026-09-20T12:00:00+00:00'), Predicates::wired());

        // When / Then
        static::assertTrue(AuthenticationContextPolicy::default()->equals($factory->authenticationContextPolicy()));
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function theDefaultRetentionOfAClientIsTheOneOfThePolicy(): void
    {
        // Given
        $policy = new ClientRegistrationPolicy('a-mode');
        $now = new DateTimeImmutable('2026-09-20T12:00:00+00:00');

        // When
        $retention = $policy->retentionAt($now);

        // Then
        static::assertEquals($now->modify(sprintf('-%d seconds', ClientRegistrationSection::DEFAULT_KEEP_A_CLIENT_UNUSED_FOR)), $retention->usedSince);
        static::assertEquals(
            $now->modify(sprintf('-%d seconds', ClientRegistrationSection::DEFAULT_KEEP_A_CLIENT_NEVER_USED_FOR)),
            $retention->registeredSince,
        );
    }

    /**
     * Decision 0010
     */
    #[Test]
    public function theAuthenticationClassesAreReadInOrderOnThePredicatesOfTheProvider(): void
    {
        // When
        $config = self::process([
            'tenant' => self::MINIMAL['tenant']
                + [
                    'authentication_classes' => [
                        'urn:okta:loa:2fa:any' => 'two_factors',
                        '2' => 'two_factors',
                        '1' => 'single_factor',
                    ],
                ],
        ] + self::MINIMAL);

        // Then
        static::assertIsArray($config['tenant']);
        static::assertSame(
            [
                'urn:okta:loa:2fa:any' => 'two_factors',
                2 => 'two_factors',
                1 => 'single_factor',
            ],
            $config['tenant']['authentication_classes'],
        );
    }

    #[Test]
    public function aClientDeclaredWithNothingGetsTheDefaultsOfTheModule(): void
    {
        // Given
        $fromModule = ClientDefinition::fromArray(
            'oidc-demo',
            [
                'redirect_uris' => ['https://demo.test/login/check'],
                'token_endpoint_auth_method' => 'none',
            ],
            Registrations::reader(),
        );

        // When
        $config = self::process(
            self::MINIMAL
            + [
                'clients' => [
                    'oidc-demo' => [
                        'redirect_uris' => ['https://demo.test/login/check'],
                        'token_endpoint_auth_method' => 'none',
                    ],
                ],
            ],
        );

        // Then
        static::assertIsArray($config['clients']);
        static::assertSame(['oidc-demo'], array_keys($config['clients']));
        static::assertIsArray($config['clients']['oidc-demo']);
        $fromTree = ClientDefinition::fromArray(
            'oidc-demo',
            self::stringKeyed($config['clients']['oidc-demo']),
            Registrations::reader(),
        );
        static::assertEquals($fromModule, $fromTree);
        static::assertNull($fromTree->registration->defaultMaxAge);
        static::assertSame(DeploymentDefaults::GRANT_TYPES, GrantNames::of($fromTree->registration->grantTypes));
        static::assertSame(['openid', 'profile', 'email'], $fromTree->registration->allowedScopes->values());
    }

    /**
     * RFC 7591 §2, OIDC Registration §2, RFC 9701 §6, CIBA Core §4
     *
     * @param array<string, mixed> $members
     * @param Closure(ClientRegistration, array<string, mixed>): mixed $read
     */
    #[Test]
    #[DataProvider('provideMembersARegistrationReads')]
    public function aClientDeclaresEachMemberARegistrationReads(array $members, Closure $read, mixed $expected): void
    {
        // Given
        $config = self::process(self::MINIMAL + ['clients' => ['app' => $members]]);
        static::assertIsArray($config['clients']);
        static::assertIsArray($config['clients']['app']);
        $declared = self::stringKeyed($config['clients']['app']);

        // When
        $definition = ClientDefinition::fromArray('app', $declared, Registrations::reader(grants: Grants::servedWithCiba()));

        // Then
        static::assertSame($expected, $read($definition->registration, $declared));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, Closure(ClientRegistration, array<string, mixed>): mixed, mixed}>
     */
    public static function provideMembersARegistrationReads(): iterable
    {
        $browser = [
            'redirect_uris' => ['https://app.test/cb'],
        ];
        $signingKeys = [
            'token_endpoint_auth_method' => 'private_key_jwt',
            'jwks' => [
                'keys' => [ClientAssertions::privateKey()->toPublic()->all()],
            ],
        ];

        yield 'application_type' => [
            [
                'redirect_uris' => ['http://127.0.0.1/cb'],
                'token_endpoint_auth_method' => 'none',
                'application_type' => 'native',
            ],
            static fn (ClientRegistration $registration): string => $registration->applicationType->name(),
            'native',
        ];
        yield 'token_endpoint_auth_signing_alg' => [
            $browser
                + $signingKeys
                + [
                    'token_endpoint_auth_signing_alg' => 'ES256',
                ],
            static fn (ClientRegistration $registration): ?string => $registration->assertionSigningAlgorithm,
            'ES256',
        ];
        yield 'default_max_age' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'default_max_age' => 600,
                ],
            static fn (ClientRegistration $registration): ?int => $registration->defaultMaxAge,
            600,
        ];
        yield 'default_acr_values' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'default_acr_values' => ['phr', '1'],
                ],
            static fn (ClientRegistration $registration): array => $registration->defaultAcrValues,
            ['phr', '1'],
        ];
        yield 'require_auth_time' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'require_auth_time' => true,
                ],
            static fn (ClientRegistration $registration, array $declared): mixed => $declared['require_auth_time'],
            true,
        ];
        yield 'request_object_encryption_alg and request_object_encryption_enc' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'request_object_encryption_alg' => 'ECDH-ES+A256KW',
                    'request_object_encryption_enc' => 'A256GCM',
                ],
            static fn (ClientRegistration $registration, array $declared): array => [
                $declared['request_object_encryption_alg'],
                $declared['request_object_encryption_enc'],
            ],
            ['ECDH-ES+A256KW', 'A256GCM'],
        ];
        yield 'introspection_signed_response_alg' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'introspection_signed_response_alg' => 'ES256',
                ],
            static fn (ClientRegistration $registration): ?string => $registration->introspectionResponse->signature?->name(),
            'ES256',
        ];
        yield 'introspection_encrypted_response_alg and introspection_encrypted_response_enc' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'jwks' => [
                        'keys' => [ClientEncryption::privateKey()->toPublic()->all()],
                    ],
                    'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
                    'introspection_encrypted_response_enc' => 'A256GCM',
                ],
            static fn (ClientRegistration $registration): array => [
                $registration->introspectionResponse->encryption?->algorithm->name(),
                $registration->introspectionResponse->encryption?->method->name(),
            ],
            ['ECDH-ES+A256KW', 'A256GCM'],
        ];
        yield 'backchannel_authentication_request_signing_alg' => [
            $signingKeys
                + [
                    'grant_types' => [Grants::ciba()->value],
                    'backchannel_token_delivery_mode' => 'poll',
                    'backchannel_authentication_request_signing_alg' => 'ES256',
                ],
            static fn (ClientRegistration $registration): ?string => $registration->backchannelAuthenticationRequestSigning?->name(),
            'ES256',
        ];
        yield 'backchannel_user_code_parameter' => [
            $browser
                + [
                    'token_endpoint_auth_method' => 'none',
                    'backchannel_user_code_parameter' => true,
                ],
            static fn (ClientRegistration $registration, array $declared): mixed => $declared['backchannel_user_code_parameter'],
            true,
        ];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aDefaultMaxAgeWrittenAsNullIsNone(): void
    {
        // Given
        $config = self::process(
            self::MINIMAL
            + [
                'clients' => [
                    'app' => [
                        'redirect_uris' => ['https://app.test/cb'],
                        'token_endpoint_auth_method' => 'none',
                        'default_max_age' => null,
                    ],
                ],
            ],
        );
        static::assertIsArray($config['clients']);
        static::assertIsArray($config['clients']['app']);

        // When
        $definition = ClientDefinition::fromArray('app', self::stringKeyed($config['clients']['app']), Registrations::reader());

        // Then
        static::assertNull($definition->registration->defaultMaxAge);
    }

    /**
     * RFC 7591 §2, OIDC Registration §2, RFC 9701 §6, CIBA Core §4
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideMembersAReaderRefuses')]
    public function aDeclaredClientWithAMemberTheReaderRefusesFailsAtBoot(array $members, string $named): void
    {
        // Given
        $config = self::process(self::MINIMAL + ['clients' => ['app' => $members]]);
        static::assertIsArray($config['clients']);
        static::assertIsArray($config['clients']['app']);

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($named);

        // When
        ClientDefinition::fromArray('app', self::stringKeyed($config['clients']['app']), Registrations::reader(grants: Grants::servedWithCiba()));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function provideMembersAReaderRefuses(): iterable
    {
        $browser = [
            'redirect_uris' => ['https://app.test/cb'],
            'token_endpoint_auth_method' => 'none',
        ];

        yield 'an application type nobody defines' => [$browser + ['application_type' => 'desktop'], 'application_type'];
        yield 'an assertion algorithm nothing announces' => [$browser + ['token_endpoint_auth_signing_alg' => 'none'], 'token_endpoint_auth_signing_alg'];
        yield 'an empty default acr value' => [$browser + ['default_acr_values' => ['']], 'default_acr_values'];
        yield 'a request object encryption nothing opens' => [
            $browser
                + [
                    'request_object_encryption_alg' => 'RSA1_5',
                    'request_object_encryption_enc' => 'A256GCM',
                ],
            'request_object_encryption_alg',
        ];
        yield 'an introspection algorithm nothing signs with' => [
            $browser + ['introspection_signed_response_alg' => 'HS256'],
            'introspection_signed_response_alg',
        ];
        yield 'a request object content encryption without its key algorithm' => [
            $browser + ['request_object_encryption_enc' => 'A256GCM'],
            'request_object_encryption_alg',
        ];
        yield 'an introspection key algorithm without its content encryption' => [
            $browser
                + [
                    'jwks' => [
                        'keys' => [ClientEncryption::privateKey()->toPublic()->all()],
                    ],
                    'introspection_encrypted_response_alg' => 'ECDH-ES+A256KW',
                ],
            'introspection_encrypted_response_enc',
        ];
        yield 'a backchannel signing algorithm without a delivery mode' => [
            $browser + ['backchannel_authentication_request_signing_alg' => 'ES256'],
            'backchannel_authentication_request_signing_alg',
        ];
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function provideRefusedConfigurations(): iterable
    {
        yield 'no tenant' => [
            [
                'keys' => self::MINIMAL['keys'],
            ],
            'tenant',
        ];
        yield 'no issuer' => [
            [
                'tenant' => [],
                'keys' => self::MINIMAL['keys'],
            ],
            'issuer',
        ];
        yield 'a class named on no predicate at all' => [
            [
                'tenant' => self::MINIMAL['tenant']
                    + [
                        'authentication_classes' => [
                            'gold' => '',
                        ],
                    ],
                'keys' => self::MINIMAL['keys'],
            ],
            'authentication_classes',
        ];
        yield 'no kms' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => [
                    'key_id' => 'signing',
                ],
            ],
            'kms',
        ];
        yield 'no key id' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => [
                    'kms' => 'op',
                ],
            ],
            'key_id',
        ];
        yield 'an authorization code living longer than RFC 6749 section 4.1.2 recommends' => [
            self::MINIMAL
                + [
                    'tokens' => [
                        'authorization_code_ttl' => TokensSection::MAX_AUTHORIZATION_CODE_TTL + 1,
                    ],
                ],
            'authorization_code_ttl',
        ];
        yield 'a lifetime of zero' => [
            self::MINIMAL
                + [
                    'tokens' => [
                        'access_token_ttl' => 0,
                    ],
                ],
            'access_token_ttl',
        ];
        yield 'a negative cache lifetime of the JWK Set' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'jwks_max_age' => -1,
                    ],
            ],
            'jwks_max_age',
        ];
        yield 'an age of nothing' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'age' => 0,
                    ],
            ],
            'age',
        ];
        yield 'a negative staging delay' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'staging_delay' => -1,
                    ],
            ],
            'staging_delay',
        ];
        yield 'a staging delay that is no number of seconds' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'staging_delay' => 'soon',
                    ],
            ],
            'staging_delay',
        ];
        yield 'a staging delay that is a fraction' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'staging_delay' => 1.5,
                    ],
            ],
            'staging_delay',
        ];
        yield 'no secret to bind a stored data key' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'data_key_secrets' => [],
                    ],
            ],
            'data_key_secrets',
        ];
        yield 'an empty secret to bind a stored data key' => [
            [
                'tenant' => self::MINIMAL['tenant'],
                'keys' => self::MINIMAL['keys']
                    + [
                        'data_key_secrets' => [''],
                    ],
            ],
            'data_key_secrets',
        ];
        yield 'a sliding refresh lifetime beyond the absolute one' => [
            self::MINIMAL
                + [
                    'tokens' => [
                        'refresh_token_ttl' => 100,
                        'refresh_token_absolute_ttl' => 99,
                    ],
                ],
            'refresh_token_ttl',
        ];
        yield 'an unknown client option' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'insecure_redirect_uris' => true,
                        ],
                    ],
                ],
            'insecure_redirect_uris',
        ];
        yield 'a consent flag that is not a boolean' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'requires_consent' => 'no',
                        ],
                    ],
                ],
            'requires_consent',
        ];
        yield 'a PKCE flag that is not a boolean' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'requires_pkce' => 'no',
                        ],
                    ],
                ],
            'requires_pkce',
        ];
        yield 'a default max age that is no integer' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'default_max_age' => 'ten minutes',
                        ],
                    ],
                ],
            'Invalid type for path "beffroi.clients.app.default_max_age"',
        ];
        yield 'a default max age below zero' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'default_max_age' => -1,
                        ],
                    ],
                ],
            'The value -1 is too small for path "beffroi.clients.app.default_max_age"',
        ];
        yield 'an auth time requirement that is not a boolean' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'require_auth_time' => 'yes',
                        ],
                    ],
                ],
            'Invalid type for path "beffroi.clients.app.require_auth_time"',
        ];
        yield 'a user code support that is not a boolean' => [
            self::MINIMAL
                + [
                    'clients' => [
                        'app' => [
                            'backchannel_user_code_parameter' => 'yes',
                        ],
                    ],
                ],
            'Invalid type for path "beffroi.clients.app.backchannel_user_code_parameter"',
        ];
        yield 'an unknown top-level option' => [
            self::MINIMAL
                + [
                    'compatibility' => [],
                ],
            'compatibility',
        ];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('provideRefusedConfigurations')]
    public function itRefusesWhatItDoesNotKnowOrCannotAllow(array $config, string $named): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIsOrContains($named);

        // When
        self::process($config);
    }

    #[Test]
    public function oneSecretToBindTheStoredDataKeysIsAListOfOne(): void
    {
        // When
        $config = self::process([
            'tenant' => self::MINIMAL['tenant'],
            'keys' => self::MINIMAL['keys']
                + [
                    'data_key_secrets' => '%env(BEFFROI_DATA_KEY_SECRET)%',
                ],
        ]);

        // Then
        static::assertIsArray($config['keys']);
        static::assertSame(['%env(BEFFROI_DATA_KEY_SECRET)%'], $config['keys']['data_key_secrets'] ?? null);
    }

    #[Test]
    public function anEmptyStagingDelayIsAccepted(): void
    {
        // When
        $config = self::process([
            'tenant' => self::MINIMAL['tenant'],
            'keys' => self::MINIMAL['keys']
                + [
                    'staging_delay' => '',
                ],
        ]);

        // Then
        static::assertIsArray($config['keys']);
        static::assertSame('', $config['keys']['staging_delay'] ?? null);
    }

    /**
     * spec/saml.md S-12, S-40
     */
    #[Test]
    public function theFiguresOfTheSamlKeysTurnNoRoleOn(): void
    {
        // When
        $config = self::process([
            'tenant' => self::MINIMAL['tenant'],
            'keys' => self::MINIMAL['keys'],
            'saml' => [
                'keys' => [
                    'staging_delay' => 1_209_600,
                    'age' => 15_552_000,
                ],
                'metadata' => [
                    'cache_duration' => 3_600,
                ],
                'service_provider' => null,
            ],
        ]);

        // Then
        static::assertIsArray($config['saml']);
        static::assertIsArray($config['saml']['identity_provider']);
        static::assertFalse($config['saml']['identity_provider']['enabled']);
    }

    #[Test]
    public function clientIdentifiersAreKeptAsWritten(): void
    {
        // When
        $config = self::process(
            self::MINIMAL
            + [
                'clients' => [
                    'oidc-demo' => [],
                    'Conformance.Client_1' => [],
                ],
            ],
        );

        // Then
        static::assertIsArray($config['clients']);
        static::assertSame(['oidc-demo', 'Conformance.Client_1'], array_keys($config['clients']));
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function theTreeHasNoInsecureOptionAndNoCompatibilitySwitch(): void
    {
        // Given
        $names = [];

        // When
        self::collect(self::configuration()->getConfigTreeBuilder()->buildTree(), $names);

        // Then
        static::assertNotSame([], $names);
        foreach ($names as $name) {
            static::assertSame(0, preg_match('/insecure|compat|legacy|allow_|disable_|skip_|unsafe/i', $name), $name);
        }
    }

    /**
     * @param list<string> $names
     */
    private static function collect(NodeInterface $node, array &$names): void
    {
        $names[] = $node->getName();
        if ($node instanceof PrototypedArrayNode) {
            self::collect($node->getPrototype(), $names);
        }
        if ($node instanceof ArrayNode) {
            foreach ($node->getChildren() as $child) {
                self::collect($child, $names);
            }
        }
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function process(array $config): array
    {
        return self::stringKeyed(new Processor()->processConfiguration(self::configuration(), [$config]));
    }

    /**
     * @param array<array-key, mixed> $values
     *
     * @return array<string, mixed>
     */
    private static function stringKeyed(array $values): array
    {
        $result = [];
        foreach ($values as $key => $value) {
            $result[(string) $key] = $value;
        }

        return $result;
    }

    private static function configuration(): ConfigurationInterface
    {
        $extension = new BeffroiExtension();
        $configuration = $extension->getConfiguration([], new ContainerBuilder());
        static::assertInstanceOf(ConfigurationInterface::class, $configuration);

        return $configuration;
    }
}
