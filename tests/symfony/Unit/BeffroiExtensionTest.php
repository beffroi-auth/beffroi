<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit;

use DateInterval;
use App\Administration\AdministrationGuard;
use App\DependencyInjection\BeffroiExtension;
use App\Configuration\SamlSection;
use App\Configuration\SelfClientSection;
use App\Configuration\WebPushSection;
use App\Configuration\MailSection;
use App\Mail\MailSender;
use App\Configuration\SmsSection;
use App\Key\DormantKeyAlgorithms;
use App\Key\FileTenantKeyRepository;
use App\Key\StagingDelay;
use App\Plane\Plane;
use App\Plane\PlaneRequestListener;
use App\Saml\JoseSamlEncryptionAlgorithms;
use App\Saml\RouterServiceProviderEndpoints;
use App\Saml\SamlSigning;
use App\Tenant\TenantFactory;
use Beffroi\Core\Bridge\JwtLibrary\Algorithm\RsaKeyBits;
use Beffroi\Core\Bridge\JwtLibrary\Algorithm\Vapid;
use Beffroi\Core\Bridge\KeyManagement\EnvelopeKeySealer;
use function array_map;
use Beffroi\Oidc\Application\Authorization\AuthorizationCodeIssuer;
use Beffroi\Saml\Domain\Key\SamlEncryptionAlgorithmInterface;
use Beffroi\Oidc\Application\Client\Registration\OpenRegistrationAuthorization;
use Beffroi\Oidc\Application\Token\AuthorizationCodeGrant;
use Beffroi\Oidc\Application\Token\JwtAccessTokenIssuer;
use Beffroi\Oidc\Application\Token\JwtAccessTokenVerifier;
use Beffroi\Oidc\Application\Token\JwtIdTokenIssuer;
use Beffroi\Oidc\Application\Token\OpaqueAccessTokenIssuer;
use Beffroi\Oidc\Application\Token\OpaqueAccessTokenVerifier;
use Beffroi\Oidc\Application\Token\TokenIssuer;
use Beffroi\Oidc\Bridge\Configuration\ConfigurationClientRegistrationPolicy;
use Beffroi\Oidc\Bridge\Configuration\ConfigurationClientRepository;
use Beffroi\Saml\Application\Metadata\IdentityProviderMetadataHandler;
use Beffroi\Saml\Application\Metadata\ServiceProviderMetadataHandler;
use Beffroi\Saml\Application\Upstream\AssertionConsumerService;
use Beffroi\Saml\Application\Upstream\UpstreamSignOn;
use Beffroi\Saml\Bridge\Configuration\ConfigurationServiceProviders;
use Beffroi\Saml\Bridge\Configuration\ConfigurationUpstreamIdentityProviders;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use App\Configuration\KeysSection;
use Beffroi\Core\Bridge\KeyManagement\EnvelopeSecretSealer;
use App\Http\TotpProvisioningSealer;
use Beffroi\Oidc\Application\Token\SealedPerson;
use Beffroi\Oidc\Application\Ciba\BackchannelAuthenticationHandler;
use Beffroi\Oidc\Application\Ciba\BackchannelApproval;
use function array_unique;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Compiler\MergeExtensionConfigurationPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;

final class BeffroiExtensionTest extends TestCase
{
    #[Test]
    public function theLifetimesOfTheConfigurationReachTheUseCases(): void
    {
        // When
        $container = self::load([
            'tokens' => [
                'authorization_code_ttl' => 45,
                'access_token_ttl' => 300,
                'id_token_ttl' => 120,
                'refresh_token_ttl' => 1000,
                'refresh_token_absolute_ttl' => 2000,
            ],
        ]);

        // Then
        static::assertSame('PT45S', self::interval($container, AuthorizationCodeIssuer::class, '$lifetime'));
        static::assertSame('PT300S', self::interval($container, JwtAccessTokenIssuer::class, '$lifetime'));
        static::assertSame('PT300S', self::interval($container, OpaqueAccessTokenIssuer::class, '$lifetime'));
        static::assertSame('PT120S', self::interval($container, JwtIdTokenIssuer::class, '$lifetime'));
        static::assertSame('PT1000S', self::interval($container, TokenIssuer::class, '$refreshTokenLifetime'));
        static::assertSame('PT2000S', self::interval($container, AuthorizationCodeGrant::class, '$refreshTokenFamilyLifetime'));
    }

    #[Test]
    public function theTenantAndTheKeysReachTheBridges(): void
    {
        // When
        $container = self::load([
            'tenant' => [
                'issuer' => 'https://op.test/tenant-a',
                'slug' => 'tenant-a',
                'name' => 'Tenant A',
            ],
            'keys' => [
                'kms' => 'op',
                'key_id' => 'k',
                'storage' => '/var/lib/beffroi/keys',
            ],
        ]);

        // Then
        $factory = $container->getDefinition(TenantFactory::class);
        static::assertSame('https://op.test/tenant-a', $factory->getArgument('$issuer'));
        static::assertSame('tenant-a', $factory->getArgument('$slug'));
        static::assertSame('Tenant A', $factory->getArgument('$name'));
        static::assertSame('key_management.op', (string) $container->getAlias('beffroi.kms'));
        static::assertSame('k', $container->getDefinition(EnvelopeKeySealer::class)->getArgument('$kmsKeyId'));
        static::assertSame('/var/lib/beffroi/keys', $container->getDefinition(FileTenantKeyRepository::class)->getArgument('$directory'));
    }

    /**
     * Architecture §3.3
     */
    #[Test]
    public function theStagingDelayDerivesFromTheJwksMaxAgeUnlessSet(): void
    {
        // When
        $container = self::load([
            'keys' => [
                'kms' => 'op',
                'key_id' => 'k',
                'jwks_max_age' => 120,
            ],
        ]);

        // Then
        $delay = $container->getDefinition('beffroi.keys.rotation_schedule')->getArgument(0);
        static::assertInstanceOf(Definition::class, $delay);
        $factory = $delay->getFactory();
        static::assertIsArray($factory);
        static::assertSame(StagingDelay::class, $factory[0]);
        static::assertSame('interval', $factory[1]);
        static::assertSame([null, 120], $delay->getArguments());
    }

    #[Test]
    public function aConfiguredStagingDelayReachesTheJoseFamilies(): void
    {
        // When
        $container = self::load([
            'keys' => [
                'kms' => 'op',
                'key_id' => 'k',
                'jwks_max_age' => 120,
                'staging_delay' => 30,
            ],
        ]);

        // Then
        $delay = $container->getDefinition('beffroi.keys.rotation_schedule')->getArgument(0);
        static::assertInstanceOf(Definition::class, $delay);
        static::assertSame([30, 120], $delay->getArguments());
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function theRegistrationPolicyOfTheConfigurationReachesTheBridge(): void
    {
        // When
        $container = self::load([
            'client_registration' => [
                'mode' => OpenRegistrationAuthorization::MODE,
                'exempt_confidential_clients_from_pkce' => true,
                'keep_a_client_unused_for' => 86400,
                'keep_a_client_never_used_for' => 3600,
            ],
        ]);

        // Then
        $policies = $container->getDefinition(ConfigurationClientRegistrationPolicy::class);
        static::assertSame(OpenRegistrationAuthorization::MODE, $policies->getArgument('$mode'));
        static::assertTrue($policies->getArgument('$exemptsConfidentialClientsFromPkce'));
        static::assertSame('PT86400S', self::interval($container, ConfigurationClientRegistrationPolicy::class, '$keepsAClientUnusedFor'));
        static::assertSame('PT3600S', self::interval($container, ConfigurationClientRegistrationPolicy::class, '$keepsAClientNeverUsedFor'));
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aDeploymentThatWritesNothingHandsTheBridgeNoMode(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertNull($container->getDefinition(ConfigurationClientRegistrationPolicy::class)->getArgument('$mode'));
    }

    #[Test]
    public function theClientsReachTheConfigurationRepository(): void
    {
        // When
        $container = self::load([
            'clients' => [
                'app' => [
                    'redirect_uris' => ['https://app.test/cb'],
                    'token_endpoint_auth_method' => 'none',
                ],
            ],
        ]);

        // Then
        $clients = $container->getDefinition(ConfigurationClientRepository::class)->getArgument('$definitions');
        static::assertIsArray($clients);
        static::assertSame(['app'], array_keys($clients));
    }

    /**
     * Decision 0030
     */
    #[Test]
    public function aDeclaredClientTakesTheMembersOfARegistrationFromTheEnvironment(): void
    {
        // Given
        $container = new ContainerBuilder();
        $container->setParameter('env(BEFFROI_TEST_APPLICATION_TYPE)', 'native');
        $container->setParameter('env(BEFFROI_TEST_DEFAULT_MAX_AGE)', '600');
        $container->setParameter('env(BEFFROI_TEST_REQUIRE_AUTH_TIME)', 'true');
        $container->registerExtension(new BeffroiExtension());
        $container->loadFromExtension('beffroi', [
            'tenant' => [
                'issuer' => 'https://op.test',
            ],
            'keys' => [
                'kms' => 'op',
                'key_id' => 'signing',
            ],
            'clients' => [
                'app' => [
                    'redirect_uris' => ['http://127.0.0.1/cb'],
                    'token_endpoint_auth_method' => 'none',
                    'application_type' => '%env(BEFFROI_TEST_APPLICATION_TYPE)%',
                    'default_max_age' => '%env(int:BEFFROI_TEST_DEFAULT_MAX_AGE)%',
                    'require_auth_time' => '%env(bool:BEFFROI_TEST_REQUIRE_AUTH_TIME)%',
                ],
            ],
        ]);
        new MergeExtensionConfigurationPass()->process($container);

        // When
        $clients = $container->resolveEnvPlaceholders($container->getDefinition(ConfigurationClientRepository::class)->getArgument('$definitions'), true);

        // Then
        static::assertIsArray($clients);
        static::assertIsArray($clients['app']);
        static::assertSame(
            ['native', 600, true],
            [$clients['app']['application_type'], $clients['app']['default_max_age'], $clients['app']['require_auth_time']],
        );
    }

    #[Test]
    public function theClientOfTheApplicationIsASourceOfItsOwn(): void
    {
        // When
        $container = self::load([
            'self_client' => [
                'redirect_route' => 'app_oidc_callback',
                'secret' => '%env(APP_OIDC_SECRET)%',
            ],
        ]);

        // Then
        $source = $container->getDefinition(SelfClientSection::SOURCE);
        static::assertSame(ConfigurationClientRepository::class, $source->getClass());
        static::assertArrayHasKey('beffroi.oidc.client_source', $source->getTags());
        static::assertArrayHasKey('beffroi.oidc.client_inventory', $source->getTags());
    }

    #[Test]
    public function anApplicationThatDeclaresNoClientIsNone(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertFalse($container->hasDefinition(SelfClientSection::SOURCE));
    }

    #[Test]
    public function theApplicationDoesNotTakeTheIdentifierOfADeclaredClient(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIs('The "beffroi" configuration key "self_client.client_id" names "app", a client "clients" declares as well: one identifier is one client of the tenant.');

        // When
        self::load([
            'clients' => [
                'app' => [
                    'redirect_uris' => ['https://app.test/cb'],
                    'token_endpoint_auth_method' => 'none',
                ],
            ],
            'self_client' => [
                'redirect_route' => 'app_oidc_callback',
                'secret' => '%env(APP_OIDC_SECRET)%',
            ],
        ]);
    }

    /**
     * Architecture §4.6
     */
    #[Test]
    public function theAccessTokenShapeOfAClientIsRead(): void
    {
        // When
        $container = self::load([
            'clients' => [
                'app' => [
                    'redirect_uris' => ['https://app.test/cb'],
                    'token_endpoint_auth_method' => 'none',
                ],
                'api-app' => [
                    'redirect_uris' => ['https://api.test/cb'],
                    'token_endpoint_auth_method' => 'none',
                    'access_token_format' => 'opaque',
                ],
            ],
        ]);

        // Then
        $clients = $container->getDefinition(ConfigurationClientRepository::class)->getArgument('$definitions');
        static::assertIsArray($clients);
        static::assertIsArray($clients['app']);
        static::assertIsArray($clients['api-app']);
        static::assertNull($clients['app']['access_token_format']);
        static::assertSame('opaque', $clients['api-app']['access_token_format']);
    }

    /**
     * Architecture §4.6
     */
    #[Test]
    public function theAccessTokenIssuersAreTaggedAndNothingNamesTheirShape(): void
    {
        // When
        $container = self::load([]);

        // Then
        foreach ([JwtAccessTokenIssuer::class, OpaqueAccessTokenIssuer::class] as $issuer) {
            static::assertArrayHasKey('beffroi.oidc.access_token_issuer', $container->getDefinition($issuer)->getTags());
        }
        foreach ([JwtAccessTokenVerifier::class, OpaqueAccessTokenVerifier::class] as $verifier) {
            static::assertArrayHasKey('beffroi.oidc.access_token_verifier', $container->getDefinition($verifier)->getTags());
        }
    }

    /**
     * Architecture §5.2
     */
    #[Test]
    public function theDefaultPlaneIsBoth(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertSame('provider', $container->getParameterBag()->all()['env(BEFFROI_PLANE)']);
    }

    #[Test]
    public function theApplicationKeepsItsOwnDefaultPlane(): void
    {
        // Given
        $container = new ContainerBuilder();
        $container->setParameter('env(BEFFROI_PLANE)', 'protocol');

        // When
        self::load([], $container);

        // Then
        static::assertSame('protocol', $container->getParameterBag()->all()['env(BEFFROI_PLANE)']);
    }

    /**
     * Architecture §5.2
     */
    #[Test]
    public function anyOtherProcessReadsItsPlaneFromBeffroiPlaneWhenItRuns(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertSame('%env(enum:' . Plane::class . ':BEFFROI_PLANE)%', $container->getParameter(Plane::PARAMETER));
    }

    /**
     * Decision 0038
     */
    #[Test]
    public function theKernelOfTheAdministrationKeepsThePlaneItWasBuiltFor(): void
    {
        // Given
        $container = new ContainerBuilder();
        $container->setParameter(Plane::PARAMETER, Plane::Administration);

        // When
        self::load([], $container);

        // Then
        static::assertSame(Plane::Administration, $container->getParameter(Plane::PARAMETER));
    }

    /**
     * Decision 0038
     */
    #[Test]
    public function theListenerOfThePlanesAndTheGuardOfTheApiReadOnePlane(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertSame('%' . Plane::PARAMETER . '%', $container->getDefinition(PlaneRequestListener::class)->getArgument(0));
        static::assertSame('%' . Plane::PARAMETER . '%', $container->getDefinition(AdministrationGuard::class)->getArgument('$plane'));
    }

    #[Test]
    public function theEncrypterOfTheSealedColumnsIsLazySoThatBuildingATypeReachesNoKms(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertTrue($container->getDefinition('beffroi.personal_data.encrypter')->isLazy());
    }

    /**
     * spec/saml.md S-64
     */
    #[Test]
    public function theKeyOfAProviderNothingWiresIsDormant(): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertSame([SamlEncryptionAlgorithmInterface::NAME_PREFIX], $container->getDefinition(DormantKeyAlgorithms::class)->getArgument(1));
    }

    /**
     * spec/saml.md S-40, S-41, Decision 0030
     *
     * @param array<string, mixed> $saml
     * @param array{bool, bool} $on whether the identity provider and the service provider are
     */
    #[Test]
    #[DataProvider('provideRoles')]
    public function eachSamlRoleReachesItsSwitchAsTheConfigurationWritesIt(array $saml, array $on): void
    {
        // When
        $container = self::load([
            'saml' => $saml,
        ]);

        // Then
        static::assertSame($on, [
            $container->getDefinition(SamlSection::IDENTITY_PROVIDER_ROLE)->getArgument(0),
            $container->getDefinition(SamlSection::SERVICE_PROVIDER_ROLE)->getArgument(0),
        ]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array{bool, bool}}>
     */
    public static function provideRoles(): iterable
    {
        yield 'neither' => [[], [false, false]];
        yield 'the identity provider alone' => [
            [
                'identity_provider' => null,
            ],
            [true, false],
        ];
        yield 'the service provider alone' => [
            [
                'service_provider' => null,
            ],
            [false, true],
        ];
        yield 'both' => [
            [
                'identity_provider' => null,
                'service_provider' => null,
            ],
            [true, true],
        ];
    }

    /**
     * spec/saml.md S-41
     */
    #[Test]
    #[DataProvider('provideServicesOfARole')]
    public function theServiceOfARoleIsHandedOverByItsRole(string $class, string $role): void
    {
        // When
        $container = self::load([]);

        // Then
        static::assertEquals([new Reference($role), 'served'], $container->getDefinition($class)->getFactory());
    }

    /**
     * @return iterable<string, array{class-string, string}>
     */
    public static function provideServicesOfARole(): iterable
    {
        yield 'the metadata of the identity provider' => [IdentityProviderMetadataHandler::class, SamlSection::IDENTITY_PROVIDER_ROLE];
        yield 'the metadata of the service provider' => [ServiceProviderMetadataHandler::class, SamlSection::SERVICE_PROVIDER_ROLE];
        yield 'the sign-on at an upstream identity provider' => [UpstreamSignOn::class, SamlSection::SERVICE_PROVIDER_ROLE];
        yield 'the assertion consumer service' => [AssertionConsumerService::class, SamlSection::SERVICE_PROVIDER_ROLE];
    }

    /**
     * Architecture §5.6
     */
    #[Test]
    #[DataProvider('provideWebPushSubjects')]
    public function theSubjectOfWebPushReachesItsRole(mixed $webPush, ?string $subject): void
    {
        // When
        $container = self::load([
            'web_push' => $webPush,
        ]);

        // Then
        static::assertSame($subject, $container->getDefinition(WebPushSection::ROLE)->getArgument(0));
    }

    /**
     * @return iterable<string, array{mixed, ?string}>
     */
    public static function provideWebPushSubjects(): iterable
    {
        yield 'none' => [[], null];
        yield 'a subject' => [
            [
                'subject' => 'mailto:operator@op.test',
            ],
            'mailto:operator@op.test',
        ];
    }

    /**
     * Decision 0048
     */
    #[Test]
    #[DataProvider('provideMailDsns')]
    public function theDsnOfMailReachesItsRole(mixed $mail, ?string $dsn): void
    {
        // When
        $container = self::load([
            'mail' => $mail,
        ]);

        // Then
        static::assertSame($dsn, $container->getDefinition(MailSection::ROLE)->getArgument(0));
    }

    /**
     * @return iterable<string, array{mixed, ?string}>
     */
    public static function provideMailDsns(): iterable
    {
        yield 'none' => [[], null];
        yield 'a DSN' => [
            [
                'dsn' => 'smtp://mail.op.test:587',
            ],
            'smtp://mail.op.test:587',
        ];
    }

    /**
     * Decision 0048
     */
    #[Test]
    public function theSenderOfMailReachesTheSenderOfTheMails(): void
    {
        // When
        $container = self::load([
            'mail' => [
                'dsn' => 'smtp://mail.op.test:587',
                'sender' => 'Acme <no-reply@acme.example>',
            ],
        ]);

        // Then
        static::assertSame('Acme <no-reply@acme.example>', $container->getDefinition(MailSender::class)->getArgument('$sender'));
    }

    /**
     * Decision 0048
     */
    #[Test]
    #[DataProvider('provideSmsSettings')]
    public function theDsnOfSmsReachesItsRole(mixed $sms, ?string $dsn): void
    {
        // When
        $container = self::load([
            'sms' => $sms,
        ]);

        // Then
        static::assertSame($dsn, $container->getDefinition(SmsSection::ROLE)->getArgument(0));
    }

    /**
     * @return iterable<string, array{mixed, ?string}>
     */
    public static function provideSmsSettings(): iterable
    {
        yield 'none' => [[], null];
        yield 'a DSN' => [
            [
                'dsn' => 'null://null',
            ],
            'null://null',
        ];
    }

    /**
     * spec/saml.md S-38
     */
    #[Test]
    #[DataProvider('provideServiceProviderEntityIds')]
    public function theEntityIdOfTheServiceProviderReachesItsLocator(mixed $serviceProvider, ?string $entityId): void
    {
        // When
        $container = self::load([
            'saml' => [
                'service_provider' => $serviceProvider,
            ],
        ]);

        // Then
        static::assertSame($entityId, $container->getDefinition(RouterServiceProviderEndpoints::class)->getArgument('$entityId'));
    }

    /**
     * @return iterable<string, array{mixed, ?string}>
     */
    public static function provideServiceProviderEntityIds(): iterable
    {
        yield 'the URL of the metadata' => [null, null];
        yield 'one the deployment names' => [
            [
                'entity_id' => 'urn:example:op:service-provider',
            ],
            'urn:example:op:service-provider',
        ];
    }

    /**
     * spec/saml.md S-38
     */
    #[Test]
    #[DataProvider('provideEntityIdsThatAreNoString')]
    public function anEntityIdOfTheServiceProviderThatIsNoStringIsRefused(mixed $entityId, string $type): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf(
            'Invalid type for path "beffroi.saml.service_provider.entity_id". Expected "string" or "null", but got "%s".',
            $type,
        ));

        // When
        self::load([
            'saml' => [
                'service_provider' => [
                    'entity_id' => $entityId,
                ],
            ],
        ]);
    }

    /**
     * @return iterable<string, array{mixed, string}>
     */
    public static function provideEntityIdsThatAreNoString(): iterable
    {
        yield 'a number' => [12_345, 'int'];
        yield 'a boolean' => [true, 'bool'];
    }

    /**
     * spec/saml.md S-12, S-40
     */
    #[Test]
    public function theMetadataOfTheServiceProviderAreHandedTheFiguresOfTheSamlKey(): void
    {
        // When
        $container = self::load([
            'keys' => [
                'kms' => 'op',
                'key_id' => 'signing',
                'jwks_max_age' => 90,
            ],
            'saml' => [
                'keys' => [
                    'staging_delay' => 172_800,
                ],
                'metadata' => [
                    'cache_duration' => 3_600,
                ],
                'service_provider' => null,
            ],
        ]);

        // Then
        $handler = $container->getDefinition(SamlSection::SERVICE_PROVIDER_METADATA);
        static::assertSame(
            [90, 3_600, 172_800],
            [$handler->getArgument('$maxAge'), $handler->getArgument('$cacheDuration'), $handler->getArgument('$stagingDelay')],
        );
    }

    /**
     * spec/saml.md section 5.1
     *
     * @param array<string, mixed> $config
     * @param class-string $algorithm
     */
    #[Test]
    #[DataProvider('provideCapabilities')]
    public function theAlgorithmOfACapabilityADeploymentMayTurnOffIsDormantInEveryImage(array $config, string $algorithm): void
    {
        // When
        $container = self::load($config);

        // Then
        static::assertTrue($container->getDefinition($algorithm)->hasTag(DormantKeyAlgorithms::TAG));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, class-string}>
     */
    public static function provideCapabilities(): iterable
    {
        yield 'SAML left off' => [[], SamlSigning::class];
        yield 'the SAML service provider' => [
            [
                'saml' => [
                    'service_provider' => null,
                ],
            ],
            SamlSigning::class,
        ];
        yield 'the SAML identity provider' => [
            [
                'saml' => [
                    'identity_provider' => null,
                ],
            ],
            SamlSigning::class,
        ];
        yield 'web push left off' => [[], Vapid::class];
        yield 'web push' => [
            [
                'web_push' => [
                    'subject' => 'mailto:operator@op.test',
                ],
            ],
            Vapid::class,
        ];
    }

    /**
     * spec/saml.md S-4, section 6.1 steps 4 and 6
     *
     * @param array<string, mixed> $identityProvider
     */
    #[Test]
    #[DataProvider('provideIdentityProviders')]
    public function theSettingsOfTheIdentityProviderReachItsMetadata(array $identityProvider, bool $wantAuthnRequestsSigned): void
    {
        // When
        $container = self::load([
            'keys' => [
                'kms' => 'op',
                'key_id' => 'signing',
                'jwks_max_age' => 90,
            ],
            'saml' => [
                'identity_provider' => $identityProvider,
            ],
        ]);

        // Then
        $handler = $container->getDefinition(SamlSection::IDENTITY_PROVIDER_METADATA);
        static::assertSame(
            [$wantAuthnRequestsSigned, 90],
            [$handler->getArgument('$wantAuthnRequestsSigned'), $handler->getArgument('$maxAge')],
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function provideIdentityProviders(): iterable
    {
        yield 'the default' => [[], true];
        yield 'signed requests turned off' => [
            [
                'want_authn_requests_signed' => false,
            ],
            false,
        ];
    }

    /**
     * spec/saml.md S-5, section 5.2
     */
    #[Test]
    public function theServiceProvidersReachTheDeclarationsOfTheTenant(): void
    {
        // When
        $container = self::load([
            'tenant' => [
                'issuer' => 'https://op.test',
                'slug' => 'acme',
            ],
            'saml' => [
                'identity_provider' => null,
                'service_providers' => [
                    'https://sp.example.com/saml' => [
                        'metadata' => 'https://sp.example.com/saml/metadata',
                        'attributes' => [
                            'urn:oid:0.9.2342.19200300.100.1.3' => [
                                'claim' => 'email',
                            ],
                        ],
                    ],
                ],
            ],
        ]);

        // Then
        $declarations = $container->getDefinition(ConfigurationServiceProviders::class);
        static::assertSame('acme', $declarations->getArgument('$tenantSlug'));
        static::assertSame(
            [
                'https://sp.example.com/saml' => [
                    'metadata' => 'https://sp.example.com/saml/metadata',
                    'attributes' => [
                        'urn:oid:0.9.2342.19200300.100.1.3' => [
                            'claim' => 'email',
                            'name_format' => 'uri',
                            'friendly_name' => null,
                        ],
                    ],
                    'metadata_signers' => [],
                    'encrypt_assertions' => false,
                    'signs_authn_requests' => true,
                ],
            ],
            $declarations->getArgument('$definitions'),
        );
    }

    /**
     * spec/saml.md section 5.2
     */
    #[Test]
    public function aServiceProviderOfATenantThatIsNoIdentityProviderIsRefused(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIsOrContains('Service providers are declared for a tenant that is a SAML identity provider: enable "beffroi.saml.identity_provider", or remove "beffroi.saml.service_providers".');

        // When
        self::load([
            'saml' => [
                'service_providers' => [
                    'https://sp.example.com/saml' => [
                        'metadata' => 'https://sp.example.com/saml/metadata',
                    ],
                ],
            ],
        ]);
    }

    /**
     * spec/saml.md S-42, section 5.7
     */
    #[Test]
    public function theUpstreamIdentityProvidersReachTheDeclarationsOfTheTenant(): void
    {
        // When
        $container = self::load([
            'tenant' => [
                'issuer' => 'https://op.test',
                'slug' => 'acme',
            ],
            'saml' => [
                'service_provider' => null,
                'identity_providers' => [
                    'https://idp.acme.example/saml' => [
                        'metadata' => 'https://idp.acme.example/saml/metadata',
                        'domains' => ['acme.example'],
                        'email_attribute' => 'mail',
                        'groups' => [
                            'attribute' => 'groups',
                            'map' => ['member' => 'Members'],
                        ],
                    ],
                ],
            ],
        ]);

        // Then
        $declarations = $container->getDefinition(ConfigurationUpstreamIdentityProviders::class);
        static::assertSame('acme', $declarations->getArgument('$tenantSlug'));
        static::assertSame(
            [
                'https://idp.acme.example/saml' => [
                    'metadata' => 'https://idp.acme.example/saml/metadata',
                    'domains' => ['acme.example'],
                    'email_attribute' => 'mail',
                    'groups' => [
                        'attribute' => 'groups',
                        'map' => ['member' => 'Members'],
                    ],
                    'metadata_signers' => [],
                    'profile' => [],
                    'subject_attribute' => null,
                    'require_encrypted_assertions' => false,
                    'address_parameter' => null,
                ],
            ],
            $declarations->getArgument('$definitions'),
        );
    }

    /**
     * spec/saml.md S-64
     */
    #[Test]
    public function eachDeclaredIdentityProviderHasTheAlgorithmOfItsKeyWired(): void
    {
        // When
        $container = self::load([
            'saml' => [
                'service_provider' => null,
                'identity_providers' => [
                    'https://idp.acme.example/saml' => [
                        'metadata' => 'https://idp.acme.example/saml/metadata',
                        'domains' => ['acme.example'],
                        'email_attribute' => 'mail',
                    ],
                    'https://idp.other.example/saml' => [
                        'metadata' => 'https://idp.other.example/saml/metadata',
                        'domains' => ['other.example'],
                        'email_attribute' => 'mail',
                    ],
                ],
            ],
        ]);

        // Then
        $definition = $container->getDefinition(JoseSamlEncryptionAlgorithms::class);
        $factory = $definition->getFactory();
        static::assertIsCallable($factory);
        $algorithms = $factory($definition->getArgument('$identityProviders'), $definition->getArgument('$serviceProviderEnabled'), new RsaKeyBits());
        static::assertInstanceOf(JoseSamlEncryptionAlgorithms::class, $algorithms);
        static::assertSame(
            ['https://idp.acme.example/saml', 'https://idp.other.example/saml'],
            array_map(static fn (SamlEncryptionAlgorithmInterface $algorithm): string => $algorithm->identityProvider(), $algorithms->all()),
        );
    }

    /**
     * spec/saml.md S-42, section 5.7
     */
    #[Test]
    public function anUpstreamIdentityProviderOfATenantThatIsNoServiceProviderIsRefused(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIsOrContains('Upstream identity providers are declared for a tenant that is a SAML service provider: enable "beffroi.saml.service_provider", or remove "beffroi.saml.identity_providers".');

        // When
        self::load([
            'saml' => [
                'identity_provider' => null,
                'identity_providers' => [
                    'https://idp.acme.example/saml' => [
                        'metadata' => 'https://idp.acme.example/saml/metadata',
                        'domains' => ['acme.example'],
                        'email_attribute' => 'mail',
                    ],
                ],
            ],
        ]);
    }

    /**
     * spec/saml.md S-44
     */
    #[Test]
    public function anUpstreamIdentityProviderWithoutADomainIsRefused(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIs('The path "beffroi.saml.identity_providers.https://idp.acme.example/saml.domains" should have at least 1 element(s) defined.');

        // When
        self::load([
            'saml' => [
                'service_provider' => null,
                'identity_providers' => [
                    'https://idp.acme.example/saml' => [
                        'metadata' => 'https://idp.acme.example/saml/metadata',
                        'domains' => [],
                        'email_attribute' => 'mail',
                    ],
                ],
            ],
        ]);
    }

    /**
     * spec/saml.md S-12, section 7
     *
     * @param array<string, mixed> $saml
     */
    #[Test]
    #[DataProvider('provideSamlSchedules')]
    public function theSamlKeysRotateByASchedule(array $saml, string $stagingDelay, string $age): void
    {
        // When
        $container = self::load([
            'saml' => $saml,
        ]);

        // Then
        static::assertSame(
            [$stagingDelay, $age],
            [
                self::interval($container, 'beffroi.saml.rotation_schedule', 0),
                self::interval($container, 'beffroi.saml.rotation_schedule', 1),
            ],
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function provideSamlSchedules(): iterable
    {
        yield 'a deployment that serves no SAML' => [[], 'PT604800S', 'PT31536000S'];
        yield 'the defaults of the identity provider' => [
            [
                'identity_provider' => null,
            ],
            'PT604800S',
            'PT31536000S',
        ];
        yield 'figures the deployment sets' => [
            [
                'identity_provider' => null,
                'keys' => [
                    'staging_delay' => 1_209_600,
                    'age' => 15_552_000,
                ],
            ],
            'PT1209600S',
            'PT15552000S',
        ];
        yield 'figures set for the service provider alone' => [
            [
                'keys' => [
                    'staging_delay' => 1_209_600,
                    'age' => 15_552_000,
                ],
                'service_provider' => null,
            ],
            'PT1209600S',
            'PT15552000S',
        ];
    }

    /**
     * spec/saml.md S-12
     */
    #[Test]
    public function theMetadataIsHandedItsCacheDurationAndTheStagingDelay(): void
    {
        // When
        $container = self::load([
            'saml' => [
                'identity_provider' => null,
                'keys' => [
                    'staging_delay' => 172_800,
                ],
                'metadata' => [
                    'cache_duration' => 3_600,
                ],
            ],
        ]);

        // Then
        $handler = $container->getDefinition(SamlSection::IDENTITY_PROVIDER_METADATA);
        static::assertSame([3_600, 172_800], [$handler->getArgument('$cacheDuration'), $handler->getArgument('$stagingDelay')]);
    }

    /**
     * spec/saml.md S-12
     */
    #[Test]
    public function aCacheDurationAsLongAsTheStagingDelayIsRefused(): void
    {
        // Then
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessageIsOrContains('The cacheDuration of the metadata, 86400 s, is shorter than the staging delay of a SAML key, 86400 s, or a service provider that honours it meets the next key before its certificate (spec/saml.md S-12).');

        // When
        self::load([
            'saml' => [
                'keys' => [
                    'staging_delay' => 86_400,
                ],
            ],
        ]);
    }

    /**
     * Architecture §3.3
     */
    #[Test]
    public function theSortsOfSecretAreSealedForFourPurposes(): void
    {
        // When
        $container = self::load([]);

        // Then
        $purposes = [EnvelopeSecretSealer::KEPT];
        foreach ([KeysSection::PERSON_SEALER, KeysSection::BACKCHANNEL_SEALER, KeysSection::TOTP_PROVISIONING_SEALER] as $sealer) {
            $purpose = $container->getDefinition($sealer)->getArgument('$purpose');
            static::assertIsString($purpose);
            $purposes[] = $purpose;
        }
        static::assertCount(4, array_unique($purposes));
    }

    /**
     * Architecture §3.3
     */
    #[Test]
    #[DataProvider('provideWhatSealsASortOfSecret')]
    public function eachSortOfSecretIsSealedByTheSealerOfItsPurpose(string $service, string $sealer): void
    {
        // When
        $container = self::load([]);

        // Then
        $argument = $container->getDefinition($service)->getArgument('$sealer');
        static::assertInstanceOf(Reference::class, $argument);
        static::assertSame($sealer, (string) $argument);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideWhatSealsASortOfSecret(): iterable
    {
        yield 'the person of an access token' => [SealedPerson::class, KeysSection::PERSON_SEALER];
        yield 'a backchannel request when it is asked' => [BackchannelAuthenticationHandler::class, KeysSection::BACKCHANNEL_SEALER];
        yield 'a backchannel request when it is answered' => [BackchannelApproval::class, KeysSection::BACKCHANNEL_SEALER];
        yield 'a TOTP being provisioned' => [TotpProvisioningSealer::class, KeysSection::TOTP_PROVISIONING_SEALER];
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function load(array $config, ?ContainerBuilder $container = null): ContainerBuilder
    {
        $container ??= new ContainerBuilder();
        $extension = new BeffroiExtension();
        $extension->load([
            $config
                + [
                    'tenant' => [
                        'issuer' => 'https://op.test',
                    ],
                    'keys' => [
                        'kms' => 'op',
                        'key_id' => 'signing',
                    ],
                ],
        ], $container);

        return $container;
    }

    private static function interval(ContainerBuilder $container, string $service, int|string $argument): string
    {
        $definition = $container->getDefinition($service)->getArgument($argument);
        static::assertInstanceOf(Definition::class, $definition);
        static::assertSame(DateInterval::class, $definition->getClass());
        $factory = $definition->getFactory();
        if ($factory !== null) {
            static::assertIsCallable($factory);
            $built = $factory(...$definition->getArguments());
            static::assertInstanceOf(DateInterval::class, $built);

            return $built->format('PT%sS');
        }
        $spec = $definition->getArgument(0);
        static::assertIsString($spec);

        return $spec;
    }
}
