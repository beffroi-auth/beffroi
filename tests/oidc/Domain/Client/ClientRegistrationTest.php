<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client;

use Beffroi\Core\Tests\Fixture\Algorithms;
use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Client\Certificate\CertificateIdentityInterface;
use Beffroi\Oidc\Domain\Client\Certificate\SubjectDistinguishedName;
use Beffroi\Oidc\Domain\AuthorizationDetails\AuthorizationDetail;
use Beffroi\Oidc\Domain\AuthorizationDetails\AuthorizationDetails;
use Beffroi\Oidc\Domain\Client\ApplicationType\NativeApplication;
use Beffroi\Oidc\Domain\Client\ClientPresentation;
use Beffroi\Oidc\Domain\Client\ClientRegistration;
use Beffroi\Oidc\Domain\Resource\ResourceIndicator;
use Beffroi\Oidc\Domain\Resource\ResourceIndicators;
use Beffroi\Oidc\Domain\Token\TokenAudience;
use Beffroi\Oidc\Domain\Client\ClientAuthenticationMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientJwks;
use Beffroi\Oidc\Domain\Client\ClientUri;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Domain\Client\ResponseFormat;
use Beffroi\Oidc\Domain\Client\SecretBearingMethodInterface;
use Beffroi\Oidc\Domain\Client\RequestUri;
use Beffroi\Oidc\Domain\Ciba\PollDelivery;
use Beffroi\Oidc\Domain\Client\RequestObject\AnyRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\OneRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\RequestObjectSigningInterface;
use Beffroi\Oidc\Domain\Client\RequestObject\UnsignedRequestObjects;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\InvalidRedirectUriException;
use Beffroi\Oidc\Tests\Fixture\ClientAssertions;
use Beffroi\Oidc\Tests\Fixture\AuthorizationDetailTypes;
use Beffroi\Oidc\Tests\Fixture\Certificates;
use Beffroi\Oidc\Tests\Fixture\ClientEncryption;
use Beffroi\Oidc\Tests\Fixture\Clients;
use Beffroi\Oidc\Tests\Fixture\Grants;
use Beffroi\Oidc\Tests\Fixture\Methods;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Beffroi\Oidc\Tests\Fixture\Shapes;
use function array_map;
use function hrtime;
use function range;
use function sprintf;
use function str_repeat;

/**
 * RFC 7591 §2
 */
final class ClientRegistrationTest extends TestCase
{
    /**
     * RFC 8252 §7.1
     */
    private const string PRIVATE_USE = 'com.example.app:/oauth2redirect/example-provider';

    /**
     * RFC 9126 §6
     */
    #[Test]
    public function aClientStartsAnOrdinaryAuthorizationRequestUnlessItSaysOtherwise(): void
    {
        // Given
        $tenant = Fixtures::tenant();
        $hash = new FakePasswordHasher()->hash(Clients::SECRET);

        // When / Then
        static::assertFalse(Clients::confidential($tenant, $hash)->registration->requiresPushedAuthorizationRequests);
        static::assertTrue(Clients::pushingOnly($tenant, $hash)->registration->requiresPushedAuthorizationRequests);
    }

    #[Test]
    public function aClientAllowsItsRegisteredGrantsOnly(): void
    {
        // Given
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET));

        // When / Then
        static::assertTrue($client->registration->allowsGrant(Grants::authorizationCode()));
        static::assertTrue($client->registration->allowsGrant(Grants::refreshToken()));
        static::assertFalse(Clients::public(Fixtures::tenant())->registration->allowsGrant(Grants::refreshToken()));
    }

    #[Test]
    public function aClientAllowsItsRegisteredScopesOnly(): void
    {
        // Given
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET));

        // When / Then
        static::assertSame(['openid', 'profile', 'email'], $client->registration->allowedScopes->values());
        static::assertTrue($client->registration->allowedScopes->has(Scope::openid()));
        static::assertTrue($client->registration->allowedScopes->has(new Scope('email')));
        static::assertFalse($client->registration->allowedScopes->has(new Scope('offline_access')));
    }

    #[Test]
    public function aClientRequiresConsentUnlessRegisteredOtherwise(): void
    {
        // When
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET));

        // Then
        static::assertTrue($client->registration->requiresConsent);
    }

    /**
     * Decision 0008
     */
    #[Test]
    public function aClientRequiresPkceUnlessRegisteredOtherwise(): void
    {
        // When
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET));

        // Then
        static::assertTrue($client->registration->requiresPkce);
    }

    /**
     * Decision 0008
     */
    #[Test]
    public function aConfidentialClientMayBeRegisteredWithoutThePkceRequirement(): void
    {
        // When
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET), requiresPkce: false);

        // Then
        static::assertFalse($client->registration->requiresPkce);
    }

    /**
     * RFC 9449 §5.2, RFC 8705 §3
     */
    #[Test]
    #[DataProvider('provideClientsWhoseTokensAreBoundToTheirCertificate')]
    public function aClientWhoseTokensAreBoundToItsCertificateDoesNotBindThemToADpopKey(
        ClientAuthenticationMethodInterface $method,
        bool $certificateBound,
        ?CertificateIdentityInterface $identity,
    ): void {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "terminal" registers dpop_bound_access_tokens while its tokens are bound to its certificate, by tls_client_certificate_bound_access_tokens or by the mutual TLS it authenticates with, and a token is bound to one thing (RFC 9449 section 5.2, RFC 8705 section 3).');

        // When
        new ClientRegistration(
            'terminal',
            new ClientPresentation('Payment terminal'),
            $method,
            false,
            [new RedirectUri('https://terminal.example/callback')],
            Shapes::jwt(),
            certificateIdentity: $identity,
            requiresCertificateBoundTokens: $certificateBound,
            requiresDpopBoundTokens: true,
        );
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, bool, CertificateIdentityInterface|null}>
     */
    public static function provideClientsWhoseTokensAreBoundToTheirCertificate(): iterable
    {
        yield 'it registers certificate-bound tokens' => [Methods::none(), true, null];

        yield 'it authenticates with mutual TLS' => [Methods::tlsClientAuth(), false, new SubjectDistinguishedName(Certificates::SUBJECT_DN)];
    }

    /**
     * RFC 9700 §2.1.1, Decision 0008
     */
    #[Test]
    public function aPublicClientCannotBeRegisteredWithoutThePkceRequirement(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "spa" is public and must use PKCE (RFC 9700 section 2.1.1): requires_pkce cannot be false.');

        // When
        new ClientRegistration(
            'spa',
            new ClientPresentation('Single page application'),
            Methods::none(),
            false,
            [new RedirectUri('https://spa.example/callback')],
            Shapes::jwt(),
            requiresPkce: false,
        );
    }

    /**
     * RFC 8252 §8.6
     *
     * @param list<string> $redirectUris
     */
    #[Test]
    #[DataProvider('provideRedirectUrisAnyProgramMayReceive')]
    public function aPublicClientSentBackWhereAnyProgramMayListenCannotBeRegisteredWithoutTheConsentRequirement(array $redirectUris, string $unproven): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs(sprintf(
            'The client "app" is public and sends its code to "%s", where any program of the device may receive it: requires_consent cannot be false (RFC 8252 section 8.6).',
            $unproven,
        ));

        // When
        self::registration(Methods::none(), $redirectUris, requiresConsent: false);
    }

    /**
     * @return iterable<string, array{list<string>, string}>
     */
    public static function provideRedirectUrisAnyProgramMayReceive(): iterable
    {
        yield 'the IPv4 loopback interface' => [[Clients::LOOPBACK_REDIRECT_URI], Clients::LOOPBACK_REDIRECT_URI];
        yield 'the IPv6 loopback interface' => [['http://[::1]/callback'], 'http://[::1]/callback'];
        yield 'the loopback interface beside an HTTPS URI' => [
            ['https://app.example/callback', Clients::LOOPBACK_REDIRECT_URI],
            Clients::LOOPBACK_REDIRECT_URI,
        ];
        yield 'a private-use scheme, which any application of the device may claim' => [[self::PRIVATE_USE], self::PRIVATE_USE];
    }

    /**
     * RFC 8252 §8.6
     */
    #[Test]
    #[DataProvider('provideClientsWhoseIdentityIsAssured')]
    public function aClientWhoseIdentityIsAssuredMayBeRegisteredWithoutTheConsentRequirement(
        ClientAuthenticationMethodInterface $method,
        string $redirectUri,
    ): void {
        // When
        $registration = self::registration($method, [$redirectUri], requiresConsent: false);

        // Then
        static::assertFalse($registration->requiresConsent);
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, string}>
     */
    public static function provideClientsWhoseIdentityIsAssured(): iterable
    {
        yield 'a public client sent back to HTTPS' => [Methods::none(), 'https://app.example/callback'];
        yield 'a confidential client sent back to the loopback interface' => [Methods::clientSecretBasic(), Clients::LOOPBACK_REDIRECT_URI];
    }

    /**
     * RFC 8252 §8.6
     */
    #[Test]
    #[DataProvider('provideRedirectionsOfAClient')]
    public function theIdentityOfAClientIsAssuredByItsAuthenticationOrByARedirectUriThatProvesItsRecipient(
        ClientAuthenticationMethodInterface $method,
        string $redirectUri,
        bool $assured,
    ): void {
        // Given
        $registration = self::registration($method, [$redirectUri]);

        // When / Then
        static::assertSame($assured, $registration->identityIsAssuredAt(new RedirectUri($redirectUri)));
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, string, bool}>
     */
    public static function provideRedirectionsOfAClient(): iterable
    {
        yield 'a public client on HTTPS' => [Methods::none(), 'https://app.example/callback', true];
        yield 'a public client on the loopback interface' => [Methods::none(), Clients::LOOPBACK_REDIRECT_URI, false];
        yield 'a public client on the port it was given' => [Methods::none(), 'http://127.0.0.1:53127/callback', false];
        yield 'a confidential client on the loopback interface' => [Methods::clientSecretBasic(), Clients::LOOPBACK_REDIRECT_URI, true];
        yield 'a public client on a private-use scheme' => [Methods::none(), self::PRIVATE_USE, false];
        yield 'a confidential client on a private-use scheme' => [Methods::clientSecretBasic(), self::PRIVATE_USE, true];
    }

    /**
     * RFC 8252 §8.6
     *
     * @param list<string> $redirectUris
     */
    #[Test]
    #[DataProvider('provideRegisteredRedirections')]
    public function theIdentityOfAClientIsAssuredAtEveryRedirectUriWhenNoneLetsAnyProgramReceiveItsCode(
        ClientAuthenticationMethodInterface $method,
        array $redirectUris,
        bool $assured,
    ): void {
        // Given
        $registration = self::registration($method, $redirectUris);

        // When / Then
        static::assertSame($assured, $registration->identityIsAssuredAtEveryRedirectUri());
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, list<string>, bool}>
     */
    public static function provideRegisteredRedirections(): iterable
    {
        yield 'a public client on HTTPS alone' => [Methods::none(), ['https://app.example/callback'], true];
        yield 'a public client on the loopback interface too' => [Methods::none(), ['https://app.example/callback', Clients::LOOPBACK_REDIRECT_URI], false];
        yield 'a public client that registers no redirect URI' => [Methods::none(), [], true];
        yield 'a confidential client on the loopback interface' => [Methods::clientSecretBasic(), [Clients::LOOPBACK_REDIRECT_URI], true];
        yield 'a public client on a private-use scheme too' => [Methods::none(), ['https://app.example/callback', self::PRIVATE_USE], false];
    }

    /**
     * RFC 6749 §3.1.2.3, RFC 8252 §7.1
     */
    #[Test]
    #[DataProvider('provideRequestsOnAPrivateUseScheme')]
    public function aPublicClientIsAnsweredOnItsPrivateUseRedirectUriAsRegisteredAndNowhereElse(string $requested, bool $registered): void
    {
        // Given
        $registration = self::registration(Methods::none(), [self::PRIVATE_USE]);

        // When / Then
        static::assertSame($registered, $registration->hasRedirectUri($requested));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideRequestsOnAPrivateUseScheme(): iterable
    {
        yield 'as registered' => [self::PRIVATE_USE, true];
        yield 'another path' => ['com.example.app:/oauth2redirect/other', false];
        yield 'the scheme in capitals' => ['com.example.App:/oauth2redirect/example-provider', false];
        yield 'an authority in place of the single slash' => ['com.example.app://oauth2redirect/example-provider', false];
    }

    /**
     * RP-Initiated Logout §2, RFC 8252 §7.1
     */
    #[Test]
    #[DataProvider('provideRequestsOnAPrivateUseScheme')]
    public function aPublicClientIsSentBackToItsPrivateUsePostLogoutRedirectUriAsRegisteredAndNowhereElse(string $requested, bool $registered): void
    {
        // Given
        $client = Clients::public(
            Fixtures::tenant(),
            redirectUris: [new RedirectUri('com.example.app:/oauth2redirect/signed-in')],
            postLogoutRedirectUris: [new RedirectUri(self::PRIVATE_USE)],
        );

        // When / Then
        static::assertSame($registered, $client->registration->hasPostLogoutRedirectUri($requested));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientRegistersNoEmptyContact(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "spa" registers no empty contact (OIDC Registration section 2).');

        // When
        new ClientRegistration(
            'spa',
            new ClientPresentation('Single page application', contacts: ['support@rp.example', '']),
            Methods::none(),
            false,
            [new RedirectUri('https://spa.example/callback')],
            Shapes::jwt(),
        );
    }

    /**
     * RFC 6749 §2.1
     */
    #[Test]
    public function aPublicClientHasNoSecret(): void
    {
        // When
        $client = Clients::public(Fixtures::tenant());

        // Then
        static::assertTrue($client->registration->isPublic());
        static::assertNull($client->secret);
        static::assertEquals([Grants::authorizationCode()], $client->registration->grantTypes);
        static::assertSame([Scope::openid()->value], $client->registration->allowedScopes->values());
    }

    /**
     * RFC 6749 §3.1.2.3
     */
    #[Test]
    #[DataProvider('provideRedirectUris')]
    public function itMatchesItsRedirectUrisExactly(string $uri, bool $registered): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant());

        // When / Then
        static::assertSame($registered, $client->registration->hasRedirectUri($uri));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideRedirectUris(): iterable
    {
        yield 'as registered' => ['https://spa.example/callback', true];
        yield 'trailing slash' => ['https://spa.example/callback/', false];
        yield 'different case' => ['https://spa.example/Callback', false];
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    #[DataProvider('provideLoopbackRedirectUris')]
    public function aPublicClientIsAnsweredOnAnyPortOfItsLoopbackRedirectUri(string $uri, bool $registered): void
    {
        // Given
        $client = Clients::native(Fixtures::tenant());

        // When / Then
        static::assertSame($registered, $client->registration->hasRedirectUri($uri));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideLoopbackRedirectUris(): iterable
    {
        yield 'as registered' => [Clients::LOOPBACK_REDIRECT_URI, true];
        yield 'on the port it was given' => ['http://127.0.0.1:53127/callback', true];
        yield 'another path on that port' => ['http://127.0.0.1:53127/other', false];
        yield 'a name in place of the literal' => ['http://localhost:53127/callback', false];
        yield 'a private address' => ['http://192.168.1.10/callback', false];
        yield 'the other literal' => ['http://[::1]:53127/callback', false];
    }

    /**
     * RFC 8252 §8.3
     */
    #[Test]
    #[DataProvider('provideNamesAPublicClientCannotBeSentBackTo')]
    public function aPublicClientInPlainHttpNamesTheLoopbackLiteral(string $value): void
    {
        // Then
        $this->expectException(InvalidRedirectUriException::class);
        $this->expectExceptionMessageIsOrContains('never by a name (RFC 8252 section 8.3)');

        // When
        Clients::public(Fixtures::tenant(), redirectUris: [new RedirectUri($value)]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNamesAPublicClientCannotBeSentBackTo(): iterable
    {
        yield 'localhost' => ['http://localhost/callback'];
        yield 'localhost with a port' => ['http://localhost:53127/callback'];
        yield 'a name under localhost' => ['http://rp.localhost/callback'];
        yield 'another address of the loopback block' => ['http://127.0.0.2/callback'];
    }

    /**
     * RFC 8252 §8.3, RFC 7591 §3.2.2
     */
    #[Test]
    public function aPublicClientInPlainHttpNamesTheLoopbackLiteralAtTheEndOfASessionToo(): void
    {
        // When
        try {
            Clients::public(
                Fixtures::tenant(),
                redirectUris: [new RedirectUri(Clients::LOOPBACK_REDIRECT_URI)],
                postLogoutRedirectUris: [new RedirectUri('http://localhost/after-logout')],
            );
            static::fail('The registration was built.');
        } catch (InvalidRedirectUriException $exception) {
            // Then
            static::assertSame('post_logout_redirect_uris', $exception->member);
            static::assertStringContainsString('never by a name (RFC 8252 section 8.3)', $exception->getMessage());
        }
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideRedirectUrisANativeClientRegisters')]
    public function aNativeClientIsSentBackInPlainHttpToTheLoopbackInterface(string $redirectUri): void
    {
        // When
        $registration = self::native($redirectUri);

        // Then
        static::assertTrue($registration->hasRedirectUri($redirectUri));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRedirectUrisANativeClientRegisters(): iterable
    {
        yield 'localhost' => ['http://localhost:53127/callback'];
        yield 'the IPv4 literal' => ['http://127.0.0.1:53127/callback'];
        yield 'the IPv6 literal' => ['http://[::1]:53127/callback'];
        yield 'a private-use scheme (RFC 8252 section 7.1)' => ['com.example.app:/oauth2redirect/example-provider'];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideRedirectUrisANativeClientDoesNotRegister')]
    public function aNativeClientIsNeverSentBackElsewhere(string $redirectUri): void
    {
        // Then
        $this->expectException(InvalidRedirectUriException::class);
        $this->expectExceptionMessageIs(sprintf(
            'The client "native-app" is a native application and registers "%s": a native client is sent back to a URI of a private-use scheme, or in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).',
            $redirectUri,
        ));

        // When
        self::native($redirectUri);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRedirectUrisANativeClientDoesNotRegister(): iterable
    {
        yield 'a host of its own over HTTPS' => ['https://app.example/callback'];
        yield 'the loopback interface over HTTPS' => ['https://127.0.0.1/callback'];
        yield 'localhost over HTTPS' => ['https://localhost/callback'];
        yield 'a name under localhost' => ['http://app.localhost/callback'];
        yield 'another address of the loopback block' => ['http://127.0.0.2/callback'];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aNativeClientIsRefusedARedirectUriItMayNotRegisterBesideOneItMay(): void
    {
        // Then
        $this->expectException(InvalidRedirectUriException::class);
        $this->expectExceptionMessageIs('The client "native-app" is a native application and registers "https://app.example/callback": a native client is sent back to a URI of a private-use scheme, or in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).');

        // When
        new ClientRegistration(
            'native-app',
            new ClientPresentation('Native application'),
            Methods::clientSecretBasic(),
            true,
            [new RedirectUri('http://127.0.0.1/callback'), new RedirectUri('https://app.example/callback')],
            Shapes::jwt(),
            applicationType: new NativeApplication(),
        );
    }

    /**
     * OIDC Registration §2, RFC 8252 §7.3
     */
    #[Test]
    public function aPublicNativeClientIsSentBackToALoopbackLiteralOnAnyPort(): void
    {
        // Given
        $registration = new ClientRegistration(
            'native-app',
            new ClientPresentation('Native application'),
            Methods::none(),
            false,
            [new RedirectUri('http://127.0.0.1/callback')],
            Shapes::jwt(),
            applicationType: new NativeApplication(),
        );

        // When / Then
        static::assertTrue($registration->hasRedirectUri('http://127.0.0.1:53127/callback'));
    }

    /**
     * OIDC Registration §2, RFC 8252 §7.1
     */
    #[Test]
    public function aPublicNativeClientIsSentBackToAPrivateUseScheme(): void
    {
        // Given
        $registration = new ClientRegistration(
            'native-app',
            new ClientPresentation('Native application'),
            Methods::none(),
            false,
            [new RedirectUri('com.example.app:/oauth2redirect/example-provider')],
            Shapes::jwt(),
            applicationType: new NativeApplication(),
        );

        // When / Then
        static::assertTrue($registration->hasRedirectUri('com.example.app:/oauth2redirect/example-provider'));
    }

    /**
     * RFC 8252 §7.1, OIDC Registration §2
     */
    #[Test]
    public function aWebClientMayBeSentBackToAPrivateUseScheme(): void
    {
        // Given
        $registration = new ClientRegistration(
            'web-app',
            new ClientPresentation('Web application'),
            Methods::clientSecretBasic(),
            true,
            [new RedirectUri('com.example.app:/oauth2redirect/example-provider')],
            Shapes::jwt(),
        );

        // When / Then
        static::assertTrue($registration->hasRedirectUri('com.example.app:/oauth2redirect/example-provider'));
    }

    /**
     * RFC 8252 §8.3, OIDC Registration §2, RFC 7591 §3.2.2
     */
    #[Test]
    public function aPublicNativeClientNamesTheLoopbackLiteralRatherThanLocalhost(): void
    {
        // When
        try {
            new ClientRegistration(
                'native-app',
                new ClientPresentation('Native application'),
                Methods::none(),
                false,
                [new RedirectUri('http://localhost/callback')],
                Shapes::jwt(),
                applicationType: new NativeApplication(),
            );
            static::fail('The registration was built.');
        } catch (InvalidRedirectUriException $exception) {
            // Then
            static::assertSame('redirect_uris', $exception->member);
            static::assertSame(
                'The client "native-app" is public and sends its browser back to "http://localhost/callback" in plain HTTP: a public client registers the loopback interface by its IP literal, 127.0.0.1 or [::1], and never by a name (RFC 8252 section 8.3).',
                $exception->getMessage(),
            );
        }
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aNativeClientMayEndASessionOnAPageOfItsOwn(): void
    {
        // When
        $registration = new ClientRegistration(
            'native-app',
            new ClientPresentation('Native application'),
            Methods::clientSecretBasic(),
            true,
            [new RedirectUri('http://127.0.0.1/callback')],
            Shapes::jwt(),
            postLogoutRedirectUris: [new RedirectUri('https://app.example/signed-out')],
            applicationType: new NativeApplication(),
        );

        // Then
        static::assertTrue($registration->hasPostLogoutRedirectUri('https://app.example/signed-out'));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientNeverRegistersUnsignedAssertions(): void
    {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs('The client "assertions" registers "none" as its token_endpoint_auth_signing_alg, which OIDC Registration section 2 forbids.');

        // When
        self::signingItsAssertions(Methods::clientSecretBasic(), 'none');
    }

    /**
     * OIDC Registration §2
     *
     * @param non-empty-string $algorithm
     */
    #[Test]
    #[DataProvider('provideAlgorithmsAMethodDoesNotVerify')]
    public function aClientSignsItsAssertionsWithAnAlgorithmItsMethodVerifies(
        ClientAuthenticationMethodInterface $method,
        string $algorithm,
        string $message,
    ): void {
        // Then
        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionMessageIs($message);

        // When
        self::signingItsAssertions($method, $algorithm);
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, non-empty-string, string}>
     */
    public static function provideAlgorithmsAMethodDoesNotVerify(): iterable
    {
        yield 'a shared secret for a key' => [
            Methods::privateKeyJwt(),
            'HS256',
            'The client "assertions" authenticates with private_key_jwt, which verifies an assertion signed with RS256, PS256, ES256, EdDSA, and registers "HS256" as its token_endpoint_auth_signing_alg (OIDC Registration section 2).',
        ];
        yield 'a key for a shared secret' => [
            Methods::clientSecretJwt(),
            'RS256',
            'The client "assertions" authenticates with client_secret_jwt, which verifies an assertion signed with HS256, and registers "RS256" as its token_endpoint_auth_signing_alg (OIDC Registration section 2).',
        ];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aClientWhoseMethodSignsNoAssertionKeepsTheAlgorithmItRegistered(): void
    {
        // When
        $registration = self::signingItsAssertions(Methods::clientSecretBasic(), 'ES256');

        // Then
        static::assertSame('ES256', $registration->assertionSigningAlgorithm);
    }

    /**
     * RFC 8252 §8.3
     */
    #[Test]
    #[DataProvider('provideUrisOfALoopbackName')]
    public function aConfidentialClientSentBackToALoopbackNameIsHeldToTheExactUri(string $uri, bool $registered): void
    {
        // Given
        $client = Clients::confidential(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            redirectUris: [new RedirectUri('http://localhost:8000/callback')],
        );

        // When / Then
        static::assertSame($registered, $client->registration->hasRedirectUri($uri));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideUrisOfALoopbackName(): iterable
    {
        yield 'as registered' => ['http://localhost:8000/callback', true];
        yield 'on another port' => ['http://localhost:53127/callback', false];
        yield 'without its port' => ['http://localhost/callback', false];
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    #[DataProvider('provideUrisOfAConfidentialLoopbackClient')]
    public function aConfidentialClientIsAnsweredOnAnyPortOfItsLoopbackRedirectUri(string $uri, bool $registered): void
    {
        // Given
        $client = Clients::confidential(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            redirectUris: [new RedirectUri('http://127.0.0.1:45723/callback')],
        );

        // When / Then
        static::assertSame($registered, $client->registration->hasRedirectUri($uri));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideUrisOfAConfidentialLoopbackClient(): iterable
    {
        yield 'as registered' => ['http://127.0.0.1:45723/callback', true];
        yield 'on the port it was given' => ['http://127.0.0.1:53127/callback', true];
        yield 'without a port' => ['http://127.0.0.1/callback', true];
        yield 'another path on that port' => ['http://127.0.0.1:53127/other', false];
        yield 'a name in place of the literal' => ['http://localhost:53127/callback', false];
        yield 'HTTPS on the literal' => ['https://127.0.0.1:53127/callback', false];
        yield 'the other literal' => ['http://[::1]:53127/callback', false];
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function aPublicClientIsHeldToThePortOfAUriThatIsNotALoopbackOne(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant());

        // When / Then
        static::assertFalse($client->registration->hasRedirectUri('https://spa.example:8443/callback'));
    }

    /**
     * RP-Initiated Logout §2, RFC 8252 §7.3
     */
    #[Test]
    public function aConfidentialClientIsSentBackOnAnyPortOfItsLoopbackPostLogoutRedirectUri(): void
    {
        // Given
        $client = Clients::confidential(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            redirectUris: [new RedirectUri('http://127.0.0.1:45723/callback')],
            postLogoutRedirectUris: [new RedirectUri('http://127.0.0.1:45723/after-logout')],
        );

        // When / Then
        static::assertTrue($client->registration->hasPostLogoutRedirectUri('http://127.0.0.1:53127/after-logout'));
    }

    /**
     * RP-Initiated Logout §2
     */
    #[Test]
    public function aPublicClientIsSentBackOnAnyPortOfItsLoopbackPostLogoutRedirectUri(): void
    {
        // Given
        $client = Clients::native(Fixtures::tenant());

        // When / Then
        static::assertTrue($client->registration->hasPostLogoutRedirectUri('http://127.0.0.1:53127/after-logout'));
        static::assertFalse($client->registration->hasPostLogoutRedirectUri('http://127.0.0.1:53127/callback'));
    }

    /**
     * OIDC RP-Initiated Logout 1.0 §2
     */
    #[Test]
    #[DataProvider('providePostLogoutRedirectUris')]
    public function itMatchesItsPostLogoutRedirectUrisExactly(string $uri, bool $registered): void
    {
        // Given
        $client = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET));

        // When / Then
        static::assertSame($registered, $client->registration->hasPostLogoutRedirectUri($uri));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function providePostLogoutRedirectUris(): iterable
    {
        yield 'as registered' => ['https://demo.localhost/', true];
        yield 'without the trailing slash' => ['https://demo.localhost', false];
        yield 'a redirect URI' => ['https://demo.localhost/login/check', false];
    }

    #[Test]
    public function aClientWithoutPostLogoutRedirectUriMatchesNone(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant());

        // When / Then
        static::assertFalse($client->registration->hasPostLogoutRedirectUri('https://spa.example/'));
    }

    #[Test]
    public function itKeepsEachUriGrantAndScopeOnce(): void
    {
        // When
        $client = new ClientRegistration(
            'twice',
            new ClientPresentation('Twice'),
            Methods::none(),
            false,
            [new RedirectUri('https://rp.example/cb'), new RedirectUri('https://rp.example/cb'), new RedirectUri('https://rp.example/cb2')],
            Shapes::jwt(),
            [new RedirectUri('https://rp.example/'), new RedirectUri('https://rp.example/')],
            [Grants::authorizationCode(), Grants::authorizationCode()],
            new Scopes([new Scope('openid'), new Scope('openid'), new Scope('email')]),
        );

        // Then
        static::assertCount(2, $client->redirectUris);
        static::assertCount(1, $client->postLogoutRedirectUris);
        static::assertEquals([Grants::authorizationCode()], $client->grantTypes);
        static::assertSame(['openid', 'email'], $client->allowedScopes->values());
    }

    #[Test]
    public function theFirstOfTwoEqualUrisIsTheOneKept(): void
    {
        // Given
        $first = new RedirectUri('https://rp.example/cb');

        // When
        $client = new ClientRegistration(
            'twice',
            new ClientPresentation('Twice'),
            Methods::none(),
            false,
            [$first, new RedirectUri('https://rp.example/cb2'), new RedirectUri('https://rp.example/cb')],
            Shapes::jwt(),
        );

        // Then
        static::assertSame($first, $client->redirectUris[0]);
    }

    #[Test]
    public function itKeepsTwentyThousandDistinctUrisAndResourcesInLessThanASecond(): void
    {
        // Given
        $redirectUris = array_map(static fn (int $index): RedirectUri => new RedirectUri('https://rp.example/cb/' . $index), range(1, 20_000));
        $requestUris = array_map(static fn (int $index): RequestUri => new RequestUri('https://rp.example/request/' . $index), range(1, 20_000));
        $resources = self::resources(20_000);

        // When
        $start = hrtime(true);
        $client = new ClientRegistration(
            'many',
            new ClientPresentation('Many'),
            Methods::none(),
            false,
            $redirectUris,
            Shapes::jwt(),
            $redirectUris,
            requestUris: $requestUris,
            resources: $resources,
        );
        $milliseconds = (hrtime(true) - $start) / 1_000_000;

        // Then
        static::assertCount(20_000, $client->redirectUris);
        static::assertCount(20_000, $client->postLogoutRedirectUris);
        static::assertCount(20_000, $client->requestUris);
        static::assertCount(20_000, $client->resources);
        static::assertLessThan(1_000, $milliseconds);
    }

    #[Test]
    public function itKeepsFiftyThousandDistinctAuthorizationDetailTypesInLessThanASecond(): void
    {
        // Given
        $types = array_map(static fn (int $index): string => 'type_' . $index, range(1, 50_000));

        // When
        $start = hrtime(true);
        $client = new ClientRegistration(
            'many',
            new ClientPresentation('Many'),
            Methods::none(),
            false,
            [new RedirectUri('https://rp.example/cb')],
            Shapes::jwt(),
            authorizationDetailsTypes: $types,
        );
        $milliseconds = (hrtime(true) - $start) / 1_000_000;

        // Then
        static::assertCount(50_000, $client->authorizationDetailsTypes);
        static::assertLessThan(1_000, $milliseconds);
    }

    /**
     * @param callable(): ClientRegistration $build
     */
    #[Test]
    #[DataProvider('provideInvalidClients')]
    public function itRefusesAnInconsistentRegistration(callable $build, string $reason): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($reason);

        // When
        $build();
    }

    /**
     * @return iterable<string, array{callable(): ClientRegistration, string}>
     */
    public static function provideInvalidClients(): iterable
    {
        new FakePasswordHasher()->hash(Clients::SECRET);
        $uris = [new RedirectUri('https://rp.example/cb')];

        yield 'empty client id' => [
            static fn (): ClientRegistration => new ClientRegistration('', new ClientPresentation('Name'), Methods::none(), false, $uris, Shapes::jwt()),
            'visible ASCII',
        ];
        yield 'client id with a trailing space' => [
            static fn (): ClientRegistration => new ClientRegistration('demo ', new ClientPresentation('Name'), Methods::none(), false, $uris, Shapes::jwt()),
            'visible ASCII',
        ];
        yield 'client id with a control character' => [
            static fn (): ClientRegistration => new ClientRegistration("de\tmo", new ClientPresentation('Name'), Methods::none(), false, $uris, Shapes::jwt()),
            'visible ASCII',
        ];
        yield 'client id with a line feed behind it' => [
            static fn (): ClientRegistration => new ClientRegistration("demo\n", new ClientPresentation('Name'), Methods::none(), false, $uris, Shapes::jwt()),
            'visible ASCII',
        ];
        yield 'client id beyond ASCII (RFC 6749 appendix A.1)' => [
            static fn (): ClientRegistration => new ClientRegistration('démo', new ClientPresentation('Name'), Methods::none(), false, $uris, Shapes::jwt()),
            'visible ASCII',
        ];
        yield 'client id longer than an act names its client by (decision 0066)' => [
            static fn (): ClientRegistration => new ClientRegistration(
                str_repeat('d', 256),
                new ClientPresentation('Name'),
                Methods::none(),
                false,
                $uris,
                Shapes::jwt(),
            ),
            'longer than the 255 characters an act names its client by',
        ];
        yield 'empty name' => [
            static fn (): ClientRegistration => new ClientRegistration('demo', new ClientPresentation(''), Methods::none(), false, $uris, Shapes::jwt()),
            'has a name',
        ];
        yield 'an introspection response left unsigned (RFC 9701 §5)' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'demo',
                new ClientPresentation('Name'),
                Methods::none(),
                false,
                $uris,
                Shapes::jwt(),
                jwks: ClientEncryption::publishedKeys(),
                introspectionResponse: ResponseFormat::unsigned(ClientEncryption::registration()),
            ),
            'signs every introspection response it answers in a JWT',
        ];
        yield 'client_secret_basic without a secret' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'demo',
                new ClientPresentation('Name'),
                Methods::clientSecretBasic(),
                false,
                $uris,
                Shapes::jwt(),
            ),
            'needs a secret',
        ];
        yield 'client_secret_post without a secret' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'demo',
                new ClientPresentation('Name'),
                Methods::clientSecretPost(),
                false,
                $uris,
                Shapes::jwt(),
            ),
            'needs a secret',
        ];
        yield 'none with a secret (RFC 6749 §2.1)' => [
            static fn (): ClientRegistration => new ClientRegistration('demo', new ClientPresentation('Name'), Methods::none(), true, $uris, Shapes::jwt()),
            'cannot hold a secret',
        ];
        yield 'no grant type' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'demo',
                new ClientPresentation('Name'),
                Methods::none(),
                false,
                $uris,
                Shapes::jwt(),
                [],
                [],
            ),
            'at least one grant type',
        ];
        yield 'no scope' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'demo',
                new ClientPresentation('Name'),
                Methods::none(),
                false,
                $uris,
                Shapes::jwt(),
                [],
                [Grants::authorizationCode()],
                new Scopes([]),
            ),
            'at least one scope',
        ];
        yield 'a resource that is the client itself (RFC 8707 §2, OIDC Core §5.3)' => [
            static fn (): ClientRegistration => new ClientRegistration(
                'https://app.example/',
                new ClientPresentation('Name'),
                Methods::none(),
                false,
                $uris,
                Shapes::jwt(),
                resources: [new ResourceIndicator(Clients::CALENDAR), new ResourceIndicator('https://app.example/')],
            ),
            'names itself among its resources',
        ];
    }

    /**
     * RFC 6749 §2.1
     */
    #[Test]
    #[DataProvider('provideAuthenticationMethods')]
    public function aMethodSaysWhetherItAuthenticatesTheClient(ClientAuthenticationMethodInterface $method, bool $authenticates): void
    {
        // When / Then
        static::assertSame($authenticates, $method->authenticatesClient());
    }

    /**
     * @return iterable<string, array{ClientAuthenticationMethodInterface, bool}>
     */
    public static function provideAuthenticationMethods(): iterable
    {
        yield 'client_secret_basic' => [Methods::clientSecretBasic(), true];
        yield 'client_secret_post' => [Methods::clientSecretPost(), true];
        yield 'private_key_jwt' => [Methods::privateKeyJwt(), true];
        yield 'client_secret_jwt' => [Methods::clientSecretJwt(), true];
        yield 'none' => [Methods::none(), false];
    }

    /**
     * OIDC Core §9
     */
    #[Test]
    public function aClientThatSignsItsAssertionsPublishesItsKeys(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('publishes its keys in "jwks" or behind a "jwks_uri"');

        // When
        new ClientRegistration(
            'key-client',
            new ClientPresentation('Key client'),
            Methods::privateKeyJwt(),
            false,
            [new RedirectUri('https://key.example/callback')],
            Shapes::jwt(),
        );
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aClientPublishesItsKeysOneWayOrTheOther(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('either inline in "jwks" or behind a "jwks_uri", never both');

        // When
        new ClientRegistration(
            'key-client',
            new ClientPresentation('Key client'),
            Methods::privateKeyJwt(),
            false,
            [new RedirectUri('https://key.example/callback')],
            Shapes::jwt(),
            jwks: ClientAssertions::publishedKeys(),
            jwksUri: new ClientUri('https://key.example/jwks'),
        );
    }

    /**
     * RFC 8705 §2.1
     */
    #[Test]
    public function aClientRecognisedByItsCertificateRegistersWhatNamesItInIt(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('registers one of the values of RFC 8705 section 2.1.2');

        // When
        new ClientRegistration(
            'mtls-client',
            new ClientPresentation('Mutual TLS client'),
            Methods::tlsClientAuth(),
            false,
            [new RedirectUri('https://mtls.example/callback')],
            Shapes::jwt(),
        );
    }

    #[Test]
    public function aClientAuthenticatedOtherwiseRegistersNothingOfACertificate(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('registers none of the values of RFC 8705 section 2.1.2');

        // When
        new ClientRegistration(
            'spa',
            new ClientPresentation('Single page application'),
            Methods::none(),
            false,
            [new RedirectUri('https://spa.example/callback')],
            Shapes::jwt(),
            certificateIdentity: new SubjectDistinguishedName('cn=client'),
        );
    }

    /**
     * RFC 8705 §2.2
     */
    #[Test]
    public function aClientAuthenticatedByASelfSignedCertificatePublishesIt(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('publishes its keys in "jwks" or behind a "jwks_uri"');

        // When
        new ClientRegistration(
            'self-signed-client',
            new ClientPresentation('Self-signed client'),
            Methods::selfSignedTlsClientAuth(),
            false,
            [new RedirectUri('https://self-signed.example/callback')],
            Shapes::jwt(),
        );
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aClientMayPublishKeysWithoutAuthenticatingWithThem(): void
    {
        // When
        $client = new ClientRegistration(
            'spa',
            new ClientPresentation('Single page application'),
            Methods::none(),
            false,
            [new RedirectUri('https://spa.example/callback')],
            Shapes::jwt(),
            jwks: ClientAssertions::publishedKeys(),
        );

        // Then
        static::assertInstanceOf(ClientJwks::class, $client->jwks);
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function aRegisteredRequestUriIsMatchedByteForByte(): void
    {
        // Given
        $client = Clients::sendingRequestObjects(Fixtures::tenant(), requestUris: [
            new RequestUri('https://jar.example/request.jwt'),
            new RequestUri('https://jar.example/request.jwt'),
        ]);

        // When / Then
        static::assertCount(1, $client->registration->requestUris);
        static::assertSame('https://jar.example/request.jwt', $client->registration->registeredRequestUri('https://jar.example/request.jwt')?->value);
        static::assertNull($client->registration->registeredRequestUri('https://jar.example/request.jwt?v=2'));
        static::assertNull($client->registration->registeredRequestUri('https://jar.example/Request.jwt'));
    }

    /**
     * RFC 8707 §2
     */
    #[Test]
    public function aRegisteredResourceIsMatchedByteForByte(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant(), resources: [
            new ResourceIndicator(Clients::CALENDAR),
            new ResourceIndicator(Clients::CALENDAR),
        ]);

        // When / Then
        static::assertCount(1, $client->registration->resources);
        static::assertTrue($client->registration->allowsResources(ResourceIndicators::of([Clients::CALENDAR])));
        static::assertFalse($client->registration->allowsResources(ResourceIndicators::of([Clients::CONTACTS])));
        static::assertFalse($client->registration->allowsResources(ResourceIndicators::of([Clients::CALENDAR, Clients::CONTACTS])));
    }

    #[Test]
    public function aClientRegisteredForTwentyThousandResourcesIsAllowedThemInLessThanASecond(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant(), resources: self::resources(20_000));
        $asked = new ResourceIndicators(self::resources(20_000));

        // When
        $start = hrtime(true);
        $allowed = $client->registration->allowsResources($asked);
        $milliseconds = (hrtime(true) - $start) / 1_000_000;

        // Then
        static::assertTrue($allowed);
        static::assertLessThan(1_000, $milliseconds);
    }

    /**
     * RFC 8707 §2
     */
    #[Test]
    public function aClientRegisteredForNoResourceAsksForNone(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant());

        // When / Then
        static::assertFalse($client->registration->allowsResources(ResourceIndicators::of([Clients::CALENDAR])));
    }

    /**
     * RFC 9396 §11
     */
    #[Test]
    public function aRegisteredAuthorizationDetailTypeIsMatchedByteForByte(): void
    {
        // Given
        $client = Clients::confidential(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            authorizationDetailsTypes: [AuthorizationDetailTypes::INVENTED, AuthorizationDetailTypes::INVENTED],
        );

        // When / Then
        static::assertSame([AuthorizationDetailTypes::INVENTED], $client->registration->authorizationDetailsTypes);
        static::assertTrue($client->registration->allowsAuthorizationDetails(AuthorizationDetailTypes::details()));
    }

    /**
     * RFC 9396 §11
     */
    #[Test]
    public function aClientAsksForNoAuthorizationDetailTypeItDidNotRegister(): void
    {
        // Given
        $registered = Clients::confidential(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            authorizationDetailsTypes: [AuthorizationDetailTypes::INVENTED],
        );
        $none = Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET), clientId: 'no-details');
        $other = new AuthorizationDetails([new AuthorizationDetail(AuthorizationDetailTypes::UNSERVED)]);

        // When / Then
        static::assertFalse($registered->registration->allowsAuthorizationDetails($other));
        static::assertSame([], $none->registration->authorizationDetailsTypes);
        static::assertFalse($none->registration->allowsAuthorizationDetails(AuthorizationDetailTypes::details()));
    }

    #[Test]
    public function itRefusesAnEmptyAuthorizationDetailTypeName(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "oidc-demo" registers no empty name in a closed list.');

        // When
        Clients::confidential(Fixtures::tenant(), new FakePasswordHasher()->hash(Clients::SECRET), authorizationDetailsTypes: ['']);
    }

    /**
     * RFC 8707 §2
     *
     * @param list<string> $audience
     */
    #[Test]
    #[DataProvider('provideAudiences')]
    public function aTokenIsAddressedToTheClientOrToAResourceItRegistered(array $audience, bool $addressable): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant(), resources: [new ResourceIndicator(Clients::CALENDAR)]);

        // When / Then
        static::assertSame($addressable, $client->registration->mayBeAddressedTo(new TokenAudience($audience)));
    }

    /**
     * @return iterable<string, array{list<string>, bool}>
     */
    public static function provideAudiences(): iterable
    {
        yield 'the client itself' => [['spa'], true];
        yield 'a registered resource' => [[Clients::CALENDAR], true];
        yield 'another client' => [['other'], false];
        yield 'a resource it did not register' => [[Clients::CONTACTS], false];
        yield 'a registered resource and one it did not register' => [[Clients::CALENDAR, Clients::CONTACTS], false];
    }

    /**
     * RFC 8707 §2
     *
     * @param list<string> $audience
     */
    #[Test]
    #[DataProvider('provideAudiencesOfAClientOfDigits')]
    public function aTokenIsAddressedToAClientOfDigitsAsItIsWritten(array $audience, bool $addressable): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant(), '12');

        // When / Then
        static::assertSame($addressable, $client->registration->mayBeAddressedTo(new TokenAudience($audience)));
    }

    /**
     * @return iterable<string, array{list<string>, bool}>
     */
    public static function provideAudiencesOfAClientOfDigits(): iterable
    {
        yield 'the client itself' => [['12'], true];
        yield 'the client written with a leading zero' => [['012'], false];
    }

    #[Test]
    public function aTokenAddressedToTwentyThousandRegisteredResourcesIsAddressableInLessThanASecond(): void
    {
        // Given
        $client = Clients::public(Fixtures::tenant(), resources: self::resources(20_000));
        $audience = new TokenAudience(array_map(static fn (ResourceIndicator $resource): string => $resource->value, self::resources(20_000)));

        // When
        $start = hrtime(true);
        $addressable = $client->registration->mayBeAddressedTo($audience);
        $milliseconds = (hrtime(true) - $start) / 1_000_000;

        // Then
        static::assertTrue($addressable);
        static::assertLessThan(1_000, $milliseconds);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function aClientRegisteringARequestObjectAlgorithmPublishesItsKeys(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('registers a request_object_signing_alg');

        // When
        new ClientRegistration(
            'jar-client',
            new ClientPresentation('Client that signs its requests'),
            Methods::none(),
            false,
            [new RedirectUri('https://jar.example/callback')],
            Shapes::jwt(),
            requestObjectSigning: new OneRegisteredAlgorithm(Algorithms::es256()),
        );
    }

    /**
     * CIBA Core §4
     */
    #[Test]
    public function aClientThatSignsBackchannelRequestsRegistersAModeTheyAreAnsweredIn(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "jar-client" registers a backchannel_authentication_request_signing_alg and no backchannel token delivery mode, and so makes no backchannel authentication request to sign (CIBA Core section 4).');

        // When
        new ClientRegistration(
            'jar-client',
            new ClientPresentation('Client that signs its requests'),
            Methods::clientSecretBasic(),
            true,
            [new RedirectUri('https://jar.example/callback')],
            Shapes::jwt(),
            jwks: ClientAssertions::publishedKeys(),
            backchannelAuthenticationRequestSigning: Algorithms::es256(),
        );
    }

    /**
     * CIBA Core §4, §7.1.1
     */
    #[Test]
    public function aClientThatSignsItsBackchannelRequestsPublishesItsKeys(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "payment-terminal" registers a backchannel_authentication_request_signing_alg, whose signature is verified against a key of the client, and therefore publishes its keys in "jwks" or behind a "jwks_uri" (CIBA Core section 4).');

        // When
        new ClientRegistration(
            'payment-terminal',
            new ClientPresentation('Payment terminal at the counter'),
            Methods::clientSecretBasic(),
            true,
            [],
            Shapes::jwt(),
            grantTypes: [Grants::ciba()],
            backchannelTokenDeliveryMode: new PollDelivery(),
            backchannelAuthenticationRequestSigning: Algorithms::es256(),
        );
    }

    /**
     * CIBA Core §7.1.1, OIDC Registration §2
     */
    #[Test]
    public function aClientSignsItsBackchannelRequestsWithAnAlgorithmItsRequestObjectsAreReadWith(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "payment-terminal" signs its backchannel authentication requests with "ES256", which its request_object_signing_alg does not accept: a backchannel authentication request is read as a request object, under both (CIBA Core section 7.1.1, OIDC Registration section 2).');

        // When
        new ClientRegistration(
            'payment-terminal',
            new ClientPresentation('Payment terminal at the counter'),
            Methods::clientSecretBasic(),
            true,
            [],
            Shapes::jwt(),
            grantTypes: [Grants::ciba()],
            jwks: ClientAssertions::publishedKeys(),
            requestObjectSigning: new OneRegisteredAlgorithm(Algorithms::rs256()),
            backchannelTokenDeliveryMode: new PollDelivery(),
            backchannelAuthenticationRequestSigning: Algorithms::es256(),
        );
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function aClientSendingUnsignedRequestObjectsPublishesNothing(): void
    {
        // When
        $client = new ClientRegistration(
            'unsigned-client',
            new ClientPresentation('Client that signs nothing'),
            Methods::none(),
            false,
            [new RedirectUri('https://jar.example/callback')],
            Shapes::jwt(),
            requestObjectSigning: new UnsignedRequestObjects(),
        );

        // Then
        static::assertTrue($client->requestObjectSigning->acceptsUnsigned());
    }

    /**
     * RFC 9101 §10.5
     */
    #[Test]
    public function aClientHeldToSignedRequestObjectsRegistersNothingThatReadsThemUnsigned(): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('The client "unsigned-client" has its requests read only from a request object it signed (require_signed_request_object), and therefore registers no request_object_signing_alg under which an unsigned one is read (RFC 9101 section 10.5).');

        // When
        new ClientRegistration(
            'unsigned-client',
            new ClientPresentation('Client that signs nothing'),
            Methods::none(),
            false,
            [new RedirectUri('https://jar.example/callback')],
            Shapes::jwt(),
            requestObjectSigning: new UnsignedRequestObjects(),
            requiresSignedRequestObject: true,
        );
    }

    /**
     * RFC 9101 §10.5, OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideSignedRequestObjectRegistrations')]
    public function aClientHeldToSignedRequestObjectsRegistersWhatReadsThemSigned(RequestObjectSigningInterface $requestObjectSigning): void
    {
        // When
        $client = new ClientRegistration(
            'jar-client',
            new ClientPresentation('Client that signs its requests'),
            Methods::none(),
            false,
            [new RedirectUri('https://jar.example/callback')],
            Shapes::jwt(),
            jwks: ClientAssertions::publishedKeys(),
            requestObjectSigning: $requestObjectSigning,
            requiresSignedRequestObject: true,
        );

        // Then
        static::assertTrue($client->requiresSignedRequestObject);
    }

    /**
     * @return iterable<string, array{RequestObjectSigningInterface}>
     */
    public static function provideSignedRequestObjectRegistrations(): iterable
    {
        yield 'no algorithm, any the provider verifies' => [new AnyRegisteredAlgorithm()];
        yield 'one algorithm' => [new OneRegisteredAlgorithm(Algorithms::es256())];
    }

    /**
     * @param non-empty-string $algorithm
     */
    private static function signingItsAssertions(ClientAuthenticationMethodInterface $method, string $algorithm): ClientRegistration
    {
        return new ClientRegistration(
            'assertions',
            new ClientPresentation('A client that signs its assertions'),
            $method,
            $method instanceof SecretBearingMethodInterface,
            [new RedirectUri('https://assertions.example/callback')],
            Shapes::jwt(),
            jwks: ClientAssertions::publishedKeys(),
            assertionSigningAlgorithm: $algorithm,
        );
    }

    private static function native(string $redirectUri): ClientRegistration
    {
        return new ClientRegistration(
            'native-app',
            new ClientPresentation('Native application'),
            Methods::clientSecretBasic(),
            true,
            [new RedirectUri($redirectUri)],
            Shapes::jwt(),
            applicationType: new NativeApplication(),
        );
    }

    /**
     * @param list<string> $redirectUris
     */
    private static function registration(ClientAuthenticationMethodInterface $method, array $redirectUris, bool $requiresConsent = true): ClientRegistration
    {
        return new ClientRegistration(
            'app',
            new ClientPresentation('Application'),
            $method,
            $method instanceof SecretBearingMethodInterface,
            array_map(static fn (string $uri): RedirectUri => new RedirectUri($uri), $redirectUris),
            Shapes::jwt(),
            requiresConsent: $requiresConsent,
        );
    }

    /**
     * @return list<ResourceIndicator>
     */
    private static function resources(int $count): array
    {
        return array_map(static fn (int $index): ResourceIndicator => new ResourceIndicator('https://api.example/' . $index), range(1, $count));
    }
}
