<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use function array_map;
use function base64_encode;
use Beffroi\Oidc\Domain\Client\GrantTypeName;
use Beffroi\Oidc\Domain\Client\Registration\InitialAccessToken;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Port\ClientRepositoryInterface;
use Beffroi\Oidc\Port\InitialAccessTokenRepositoryInterface;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7591, Decision 0009
 */
final class ClientRegistrationTest extends BrowserTestCase
{
    private const string TOKEN = 'a-value-the-tenant-handed-out';

    private const string REDIRECT_URI = 'https://registered.test/callback';

    /**
     * RFC 7591 §3.2.1
     */
    #[Test]
    public function aClientThatPresentsATokenOfTheTenantIsRegistered(): void
    {
        // Given
        $this->issue();

        // When
        $this->register();

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_CREATED, $response->getStatusCode(), self::string($response->getContent()));
        $registered = self::json($response);
        static::assertIsString($registered['client_id']);
        static::assertGreaterThanOrEqual(self::currentSecond()->getTimestamp() - 1, $registered['client_id_issued_at']);
        static::assertSame([self::REDIRECT_URI], $registered['redirect_uris']);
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
        $this->register();

        // Then
        $registered = self::json($this->browser->getResponse());
        static::assertIsString($registered['client_secret']);
        static::assertSame(0, $registered['client_secret_expires_at']);
    }

    /**
     * RFC 7591 §3.2.2, OIDC Registration §2
     */
    #[Test]
    public function aClientThatAsksForItsIdTokensSignedWithoutAKeyOfTheTenantIsRefused(): void
    {
        // Given
        self::signingKey();
        $this->issue();

        // When
        $this->register([
            'redirect_uris' => [self::REDIRECT_URI],
            'id_token_signed_response_alg' => 'ES256',
        ]);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $refusal = self::json($response);
        static::assertSame('invalid_client_metadata', $refusal['error']);
        static::assertIsString($refusal['error_description']);
        static::assertStringEndsWith(
            'would receive its ID tokens signed with ES256, which this tenant holds no active key for.',
            $refusal['error_description'],
        );
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §2.2
     */
    #[Test]
    public function aMemberSentAsNullIsAnsweredWhatTheProviderTakesForIt(): void
    {
        // Given
        $this->issue();

        // When
        $this->register([
            'redirect_uris' => [self::REDIRECT_URI],
            'client_name' => null,
            'grant_types' => null,
            'scope' => null,
            'token_endpoint_auth_method' => null,
        ]);

        // Then
        $registered = self::json($this->browser->getResponse());
        static::assertSame(
            [$registered['client_id'] ?? null, ['authorization_code'], 'openid', 'client_secret_basic'],
            [
                $registered['client_name'] ?? null,
                $registered['grant_types'] ?? null,
                $registered['scope'] ?? null,
                $registered['token_endpoint_auth_method'] ?? null,
            ],
        );
    }

    #[Test]
    public function aPublicClientIsHandedNoSecret(): void
    {
        // Given
        $this->issue();

        // When
        $this->register([
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'none',
        ]);

        // Then
        $registered = self::json($this->browser->getResponse());
        static::assertArrayNotHasKey('client_secret', $registered);
    }

    /**
     * RFC 7591 §2
     */
    #[Test]
    public function theRegisteredClientIsResolvedLikeAnyOther(): void
    {
        // Given
        $this->issue();
        $this->register([
            'redirect_uris' => [self::REDIRECT_URI],
        ]);
        $clientId = self::string(self::json($this->browser->getResponse())['client_id']);

        // When
        self::reload();
        $client = self::service('test.beffroi.clients', ClientRepositoryInterface::class)->findByClientId(self::tenant(), $clientId);

        // Then
        static::assertSame(['authorization_code'], array_map(
            static fn (GrantTypeName $grantType): string => $grantType->value,
            $client?->registration->grantTypes ?? [],
        ));
    }

    /**
     * OIDC Core §3.1
     */
    #[Test]
    public function aClientThatRegisteredItselfSignsAUserInEndToEnd(): void
    {
        // Given
        self::signingKey();
        $this->issue();
        $this->register([
            'redirect_uris' => [self::REDIRECT_URI],
            'scope' => 'openid profile',
        ]);
        $registered = self::json($this->browser->getResponse());
        $clientId = self::string($registered['client_id']);
        $secret = self::string($registered['client_secret']);
        $code = $this->codeAllowedByAlice($clientId);

        // When
        $this->browser->request(
            'POST',
            '/token',
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => self::REDIRECT_URI,
                'code_verifier' => self::CODE_VERIFIER,
            ],
            server: [
                'HTTP_AUTHORIZATION' => 'Basic ' . base64_encode($clientId . ':' . $secret),
            ],
        );

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));
        static::assertIsString(self::json($response)['id_token']);
    }

    /**
     * Decision 0006
     */
    #[Test]
    #[DataProvider('provideUnauthorizedRequests')]
    public function aRequestThatAuthorisesNothingIsRefusedTheSameWay(?string $header, bool $spend, bool $expire, bool $revoke): void
    {
        // Given
        $this->issue(expired: $expire, spent: $spend, revoked: $revoke);

        // When
        $this->post([
            'redirect_uris' => [self::REDIRECT_URI],
        ], $header);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        static::assertSame('invalid_token', self::json($response)['error']);
        static::assertStringStartsWith('Bearer error="invalid_token"', self::string($response->headers->get('WWW-Authenticate')));
    }

    /**
     * @return iterable<string, array{string|null, bool, bool, bool}>
     */
    public static function provideUnauthorizedRequests(): iterable
    {
        yield 'no Authorization header at all' => [null, false, false, false];

        yield 'a value nobody was handed' => ['Bearer a-value-nobody-was-handed', false, false, false];

        yield 'a token already worth nothing' => ['Bearer ' . self::TOKEN, true, false, false];

        yield 'a token that expired' => ['Bearer ' . self::TOKEN, false, true, false];

        yield 'a token the tenant took back' => ['Bearer ' . self::TOKEN, false, false, true];
    }

    /**
     * RFC 7591 §1.2
     */
    #[Test]
    public function aTokenWorthOneRegistrationServesOne(): void
    {
        // Given
        $this->issue();
        $this->register();

        // When
        $this->register();

        // Then
        static::assertSame(Response::HTTP_UNAUTHORIZED, $this->browser->getResponse()->getStatusCode());
    }

    /**
     * RFC 7591 §3.2.2
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideRefusedRegistrations')]
    public function aRegistrationTheTenantDoesNotOfferIsRefused(array $members, string $error, string $named): void
    {
        // Given
        $this->issue();

        // When
        $this->register($members);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        $refusal = self::json($response);
        static::assertSame($error, $refusal['error']);
        static::assertStringContainsString($named, self::string($refusal['error_description']));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function provideRefusedRegistrations(): iterable
    {
        yield 'a scope the tenant hands out no token for' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'scope' => 'openid billing.read',
            ],
            'invalid_client_metadata',
            'billing.read',
        ];

        yield 'a grant the provider does not serve' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'grant_types' => ['password'],
            ],
            'invalid_client_metadata',
            'grant_types',
        ];

        yield 'an authentication method the provider is not wired with' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'token_endpoint_auth_method' => 'client_secret_query',
            ],
            'invalid_client_metadata',
            'token_endpoint_auth_method',
        ];

        yield 'a shape of access token the provider does not write' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'access_token_format' => 'saml',
            ],
            'invalid_client_metadata',
            'access_token_format',
        ];

        yield 'the PKCE exemption of decision 0017, which nothing a client sends grants' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'requires_pkce' => false,
            ],
            'invalid_client_metadata',
            'requires_pkce',
        ];

        yield 'the consent exemption of architecture section 7' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'requires_consent' => false,
            ],
            'invalid_client_metadata',
            'requires_consent',
        ];

        yield 'a public client for a grant served only to a client that authenticates itself (RFC 6749 section 2.1)' => [
            [
                'grant_types' => ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
                'token_endpoint_auth_method' => 'none',
            ],
            'invalid_client_metadata',
            'which requires client authentication, and authenticates with none, which proves nothing',
        ];

        yield 'request objects read unsigned (decision 0012)' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'request_object_signing_alg' => 'none',
            ],
            'invalid_client_metadata',
            'A client does not register "none" as its request_object_signing_alg',
        ];

        yield 'a page of the client served in plain HTTP (OIDC Registration section 2)' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'logo_uri' => 'http://registered.test/logo.png',
            ],
            'invalid_client_metadata',
            'http://registered.test/logo.png',
        ];

        yield 'a redirection URI with a fragment' => [
            [
                'redirect_uris' => ['https://registered.test/callback#here'],
            ],
            'invalid_redirect_uri',
            'must not carry a fragment',
        ];

        yield 'a redirection URI of a private-use scheme without a period (RFC 8252 section 8.4)' => [
            [
                'redirect_uris' => ['myapp:/callback'],
                'token_endpoint_auth_method' => 'none',
            ],
            'invalid_redirect_uri',
            '(RFC 8252 section 8.4, RFC 7595 section 3.8)',
        ];

        yield 'a redirection URI of a private-use scheme with an authority (RFC 8252 section 7.1)' => [
            [
                'redirect_uris' => ['com.example.app://callback'],
                'token_endpoint_auth_method' => 'none',
            ],
            'invalid_redirect_uri',
            '(RFC 8252 section 7.1, RFC 3986 section 3.2)',
        ];

        yield 'a redirection URI of a private-use scheme with a fragment (RFC 6749 section 3.1.2)' => [
            [
                'redirect_uris' => ['com.example.app:/callback#x'],
                'token_endpoint_auth_method' => 'none',
            ],
            'invalid_redirect_uri',
            'must not carry a fragment (RFC 6749 section 3.1.2)',
        ];

        yield 'a redirection URI whose host carries a directive of a policy (RFC 3986 section 3.2.2)' => [
            [
                'redirect_uris' => ['https://registered.test;sandbox/callback'],
            ],
            'invalid_redirect_uri',
            'must name a host of letters, digits, hyphens and dots, or an IP address',
        ];

        yield 'a post-logout redirection URI whose host carries a second policy' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'post_logout_redirect_uris' => ['https://registered.test,sandbox/'],
            ],
            'invalid_redirect_uri',
            'must name a host of letters, digits, hyphens and dots, or an IP address',
        ];

        yield 'a front-channel logout URI whose host carries a directive of a policy' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'frontchannel_logout_uri' => 'https://registered.test;sandbox/frontchannel-logout',
            ],
            'invalid_client_metadata',
            'must name a host of letters, digits, hyphens and dots, or an IP address',
        ];

        yield 'a logo served from a name outside ASCII' => [
            [
                'redirect_uris' => [self::REDIRECT_URI],
                'logo_uri' => 'https://bücher.example/logo.png',
            ],
            'invalid_client_metadata',
            'must name a host of letters, digits, hyphens and dots, or an IP address',
        ];
    }

    /**
     * RFC 7591 §3.1
     */
    #[Test]
    public function aBodyThatIsNoJsonObjectCarriesNoMetadata(): void
    {
        // Given
        $this->issue();

        // When
        $this->browser->request(
            'POST',
            '/register',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_AUTHORIZATION' => 'Bearer ' . self::TOKEN,
            ],
            content: 'not a JSON object',
        );

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertSame(
            'The body of a registration request is a JSON object (RFC 7591 section 3.1).',
            self::json($response)['error_description'],
        );
    }

    /**
     * Decision 0009
     */
    #[Test]
    public function aRegisteredClientIsRefusedWhatADeclaredClientIsRefused(): void
    {
        // Given
        $this->issue();
        $this->register();
        $clientId = self::string(self::json($this->browser->getResponse())['client_id']);
        $this->signIn(self::user('alice'));

        // When
        $registered = $this->askForAScopeNobodyRegistered($clientId, self::REDIRECT_URI);
        $declared = $this->askForAScopeNobodyRegistered('native-app', 'http://127.0.0.1/callback');

        // Then
        static::assertSame($declared, $registered);
        static::assertSame('invalid_scope', $registered['error'] ?? null);
    }

    #[Test]
    public function theDocumentAnnouncesWhereAClientRegisters(): void
    {
        // When
        $this->browser->request('GET', '/.well-known/openid-configuration');

        // Then
        static::assertSame('https://op.test/register', self::json($this->browser->getResponse())['registration_endpoint']);
    }

    private function issue(bool $expired = false, bool $spent = false, bool $revoked = false): InitialAccessToken
    {
        $issuedAt = $expired ? self::currentSecond()->modify('-2 days') : self::currentSecond();
        $token = new InitialAccessToken(
            Uuid::v7(),
            self::tenant(),
            DrawnSecret::digestOf(self::TOKEN),
            'The team that integrates',
            1,
            $issuedAt,
            $issuedAt->modify('+1 day'),
        );
        if ($spent) {
            $token->spend();
        }
        if ($revoked) {
            $token->revoke(self::currentSecond());
        }
        self::service('test.beffroi.initial_access_tokens', InitialAccessTokenRepositoryInterface::class)->save($token);
        self::reload();

        return $token;
    }

    /**
     * @param array<string, mixed>|null $members
     */
    private function register(?array $members = null): void
    {
        $this->post(
            $members ?? [
                'redirect_uris' => [self::REDIRECT_URI],
            ],
            'Bearer ' . self::TOKEN,
        );
    }

    /**
     * @param array<string, mixed> $members
     */
    private function post(array $members, ?string $authorization): void
    {
        $server = [
            'CONTENT_TYPE' => 'application/json',
        ];
        if ($authorization !== null) {
            $server['HTTP_AUTHORIZATION'] = $authorization;
        }
        $this->browser->request('POST', '/register', server: $server, content: json_encode($members, JSON_THROW_ON_ERROR));
    }

    /**
     * RFC 6749 §3.3
     *
     * @return array<string, string>
     */
    private function askForAScopeNobodyRegistered(string $clientId, string $redirectUri): array
    {
        $this->browser->request('GET', '/authorize', self::authorizationParameters($clientId, [
            'redirect_uri' => $redirectUri,
            'scope' => 'openid address',
        ]));
        $query = self::redirectedQuery($this->browser->getResponse());
        unset($query['iss']);

        return $query;
    }

    private function codeAllowedByAlice(string $clientId): string
    {
        $this->signIn(self::user('alice'));
        $this->browser->request('GET', '/authorize', self::authorizationParameters($clientId, [
            'redirect_uri' => self::REDIRECT_URI,
        ]));
        $interaction = self::redirectedInteraction($this->browser->getResponse());
        $this->browser->submit($this->browser->request('GET', '/consent', [
            'interaction' => $interaction,
        ])->selectButton('Allow')->form());

        return self::redirectedQuery($this->browser->getResponse())['code'] ?? static::fail('The client got no code.');
    }
}
