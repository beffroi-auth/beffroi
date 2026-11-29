<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use function http_build_query;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * RFC 8252 §7.3
 */
final class LoopbackRedirectTest extends BrowserTestCase
{
    private const string PUBLIC = 'native-app';

    private const string CONFIDENTIAL = 'confidential-native-app';

    private const string CONFIDENTIAL_SECRET = 'native-secret-of-at-least-32-characters-long';

    private const string REGISTERED = 'http://127.0.0.1/callback';

    private const string ON_ITS_PORT = 'http://127.0.0.1:53127/callback';

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    #[DataProvider('provideNativeClients')]
    public function aNativeClientIsAnsweredOnThePortItAsksFor(string $clientId): void
    {
        // Given
        $this->signIn(self::user('alice'));

        // When
        $this->allow($clientId, self::ON_ITS_PORT);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::ON_ITS_PORT . '?code=', self::string($response->headers->get('Location')));
        static::assertSame('state-of-the-client', self::redirectedQuery($response)['state']);
    }

    /**
     * RFC 6749 §4.1.3
     */
    #[Test]
    #[DataProvider('provideNativeClients')]
    public function theCodeIsExchangedOnThePortItWasIssuedFor(string $clientId): void
    {
        // Given
        $code = $this->codeFor($clientId, self::ON_ITS_PORT);

        // When
        $this->exchange($clientId, $code, self::ON_ITS_PORT);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));
        static::assertArrayHasKey('access_token', self::json($response));
    }

    /**
     * RFC 6749 §4.1.3
     */
    #[Test]
    #[DataProvider('provideOtherPortsOfTheLoopbackInterface')]
    public function theCodeIsNotExchangedOnAnotherPort(string $clientId, string $redirectUri): void
    {
        // Given
        $code = $this->codeFor($clientId, self::ON_ITS_PORT);

        // When
        $this->exchange($clientId, $code, $redirectUri);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertSame('invalid_grant', self::json($response)['error']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideOtherPortsOfTheLoopbackInterface(): iterable
    {
        yield 'a public client, on another port' => [self::PUBLIC, 'http://127.0.0.1:8080/callback'];
        yield 'a confidential client, on another port' => [self::CONFIDENTIAL, 'http://127.0.0.1:8080/callback'];
        yield 'a confidential client, on the port it registered' => [self::CONFIDENTIAL, 'http://127.0.0.1:45723/callback'];
    }

    /**
     * RFC 8252 §7.3, RFC 6749 §3.1.2.3, RFC 9700 §4.1
     */
    #[Test]
    #[DataProvider('provideRefusedRedirectUris')]
    public function aRedirectUriThatIsNotTheRegisteredOneIsShownToTheUser(string $clientId, string $redirectUri): void
    {
        // Given
        $this->signIn(self::user('alice'));

        // When
        $this->browser->request('GET', $this->authorizationUri($clientId, $redirectUri));

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertFalse($response->headers->has('Location'));
        static::assertStringContainsString('data-error="invalid_request"', self::string($response->getContent()));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideRefusedRedirectUris(): iterable
    {
        foreach (['a public client' => self::PUBLIC, 'a confidential client' => self::CONFIDENTIAL] as $client => $clientId) {
            yield $client . ', another path on the port it was given' => [$clientId, 'http://127.0.0.1:53127/other'];
            yield $client . ', a name in place of the literal' => [$clientId, 'http://localhost:53127/callback'];
            yield $client . ', a private address' => [$clientId, 'http://192.168.1.10/callback'];
            yield $client . ', the other loopback literal' => [$clientId, 'http://[::1]:53127/callback'];
            yield $client . ', HTTPS on the literal' => [$clientId, 'https://127.0.0.1:53127/callback'];
        }
    }

    /**
     * RFC 8252 §7.3
     */
    #[Test]
    public function aClientThatRegisteredHttpsIsHeldToItsPort(): void
    {
        // Given
        $this->signIn(self::user('alice'));

        // When
        $this->browser->request(
            'GET',
            '/authorize?'
                . http_build_query(self::authorizationParameters('oidc-demo', [
                    'redirect_uri' => 'https://demo.test:8443/login/check',
                ])),
        );

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertStringContainsString('data-error="invalid_request"', self::string($response->getContent()));
    }

    #[Test]
    public function aNativeClientIsStillAnsweredOnTheUriItRegistered(): void
    {
        // Given
        $this->signIn(self::user('alice'));

        // When
        $this->allow(self::PUBLIC, self::REGISTERED);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::REGISTERED . '?code=', self::string($response->headers->get('Location')));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNativeClients(): iterable
    {
        yield 'a public client' => [self::PUBLIC];
        yield 'a confidential client' => [self::CONFIDENTIAL];
    }

    private function authorizationUri(string $clientId, string $redirectUri): string
    {
        return '/authorize?'
        . http_build_query(self::authorizationParameters($clientId, [
            'redirect_uri' => $redirectUri,
        ]));
    }

    private function allow(string $clientId, string $redirectUri): void
    {
        $this->browser->request('GET', $this->authorizationUri($clientId, $redirectUri));
        $interaction = self::redirectedInteraction($this->browser->getResponse());
        $consent = $this->browser->request('GET', '/consent', [
            'interaction' => $interaction,
        ]);
        $this->browser->submit($consent->selectButton('Allow')->form());
    }

    private function codeFor(string $clientId, string $redirectUri): string
    {
        self::signingKey();
        $this->signIn(self::user('alice'));
        $this->allow($clientId, $redirectUri);

        return self::redirectedQuery($this->browser->getResponse())['code'] ?? static::fail('The client got no code.');
    }

    private function exchange(string $clientId, string $code, string $redirectUri): void
    {
        $this->browser->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $clientId,
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => self::CODE_VERIFIER,
            ...($clientId === self::CONFIDENTIAL ? ['client_secret' => self::CONFIDENTIAL_SECRET] : []),
        ]);
    }
}
