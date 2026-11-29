<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * RFC 8252 §8.6
 */
final class ConsentOnTheLoopbackInterfaceTest extends BrowserTestCase
{
    private const string NATIVE = 'native-app';

    private const string FIRST_PORT = 'http://127.0.0.1:53127/callback';

    private const string SECOND_PORT = 'http://127.0.0.1:53128/callback';

    private const string ON_HTTPS = 'consent-app';

    private const string HTTPS_REDIRECT_URI = 'https://consent.test/callback';

    /**
     * RFC 8252 §8.6
     */
    #[Test]
    public function aSecondRequestOfAPublicClientOnTheLoopbackInterfaceShowsTheConsentPageAgain(): void
    {
        // Given
        $this->signIn(self::user('alice'));
        $this->allow(self::NATIVE, self::FIRST_PORT);

        // When
        $this->authorize(self::NATIVE, self::SECOND_PORT);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith('/consent?interaction=', self::string($response->headers->get('Location')));
    }

    /**
     * RFC 8252 §8.6, OIDC Core §3.1.2.6
     */
    #[Test]
    public function promptNoneOnASecondRequestOfAPublicClientOnTheLoopbackInterfaceIsAnsweredConsentRequired(): void
    {
        // Given
        $this->signIn(self::user('alice'));
        $this->allow(self::NATIVE, self::FIRST_PORT);

        // When
        $this->authorize(self::NATIVE, self::SECOND_PORT, 'none');

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::SECOND_PORT . '?', self::string($response->headers->get('Location')));
        static::assertSame('consent_required', self::redirectedQuery($response)['error'] ?? null);
    }

    /**
     * RFC 8252 §8.6
     */
    #[Test]
    public function aSecondRequestOfAPublicClientOnItsHttpsRedirectUriTakesTheConsentInForce(): void
    {
        // Given
        $this->signIn(self::user('alice'));
        $this->allow(self::ON_HTTPS, self::HTTPS_REDIRECT_URI);

        // When
        $this->authorize(self::ON_HTTPS, self::HTTPS_REDIRECT_URI);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::HTTPS_REDIRECT_URI . '?code=', self::string($response->headers->get('Location')));
    }

    private function authorize(string $clientId, string $redirectUri, ?string $prompt = null): void
    {
        $this->browser->request('GET', '/authorize', self::authorizationParameters($clientId, [
            'redirect_uri' => $redirectUri,
            'prompt' => $prompt,
        ]));
    }

    private function allow(string $clientId, string $redirectUri): void
    {
        $this->authorize($clientId, $redirectUri);
        $consent = $this->browser->request('GET', '/consent', [
            'interaction' => self::redirectedInteraction($this->browser->getResponse()),
        ]);
        $this->browser->submit($consent->selectButton('Allow')->form());
        static::assertStringStartsWith($redirectUri . '?code=', self::string($this->browser->getResponse()->headers->get('Location')));
    }
}
