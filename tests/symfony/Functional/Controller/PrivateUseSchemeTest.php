<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * RFC 8252 §7.1
 */
final class PrivateUseSchemeTest extends BrowserTestCase
{
    private const string CLIENT_ID = 'private-use-app';

    private const string REDIRECT_URI = 'com.example.app:/oauth2redirect/example-provider';

    /**
     * RFC 8252 §7.1, RFC 6749 §4.1.2
     */
    #[Test]
    public function theCodeIsSentToThePrivateUseSchemeByARedirection(): void
    {
        // Given
        $this->signIn(self::user('alice'));
        $this->authorize();
        $consent = $this->browser->request('GET', '/consent', [
            'interaction' => self::redirectedInteraction($this->browser->getResponse()),
        ]);

        // When
        $this->browser->submit($consent->selectButton('Allow')->form());

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::REDIRECT_URI . '?code=', self::string($response->headers->get('Location')));
    }

    /**
     * RFC 8252 §8.6
     */
    #[Test]
    public function aSecondRequestShowsTheConsentPageAgain(): void
    {
        // Given
        $this->signIn(self::user('alice'));
        $this->allow();

        // When
        $this->authorize();

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith('/consent?interaction=', self::string($response->headers->get('Location')));
    }

    /**
     * RFC 6749 §3.1.2.3, §4.1.2.1
     */
    #[Test]
    #[DataProvider('provideUrisTheClientDidNotRegister')]
    public function aRedirectUriThatIsNotTheRegisteredOneByteForByteIsRefusedOnAPage(string $redirectUri): void
    {
        // When
        $this->authorize($redirectUri);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode());
        static::assertFalse($response->headers->has('Location'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideUrisTheClientDidNotRegister(): iterable
    {
        yield 'another path' => ['com.example.app:/oauth2redirect/other'];
        yield 'the scheme in capitals' => ['com.example.App:/oauth2redirect/example-provider'];
    }

    /**
     * OAuth 2.0 Form Post Response Mode §2, JARM §2.1
     */
    #[Test]
    #[DataProvider('provideModesThatPostAForm')]
    public function aResponseModeThatPostsAFormIsRefusedByARedirection(string $responseMode): void
    {
        // When
        $this->authorize(responseMode: $responseMode);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertStringStartsWith(self::REDIRECT_URI . '?', self::string($response->headers->get('Location')));
        static::assertSame('invalid_request', self::redirectedQuery($response)['error'] ?? null);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideModesThatPostAForm(): iterable
    {
        yield 'the form post' => ['form_post'];
        yield 'the signed form post' => ['form_post.jwt'];
    }

    private function authorize(string $redirectUri = self::REDIRECT_URI, ?string $responseMode = null): void
    {
        $this->browser->request('GET', '/authorize', self::authorizationParameters(self::CLIENT_ID, [
            'redirect_uri' => $redirectUri,
            'response_mode' => $responseMode,
        ]));
    }

    private function allow(): void
    {
        $this->authorize();
        $consent = $this->browser->request('GET', '/consent', [
            'interaction' => self::redirectedInteraction($this->browser->getResponse()),
        ]);
        $this->browser->submit($consent->selectButton('Allow')->form());
        static::assertStringStartsWith(self::REDIRECT_URI . '?code=', self::string($this->browser->getResponse()->headers->get('Location')));
    }
}
