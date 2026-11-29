<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use Beffroi\Oidc\Domain\Client\Registration\InitialAccessToken;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Port\InitialAccessTokenRepositoryInterface;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;

/**
 * RFC 7591 §2, §3.1, §3.2.1
 */
final class RegistrationOfAMemberNotUnderstoodTest extends BrowserTestCase
{
    private const string TOKEN = 'a-value-the-tenant-handed-out';

    #[Test]
    public function aClientThatSendsAMemberNotUnderstoodIsRegisteredWithoutIt(): void
    {
        // Given
        self::service('test.beffroi.initial_access_tokens', InitialAccessTokenRepositoryInterface::class)
            ->save(new InitialAccessToken(
                Uuid::v7(),
                self::tenant(),
                DrawnSecret::digestOf(self::TOKEN),
                'The team that integrates',
                1,
                self::currentSecond(),
                self::currentSecond()->modify('+1 day'),
            ));
        self::reload();

        // When
        $this->browser->request(
            'POST',
            '/register',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_AUTHORIZATION' => 'Bearer ' . self::TOKEN,
            ],
            content: json_encode([
                'redirect_uris' => ['https://client.example.org/callback'],
                'client_name' => 'My Example Client',
                'example_extension_parameter' => 'example_value',
            ], JSON_THROW_ON_ERROR),
        );

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_CREATED, $response->getStatusCode(), self::string($response->getContent()));
        static::assertArrayNotHasKey('example_extension_parameter', self::json($response));
    }
}
