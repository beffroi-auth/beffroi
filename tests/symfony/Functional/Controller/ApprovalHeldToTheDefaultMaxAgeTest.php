<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use function base64_encode;
use App\Ciba\Conformance\AutomatedApprovalController;
use App\Http\LoginTarget;
use Beffroi\Oidc\Domain\Client\Registration\InitialAccessToken;
use Beffroi\Oidc\Domain\Device\UserCode;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Port\DeviceAuthorizationRecordRepositoryInterface;
use Beffroi\Oidc\Port\InitialAccessTokenRepositoryInterface;
use function http_build_query;
use function json_encode;
use const JSON_THROW_ON_ERROR;
use PHPUnit\Framework\Attributes\Test;
use function sprintf;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;

/**
 * OIDC Registration §2, CIBA Core §7.1, RFC 8628 §3.3
 */
final class ApprovalHeldToTheDefaultMaxAgeTest extends BrowserTestCase
{
    private const string TOKEN = 'a-value-the-tenant-handed-out';

    private const string PASSWORD = 'correct horse battery staple';

    private const int DEFAULT_MAX_AGE = 60;

    /**
     * OIDC Registration §2, CIBA Core §7.1
     */
    #[Test]
    public function aBackchannelApprovalByASessionOlderThanTheDefaultSendsThePersonToTheLogin(): void
    {
        // Given
        $client = $this->register(['urn:openid:params:grant-type:ciba'], [
            'backchannel_token_delivery_mode' => 'poll',
        ]);
        $this->signIn(self::userWithPassword('alice', self::PASSWORD), self::currentSecond()->modify('-2 minutes'));
        $this->askForAlice($client);

        // When
        $this->answerTheBackchannelRequest();

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertSame('/login', $response->headers->get('Location'));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function theLoginPageSaysWhyThePersonSignsInAgain(): void
    {
        // Given
        $client = $this->register(['urn:openid:params:grant-type:ciba'], [
            'backchannel_token_delivery_mode' => 'poll',
        ]);
        $this->signIn(self::userWithPassword('alice', self::PASSWORD), self::currentSecond()->modify('-2 minutes'));
        $this->askForAlice($client);
        $this->answerTheBackchannelRequest();

        // When
        $crawler = $this->browser->request('GET', '/login');

        // Then
        static::assertSame('max_age_exceeded', $crawler->filter('p[data-requirement]')->attr('data-requirement'));
    }

    /**
     * OIDC Registration §2, CIBA Core §7.1
     */
    #[Test]
    public function aBackchannelApprovalByASessionWithinTheDefaultGoesThrough(): void
    {
        // Given
        $client = $this->register(['urn:openid:params:grant-type:ciba'], [
            'backchannel_token_delivery_mode' => 'poll',
        ]);
        $this->signIn(self::userWithPassword('alice', self::PASSWORD));
        $this->askForAlice($client);

        // When
        $this->answerTheBackchannelRequest();

        // Then
        static::assertCount(1, $this->browser->getCrawler()->filter('p[data-answer="approved"]'));
    }

    /**
     * OIDC Registration §2, RFC 8628 §3.3
     */
    #[Test]
    public function aDeviceApprovalByASessionOlderThanTheDefaultSendsThePersonToTheLogin(): void
    {
        // Given
        $client = $this->register(['urn:ietf:params:oauth:grant-type:device_code']);
        $this->browser->request(
            'POST',
            '/device_authorization',
            [
                'scope' => 'openid profile',
            ],
            server: self::credentialsOf($client),
        );
        $userCode = self::string(self::json($this->browser->getResponse())['user_code']);
        $this->signIn(self::userWithPassword('alice', self::PASSWORD), self::currentSecond()->modify('-2 minutes'));
        $crawler = $this->browser->submit($this->browser
            ->request('GET', '/device')
            ->selectButton('Continue')
            ->form([
                'user_code' => $userCode,
            ]));

        // When
        $this->browser->submit($crawler->selectButton('Allow')->form());

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertSame('/login', $response->headers->get('Location'));
    }

    /**
     * OIDC Registration §2, OIDC Core §3.1.2.1
     */
    #[Test]
    public function aBackchannelApprovalHeldToNoSecondGoesThroughOnceThePersonSignedInAgain(): void
    {
        // Given
        $this->signedInAgainForABackchannelRequest();

        // When
        $this->answerTheBackchannelRequest();

        // Then
        static::assertCount(1, $this->browser->getCrawler()->filter('p[data-answer="approved"]'));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function theMomentIsForgottenOnceTheBackchannelRequestIsApproved(): void
    {
        // Given
        $this->signedInAgainForABackchannelRequest();

        // When
        $this->answerTheBackchannelRequest();

        // Then
        static::assertNull($this->readHttpSession()->get(LoginTarget::SIGN_IN_AGAIN_KEY));
    }

    /**
     * OIDC Registration §2, CIBA Core §11
     */
    #[Test]
    public function theMomentIsForgottenOnceTheBackchannelRequestIsRefused(): void
    {
        // Given
        $this->signedInAgainForABackchannelRequest();

        // When
        $this->answerTheBackchannelRequest('Refuse');

        // Then
        static::assertNull($this->readHttpSession()->get(LoginTarget::SIGN_IN_AGAIN_KEY));
    }

    /**
     * OIDC Registration §2, OIDC Core §3.1.2.1, RFC 8628 §3.3
     */
    #[Test]
    public function aDeviceApprovalHeldToNoSecondGoesThroughOnceThePersonSignedInAgain(): void
    {
        // Given
        $crawler = $this->signedInAgainForADeviceRequest($this->userCodeOfADeviceRequestHeldToNoSecond());

        // When
        $this->browser->submit($crawler->selectButton('Allow')->form());

        // Then
        static::assertCount(1, $this->browser->getCrawler()->filter('p[data-answer="approved"]'));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function theMomentIsForgottenOnceTheDeviceRequestIsApproved(): void
    {
        // Given
        $crawler = $this->signedInAgainForADeviceRequest($this->userCodeOfADeviceRequestHeldToNoSecond());

        // When
        $this->browser->submit($crawler->selectButton('Allow')->form());

        // Then
        static::assertNull($this->readHttpSession()->get(LoginTarget::SIGN_IN_AGAIN_KEY));
    }

    /**
     * OIDC Registration §2, RFC 8628 §6.1
     */
    #[Test]
    public function theMomentOfADeviceRequestIsKeptForItsGrantAndNotItsCode(): void
    {
        // Given
        $userCode = $this->userCodeOfADeviceRequestHeldToNoSecond();
        $record = self::service('test.beffroi.device_authorization_requests', DeviceAuthorizationRecordRepositoryInterface::class)
            ->findByUserCodeHash(UserCode::hashOf(UserCode::normalize($userCode))) ?? static::fail('No request holds the code.');

        // When
        $this->sentToSignInAgainForADeviceRequest($userCode);

        // Then
        $kept = $this->readHttpSession()->get(LoginTarget::SIGN_IN_AGAIN_KEY);
        static::assertIsArray($kept);
        static::assertSame($record->grantId->toRfc4122(), $kept['approval'] ?? null);
    }

    /**
     * OIDC Registration §2, CIBA Core §10.1
     */
    #[Test]
    public function theSuiteApprovesForAClientHeldToNoSecond(): void
    {
        // Given
        $client = $this->register(['urn:openid:params:grant-type:ciba'], [
            'backchannel_token_delivery_mode' => 'poll',
            'default_max_age' => 0,
        ]);
        self::userWithPassword('alice', self::PASSWORD);
        $this->browser->request(
            'POST',
            '/backchannel_authentication',
            [
                'scope' => 'openid profile',
                'login_hint' => 'alice-subject',
            ],
            server: self::credentialsOf($client),
        );
        $authRequestId = self::string(self::json($this->browser->getResponse())['auth_req_id']);

        // When
        $this->browser->request('POST', sprintf('/ciba/conformance/approval?%s', http_build_query([
            AutomatedApprovalController::REQUEST_PARAMETER => $authRequestId,
            AutomatedApprovalController::ANSWER_PARAMETER => AutomatedApprovalController::ANSWER_ALLOW,
            AutomatedApprovalController::USERNAME_PARAMETER => 'alice',
            AutomatedApprovalController::PASSWORD_PARAMETER => self::PASSWORD,
        ])));

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));
        static::assertSame(AutomatedApprovalController::ANSWER_ALLOW, self::json($response)['answer']);
    }

    private function signedInAgainForABackchannelRequest(): void
    {
        $client = $this->register(['urn:openid:params:grant-type:ciba'], [
            'backchannel_token_delivery_mode' => 'poll',
            'default_max_age' => 0,
        ]);
        $this->signIn(self::userWithPassword('alice', self::PASSWORD));
        $this->askForAlice($client);
        self::aSecondLater();
        $this->answerTheBackchannelRequest();
        $this->signInAgainOnTheLoginPage();
        static::assertSame('/account/approvals', $this->browser->getResponse()->headers->get('Location'));
        self::aSecondLater();
    }

    private function userCodeOfADeviceRequestHeldToNoSecond(): string
    {
        $client = $this->register(['urn:ietf:params:oauth:grant-type:device_code'], [
            'default_max_age' => 0,
        ]);
        $this->browser->request(
            'POST',
            '/device_authorization',
            [
                'scope' => 'openid profile',
            ],
            server: self::credentialsOf($client),
        );

        return self::string(self::json($this->browser->getResponse())['user_code']);
    }

    private function sentToSignInAgainForADeviceRequest(string $userCode): void
    {
        $this->signIn(self::userWithPassword('alice', self::PASSWORD));
        $crawler = $this->browser->submit($this->browser
            ->request('GET', '/device')
            ->selectButton('Continue')
            ->form([
                'user_code' => $userCode,
            ]));
        self::aSecondLater();
        $this->browser->submit($crawler->selectButton('Allow')->form());
    }

    private function signedInAgainForADeviceRequest(string $userCode): Crawler
    {
        $this->sentToSignInAgainForADeviceRequest($userCode);
        $this->signInAgainOnTheLoginPage();
        $crawler = $this->browser->followRedirect();
        self::aSecondLater();

        return $crawler;
    }

    private function signInAgainOnTheLoginPage(): void
    {
        $crawler = $this->browser->request('GET', '/login');
        $this->browser->submit($crawler
            ->selectButton('Sign in')
            ->form([
                '_username' => 'alice',
                '_password' => self::PASSWORD,
            ]));
    }

    /**
     * @param list<string> $grantTypes
     * @param array<string, string|int> $members
     *
     * @return array{client_id: string, client_secret: string}
     */
    private function register(array $grantTypes, array $members = []): array
    {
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
        $this->browser->request(
            'POST',
            '/register',
            server: [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_AUTHORIZATION' => 'Bearer ' . self::TOKEN,
            ],
            content: json_encode([
                'grant_types' => $grantTypes,
                'token_endpoint_auth_method' => 'client_secret_basic',
                'scope' => 'openid profile',
                'default_max_age' => self::DEFAULT_MAX_AGE,
                ...$members,
            ], JSON_THROW_ON_ERROR),
        );
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_CREATED, $response->getStatusCode(), self::string($response->getContent()));
        $registered = self::json($response);

        return [
            'client_id' => self::string($registered['client_id']),
            'client_secret' => self::string($registered['client_secret']),
        ];
    }

    /**
     * @param array{client_id: string, client_secret: string} $client
     */
    private function askForAlice(array $client): void
    {
        $this->browser->request(
            'POST',
            '/backchannel_authentication',
            [
                'scope' => 'openid profile',
                'login_hint' => 'alice-subject',
            ],
            server: self::credentialsOf($client),
        );
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));
    }

    private function answerTheBackchannelRequest(string $button = 'Allow'): void
    {
        $crawler = $this->browser->request('GET', '/account/approvals');
        $this->browser->submit($crawler->selectButton($button)->form());
    }

    /**
     * @param array{client_id: string, client_secret: string} $client
     *
     * @return array<string, string>
     */
    private static function credentialsOf(array $client): array
    {
        return [
            'HTTP_AUTHORIZATION' => 'Basic ' . base64_encode($client['client_id'] . ':' . $client['client_secret']),
        ];
    }
}
