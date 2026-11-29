<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Controller;

use App\Http\ConsentsPage;
use function array_map;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Oidc\Domain\Claims\ClaimNames;
use Beffroi\Oidc\Domain\Consent\Consent;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Port\ActiveConsentsInterface;
use Beffroi\Oidc\Port\ConsentRepositoryInterface;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Uid\Uuid;

/**
 * Architecture §4.3, §5.2
 */
final class AccountConsentsTest extends BrowserTestCase
{
    private const string LEGACY_SECRET = 'legacy-secret-of-at-least-32-characters-long';

    private const string LEGACY_REDIRECT_URI = 'https://legacy.test/callback';

    #[Test]
    public function thePageNeedsASessionOfTheCore(): void
    {
        // When
        $crawler = $this->browser->request('GET', '/account/consents');

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode());
        self::assertInteractionHeaders($response);
        static::assertSame('login_required', $crawler->filter('p[data-error]')->attr('data-error'));
    }

    #[Test]
    public function thePageListsNothingForAUserWhoAllowedNobody(): void
    {
        // Given
        $this->signIn(self::user('alice'));

        // When
        $crawler = $this->consentsPage();

        // Then
        self::assertInteractionHeaders($this->browser->getResponse());
        static::assertCount(1, $crawler->filter('table[data-consents="0"] tr[data-empty]'));
        static::assertCount(0, $crawler->filter('table tbody tr[data-consent]'));
    }

    #[Test]
    public function thePageNamesTheClientTheScopesAndTheDate(): void
    {
        // Given
        $this->allow(self::user('alice'));

        // When
        $crawler = $this->consentsPage();

        // Then
        $row = $crawler->filter('table[data-consents="1"] tr[data-client="native-app"]');
        static::assertCount(1, $row);
        static::assertSame(['openid', 'profile'], $row->filter('li[data-scope]')->extract(['data-scope']));
        static::assertNotSame('', $row->filter('time')->attr('datetime'));
        static::assertSame(
            '/account/consents/' . $row->attr('data-consent') . '/revoke',
            $row->filter('form')->attr('action'),
        );
    }

    #[Test]
    public function takingAConsentBackLeavesTheListEmpty(): void
    {
        // Given
        $this->allow(self::user('alice'));
        $crawler = $this->consentsPage();

        // When
        $this->browser->submit($crawler->selectButton('Revoke access')->form());

        // Then
        static::assertSame('/account/consents', $this->browser->getResponse()->headers->get('Location'));
        static::assertCount(1, $this->browser->followRedirect()->filter('table[data-consents="0"] tr[data-empty]'));
    }

    /**
     * Architecture §4.3
     */
    #[Test]
    public function theClientAsksAfreshOnceItsConsentIsTakenBack(): void
    {
        // Given
        $this->allow(self::user('alice'));
        $this->takeBack();

        // When
        $this->browser->request('GET', '/authorize', self::authorizationParameters());

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_FOUND, $response->getStatusCode());
        static::assertSame('/consent?interaction=' . self::redirectedInteraction($response), $response->headers->get('Location'));
    }

    /**
     * Architecture §4.6
     */
    #[Test]
    public function theAccessTokenOfThatClientNoLongerOpensUserInfo(): void
    {
        // Given
        self::signingKey();
        $this->exchange($this->allow(self::user('alice')));
        $accessToken = self::string(self::json($this->browser->getResponse())['access_token']);
        $this->takeBack();

        // When
        $this->browser->request('GET', '/userinfo', server: [
            'HTTP_AUTHORIZATION' => 'Bearer ' . $accessToken,
        ]);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_UNAUTHORIZED, $response->getStatusCode(), self::string($response->getContent()));
        static::assertStringContainsString('invalid_token', self::string($response->headers->get('WWW-Authenticate')));
    }

    /**
     * RFC 6749 §6
     */
    #[Test]
    public function theRefreshTokenOfThatClientIsRefused(): void
    {
        // Given
        self::signingKey();
        $refreshToken = self::string($this->tokensOfTheLegacyClient()['refresh_token']);
        $this->takeBack();

        // When
        $this->browser->request('POST', '/token', [
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id' => 'legacy-app',
            'client_secret' => self::LEGACY_SECRET,
        ]);

        // Then
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_BAD_REQUEST, $response->getStatusCode(), self::string($response->getContent()));
        static::assertSame('invalid_grant', self::json($response)['error']);
    }

    #[Test]
    public function aConsentOfAnotherUserIsNotFound(): void
    {
        // Given
        $alice = self::user('alice');
        $this->allow($alice);
        $ofAlice = $this->consentOf($alice);
        $this->allow(self::user('bob', 'bob-subject'));
        $token = self::string($this->consentsPage()->filter('input[name="_token"]')->attr('value'));

        // When
        $this->browser->request('POST', '/account/consents/' . $ofAlice->id->toRfc4122() . '/revoke', [
            '_token' => $token,
        ]);

        // Then
        static::assertSame(Response::HTTP_NOT_FOUND, $this->browser->getResponse()->getStatusCode());
        static::assertTrue($this->consentOf($alice)->isActive());
    }

    #[Test]
    public function theFormRefusesAForeignSubmission(): void
    {
        // Given
        $alice = self::user('alice');
        $this->allow($alice);
        $consent = $this->consentOf($alice);

        // When
        $this->browser->request('POST', '/account/consents/' . $consent->id->toRfc4122() . '/revoke', [
            '_token' => 'forged',
        ]);

        // Then
        static::assertSame(Response::HTTP_FORBIDDEN, $this->browser->getResponse()->getStatusCode());
        static::assertTrue($this->consentOf($alice)->isActive());
    }

    /**
     * RFC 6749 §3.3
     */
    #[Test]
    public function theAccessAskedForIsTheOnlyOneRead(): void
    {
        // Given
        $alice = self::user('alice');
        $this->signIn($alice);
        $email = self::consented($alice, 'native-app', ['openid', 'email']);
        self::consented($alice, 'legacy-app', ['openid', 'profile']);

        // When
        $crawler = $this->browser->request('GET', '/account/consents', [
            ConsentsPage::ACCESS => 'scope:email',
        ]);

        // Then
        static::assertSame([(string) $email->id], $crawler->filter('tbody tr[data-consent]')->extract(['data-consent']));
    }

    /**
     * RFC 6749 §3.3, OIDC Core §5.5
     */
    #[Test]
    public function theAccessOfferedIsWhatTheConsentsOfThePersonGrant(): void
    {
        // Given
        $alice = self::user('alice');
        $this->signIn($alice);
        self::consented($alice, 'native-app', ['openid', 'email'], ['given_name']);
        self::consented($alice, 'legacy-app', ['openid', 'profile']);

        // When
        $crawler = $this->consentsPage();

        // Then
        static::assertSame(
            ['', 'scope:email', 'scope:openid', 'scope:profile', 'claim:given_name'],
            $crawler->filter('select[name="access"] option')->extract(['value']),
        );
    }

    #[Test]
    public function theApplicationWhoseNameHoldsWhatWasTypedIsTheOnlyOneRead(): void
    {
        // Given
        $alice = self::user('alice');
        $this->signIn($alice);
        self::consented($alice, 'native-app', ['openid']);
        $legacy = self::consented($alice, 'legacy-app', ['openid']);

        // When
        $crawler = $this->browser->request('GET', '/account/consents', [
            ConsentsPage::APPLICATION => 'legacy',
        ]);

        // Then
        static::assertSame([(string) $legacy->id], $crawler->filter('tbody tr[data-consent]')->extract(['data-consent']));
        static::assertSame('legacy', $crawler->filter('input[name="application"]')->attr('value'));
    }

    /**
     * RFC 7591 §2.2
     */
    #[Test]
    public function theApplicationWhoseNameInTheLanguageOfThePageHoldsWhatWasTypedIsRead(): void
    {
        // Given
        $alice = self::user('alice');
        $clientId = $this->registerClient('https://rp.test/callback', [
            'client_name' => 'Invoices',
            'client_name#fr' => 'Factures',
        ]);
        $this->signIn($alice);
        $invoices = self::consented($alice, $clientId, ['openid']);
        self::consented($alice, 'native-app', ['openid']);

        // When
        $crawler = $this->browser->request(
            'GET',
            '/account/consents',
            [
                ConsentsPage::APPLICATION => 'factures',
            ],
            server: [
                'HTTP_ACCEPT_LANGUAGE' => 'fr',
            ],
        );

        // Then
        static::assertSame([(string) $invoices->id], $crawler->filter('tbody tr[data-consent]')->extract(['data-consent']));
    }

    /**
     * @param list<string> $scopes
     * @param list<string> $claims
     */
    private static function consented(User $user, string $clientId, array $scopes, array $claims = []): Consent
    {
        $consent = new Consent(
            Uuid::v7(),
            self::personAgain($user),
            self::client($clientId),
            new Scopes(array_map(static fn (string $scope): Scope => new Scope($scope), $scopes)),
            self::currentSecond(),
            claims: new ClaimNames($claims),
        );
        self::service('test.beffroi.consents', ConsentRepositoryInterface::class)->save($consent);
        self::reload();

        return $consent;
    }

    /**
     * @param array<string, string|null> $parameters
     */
    private function allow(User $user, string $clientId = 'native-app', array $parameters = []): string
    {
        $this->signIn($user);
        $this->browser->request('GET', '/authorize', self::authorizationParameters($clientId, $parameters));
        $interaction = self::redirectedInteraction($this->browser->getResponse());
        $crawler = $this->browser->request('GET', '/consent', [
            'interaction' => $interaction,
        ]);
        $this->browser->submit($crawler->selectButton('Allow')->form());

        return self::redirectedQuery($this->browser->getResponse())['code'] ?? static::fail('The client got no code.');
    }

    private function takeBack(): void
    {
        $this->browser->submit($this->consentsPage()->selectButton('Revoke access')->form());
        static::assertSame(Response::HTTP_SEE_OTHER, $this->browser->getResponse()->getStatusCode());
    }

    private function exchange(string $code): void
    {
        $this->browser->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => 'http://127.0.0.1/callback',
            'client_id' => 'native-app',
            'code_verifier' => self::CODE_VERIFIER,
        ]);
    }

    /**
     * RFC 6749 §4.1.4, decision 0008
     *
     * @return array<string, mixed>
     */
    private function tokensOfTheLegacyClient(): array
    {
        $code = $this->allow(self::user('alice'), 'legacy-app', [
            'redirect_uri' => self::LEGACY_REDIRECT_URI,
            'code_challenge' => null,
            'code_challenge_method' => null,
        ]);
        $this->browser->request('POST', '/token', [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => self::LEGACY_REDIRECT_URI,
            'client_id' => 'legacy-app',
            'client_secret' => self::LEGACY_SECRET,
        ]);
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));

        return self::json($response);
    }

    private function consentsPage(): Crawler
    {
        $crawler = $this->browser->request('GET', '/account/consents');
        $response = $this->browser->getResponse();
        static::assertSame(Response::HTTP_OK, $response->getStatusCode(), self::string($response->getContent()));

        return $crawler;
    }

    private function consentOf(User $user): Consent
    {
        return (
            self::service('test.beffroi.active_consents', ActiveConsentsInterface::class)->activeOf($user)[0] ?? static::fail('The user has agreed to nothing.')
        );
    }
}
