<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Authorization;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Domain\Authorization\AuthorizationRequest;
use Beffroi\Oidc\Domain\Authorization\CodeChallenge;
use Beffroi\Oidc\Domain\Authorization\Sha256CodeChallengeMethod;
use Beffroi\Oidc\Domain\Authorization\Prompt;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Tests\Fixture\Clients;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Architecture §4.2
 */
final class AuthorizationRequestTest extends TestCase
{
    private Client $client;

    private RedirectUri $redirectUri;

    private AuthorizationRequest $request;

    protected function setUp(): void
    {
        $this->client = Clients::public(Fixtures::tenant());
        $this->redirectUri = new RedirectUri('https://spa.example/callback');
        $this->request = new AuthorizationRequest(
            $this->client,
            $this->redirectUri,
            new Scopes([Scope::openid(), new Scope('profile')]),
            new CodeChallenge('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', new Sha256CodeChallengeMethod()),
            'af0ifjsldkj',
            'n-0S6_WzA2Mj',
            [Prompt::Login],
        );
    }

    #[Test]
    public function itKnowsTheScopesItAsksFor(): void
    {
        // When / Then
        static::assertTrue($this->request->scopes->has(new Scope('profile')));
        static::assertFalse($this->request->scopes->has(new Scope('email')));
    }

    #[Test]
    public function itKnowsThePromptsItAsksFor(): void
    {
        // When / Then
        static::assertTrue($this->request->hasPrompt(Prompt::Login));
        static::assertFalse($this->request->hasPrompt(Prompt::None));
    }

    #[Test]
    public function itsResponseModeIsQuery(): void
    {
        // When / Then
        static::assertSame('query', $this->request->responseMode);
    }

    #[Test]
    public function itHasNoMaxAgeAndNoClaimsUnlessGiven(): void
    {
        // When / Then
        static::assertNull($this->request->maxAge);
        static::assertNull($this->request->claims);
    }

    #[Test]
    public function itKnowsWhereALaterErrorGoes(): void
    {
        // When
        $target = $this->request->redirectTarget();

        // Then
        static::assertSame($this->client, $target->client);
        static::assertSame($this->redirectUri, $target->redirectUri);
        static::assertSame('af0ifjsldkj', $target->state);
    }

    /**
     * OIDC Core §3.1.2.1, beffroi/saml S-49
     */
    #[Test]
    #[DataProvider('provideMaxAges')]
    public function itSaysWhetherASessionExceedsItsMaxAge(?int $maxAge, bool $exceeded): void
    {
        // Given
        $request = new AuthorizationRequest(
            $this->client,
            $this->redirectUri,
            new Scopes([Scope::openid()]),
            new CodeChallenge('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', new Sha256CodeChallengeMethod()),
            'af0ifjsldkj',
            'n-0S6_WzA2Mj',
            maxAge: $maxAge,
        );
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-60 seconds'));

        // When / Then
        static::assertSame($exceeded, $request->maxAgeExceededBy($session, Fixtures::now()));
    }

    /**
     * @return iterable<string, array{?int, bool}>
     */
    public static function provideMaxAges(): iterable
    {
        yield 'a second shorter than the age of the session' => [59, true];
        yield 'the age of the session' => [60, false];
        yield 'a second longer' => [61, false];
        yield 'fourteen digits' => [10_000_000_000_000, false];
        yield 'the longest read' => [999_999_999_999_999_999, false];
        yield 'none' => [null, false];
    }

    /**
     * OIDC Registration §2
     *
     * @param int<0, max> $defaultMaxAge
     */
    #[Test]
    #[DataProvider('provideDefaultMaxAges')]
    public function aRequestThatCarriesNoMaxAgeIsHeldToTheDefaultOfItsClient(int $defaultMaxAge, bool $exceeded): void
    {
        // Given
        $request = $this->requestOf(Clients::public(Fixtures::tenant(), defaultMaxAge: $defaultMaxAge), null);
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-60 seconds'));

        // When / Then
        static::assertSame($exceeded, $request->maxAgeExceededBy($session, Fixtures::now()));
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function provideDefaultMaxAges(): iterable
    {
        yield 'a second shorter than the age of the session' => [59, true];
        yield 'the age of the session' => [60, false];
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    public function theMaxAgeOfARequestOverridesTheDefaultOfItsClient(): void
    {
        // Given
        $request = $this->requestOf(Clients::public(Fixtures::tenant(), defaultMaxAge: 30), 3600);
        $session = Fixtures::session(authenticatedAt: Fixtures::now()->modify('-60 seconds'));

        // When / Then
        static::assertFalse($request->maxAgeExceededBy($session, Fixtures::now()));
    }

    private function requestOf(Client $client, ?int $maxAge): AuthorizationRequest
    {
        return new AuthorizationRequest(
            $client,
            $this->redirectUri,
            new Scopes([Scope::openid()]),
            new CodeChallenge('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', new Sha256CodeChallengeMethod()),
            maxAge: $maxAge,
        );
    }
}
