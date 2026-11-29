<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Consent;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Consent\SharedIdentity;
use Beffroi\Oidc\Bridge\InMemory\InMemoryConsentRepository;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Domain\Consent\Consent;
use Beffroi\Oidc\Domain\Scope\Scope;
use Beffroi\Oidc\Domain\Scope\Scopes;
use Beffroi\Oidc\Tests\Fixture\Clients;
use Beffroi\Oidc\Tests\Fixture\Requests;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

/**
 * OIDC Core §8, RFC 8252 §8.6, decision 0006
 */
final class SharedIdentityTest extends TestCase
{
    private User $alice;

    private InMemoryConsentRepository $consents;

    private SharedIdentity $sharedIdentity;

    protected function setUp(): void
    {
        $this->alice = Fixtures::user();
        $this->consents = new InMemoryConsentRepository();
        $this->sharedIdentity = new SharedIdentity($this->consents);
    }

    #[Test]
    public function aClientDeclaredWithoutConsentIsToldWhoThePersonIs(): void
    {
        // Given
        $client = Clients::appliance($this->alice->tenant, new FakePasswordHasher()->hash(Clients::SECRET));

        // When / Then
        static::assertTrue($this->sharedIdentity->isSharedWith($this->alice, $client));
    }

    /**
     * OIDC Core §3.1.2.4
     */
    #[Test]
    public function aClientThePersonGaveAConsentIsToldWhoSheIs(): void
    {
        // Given
        $client = Clients::public($this->alice->tenant);
        $this->consents->save($this->consentTo($client));

        // When / Then
        static::assertTrue($this->sharedIdentity->isSharedWith($this->alice, $client));
    }

    #[Test]
    public function aClientThePersonNeverGaveAConsentIsToldNothing(): void
    {
        // Given
        $client = Clients::public($this->alice->tenant);

        // When / Then
        static::assertFalse($this->sharedIdentity->isSharedWith($this->alice, $client));
    }

    #[Test]
    public function aClientWhoseConsentThePersonRevokedIsToldNothing(): void
    {
        // Given
        $client = Clients::public($this->alice->tenant);
        $consent = $this->consentTo($client);
        $consent->revoke(Fixtures::now());
        $this->consents->save($consent);

        // When / Then
        static::assertFalse($this->sharedIdentity->isSharedWith($this->alice, $client));
    }

    #[Test]
    public function aConsentToAnotherClientTellsThisOneNothing(): void
    {
        // Given
        $client = Clients::public($this->alice->tenant);
        $this->consents->save($this->consentTo(Clients::public($this->alice->tenant, 'another-spa')));

        // When / Then
        static::assertFalse($this->sharedIdentity->isSharedWith($this->alice, $client));
    }

    /**
     * RFC 8252 §8.6
     *
     * @param callable(User): Client $client
     */
    #[Test]
    #[DataProvider('provideClientsSentBackWhereAnyProgramMayListen')]
    public function aPublicClientThatRegisteredARedirectUriAnyProgramMayReceiveIsToldNothingDespiteAConsent(callable $client): void
    {
        // Given
        $registered = $client($this->alice);
        $this->consents->save($this->consentTo($registered));

        // When / Then
        static::assertFalse($this->sharedIdentity->isSharedWith($this->alice, $registered));
    }

    /**
     * @return iterable<string, array{callable(User): Client}>
     */
    public static function provideClientsSentBackWhereAnyProgramMayListen(): iterable
    {
        yield 'on the loopback interface alone' => [static fn (User $user): Client => Clients::native($user->tenant)];
        yield 'on a private-use scheme, which any application of the device may claim' => [
            static fn (User $user): Client => Clients::public(
                $user->tenant,
                redirectUris: [new RedirectUri('com.example.app:/oauth2redirect/example-provider')],
            ),
        ];
        yield 'on the loopback interface beside HTTPS' => [
            static fn (User $user): Client => Clients::public(
                $user->tenant,
                redirectUris: [new RedirectUri('https://spa.example/callback'), new RedirectUri(Clients::LOOPBACK_REDIRECT_URI)],
            ),
        ];
    }

    /**
     * RFC 8252 §8.6
     *
     * @param callable(User): Client $client
     */
    #[Test]
    #[DataProvider('provideRequestsOfAClientThePersonGaveAConsent')]
    public function aRequestIsToldWhoThePersonIsWhenItsRedirectUriAssuresTheClient(callable $client, string $redirectUri, bool $shared): void
    {
        // Given
        $registered = $client($this->alice);
        $this->consents->save($this->consentTo($registered));
        $request = Requests::authorization($registered, redirectUri: new RedirectUri($redirectUri));

        // When / Then
        static::assertSame($shared, $this->sharedIdentity->isSharedThrough($this->alice, $request));
    }

    /**
     * @return iterable<string, array{callable(User): Client, string, bool}>
     */
    public static function provideRequestsOfAClientThePersonGaveAConsent(): iterable
    {
        $both = static fn (User $user): Client => Clients::public(
            $user->tenant,
            redirectUris: [new RedirectUri('https://spa.example/callback'), new RedirectUri(Clients::LOOPBACK_REDIRECT_URI)],
        );
        yield 'a public client on HTTPS' => [$both, 'https://spa.example/callback', true];
        yield 'a public client on the loopback interface' => [$both, 'http://127.0.0.1:53127/callback', false];
        yield 'a confidential client on the loopback interface' => [
            static fn (User $user): Client => Clients::confidential(
                $user->tenant,
                new FakePasswordHasher()->hash(Clients::SECRET),
                redirectUris: [new RedirectUri(Clients::LOOPBACK_REDIRECT_URI)],
            ),
            Clients::LOOPBACK_REDIRECT_URI,
            true,
        ];
    }

    #[Test]
    public function aRequestOfAClientThePersonNeverGaveAConsentIsToldNothing(): void
    {
        // Given
        $request = Requests::authorization(Clients::public($this->alice->tenant));

        // When / Then
        static::assertFalse($this->sharedIdentity->isSharedThrough($this->alice, $request));
    }

    private function consentTo(Client $client): Consent
    {
        return new Consent(Uuid::v7(), $this->alice, $client, new Scopes([Scope::openid()]), Fixtures::now());
    }
}
