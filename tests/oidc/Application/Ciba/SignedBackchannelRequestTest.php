<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Application\Ciba;

use function array_values;
use DateInterval;
use DateTimeImmutable;
use Beffroi\Core\Tests\Fixture\Algorithms;
use Beffroi\Core\Tests\Fixture\FakePasswordHasher;
use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Application\Authorization\ResolvedRequestObject;
use Beffroi\Oidc\Application\Ciba\SignedBackchannelRequest;
use Beffroi\Oidc\Bridge\InMemory\InMemoryRequestObjectReplayGuard;
use Beffroi\Oidc\Domain\Authorization\RequestObject;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Token\UnverifiedJwt;
use Beffroi\Oidc\Exception\InvalidRequestException;
use Beffroi\Oidc\Exception\LogicException;
use Beffroi\Oidc\Tests\Fixture\ClientAssertions;
use Beffroi\Oidc\Tests\Fixture\Clients;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * CIBA Core §7.1.1
 */
final class SignedBackchannelRequestTest extends TestCase
{
    /**
     * RFC 9101 §4
     */
    #[Test]
    public function anObjectWithoutAnExpIsAnEndpointWiredWithoutTheResolver(): void
    {
        // Given
        $tenant = Fixtures::tenant();
        $client = Clients::backchannel($tenant, new FakePasswordHasher()->hash(Clients::SECRET));
        $rule = new SignedBackchannelRequest(new InMemoryRequestObjectReplayGuard(), new DateInterval('PT30S'));
        $object = new RequestObject(
            new UnverifiedJwt(
                'header.payload.signature',
                [
                    'alg' => 'ES256',
                ],
                [
                    'iat' => 1_774_512_000,
                    'jti' => 'b2f1c0a9-8e7d-4c6b-9a5f-0d1e2f3a4b5c',
                ],
            ),
        );

        // Then
        $this->expectException(LogicException::class);
        $this->expectExceptionMessageIs('A signed request object reaches this rule validated, and an exp is one of the claims that were asked of it (RFC 9101 section 4).');

        // When
        $rule->accept(new ResolvedRequestObject($object, []), $client);
    }

    /**
     * CIBA Core §7.1.1, RFC 9101 §4
     */
    #[Test]
    public function itRemembersASignedRequestUntilTheLastInstantItWouldBeAccepted(): void
    {
        // Given
        $tenant = Fixtures::tenant();
        $client = Clients::backchannel($tenant, new FakePasswordHasher()->hash(Clients::SECRET));
        $replays = new InMemoryRequestObjectReplayGuard();
        $rule = new SignedBackchannelRequest($replays, new DateInterval('PT30S'));
        $object = new RequestObject(
            new UnverifiedJwt(
                'header.payload.signature',
                [
                    'alg' => 'ES256',
                ],
                [
                    'iat' => 1_774_512_000,
                    'exp' => 1_774_512_300,
                    'jti' => 'b2f1c0a9-8e7d-4c6b-9a5f-0d1e2f3a4b5c',
                ],
            ),
        );

        // When
        $rule->accept(new ResolvedRequestObject($object, []), $client);

        // Then
        static::assertEquals([new DateTimeImmutable('@1774512330')], array_values($replays->seen));
    }

    /**
     * CIBA Core §4, §7.1.1
     */
    #[Test]
    public function aRequestSignedWithAnotherAlgorithmThanTheOneItsClientRegisteredIsRefused(): void
    {
        // Given
        $client = self::signingWithEs256();
        $rule = new SignedBackchannelRequest(new InMemoryRequestObjectReplayGuard(), new DateInterval('PT30S'));

        // Then
        $this->expectException(InvalidRequestException::class);
        $this->expectExceptionMessageIs('invalid_request: A signed backchannel authentication request of this client is signed with the algorithm it registered in backchannel_authentication_request_signing_alg (CIBA Core section 4).');

        // When
        $rule->accept(new ResolvedRequestObject(self::signedWith('RS256'), []), $client);
    }

    /**
     * CIBA Core §4, §7.1.1
     */
    #[Test]
    public function aRequestSignedWithTheAlgorithmItsClientRegisteredIsAccepted(): void
    {
        // Given
        $client = self::signingWithEs256();
        $replays = new InMemoryRequestObjectReplayGuard();
        $rule = new SignedBackchannelRequest($replays, new DateInterval('PT30S'));

        // When
        $rule->accept(new ResolvedRequestObject(self::signedWith('ES256'), []), $client);

        // Then
        static::assertCount(1, $replays->seen);
    }

    /**
     * CIBA Core §4, decision 0006
     */
    #[Test]
    public function aClientThatRegisteredASigningAlgorithmIsRefusedARequestThatIsNotSigned(): void
    {
        // Given
        $rule = new SignedBackchannelRequest(new InMemoryRequestObjectReplayGuard(), new DateInterval('PT30S'));

        // Then
        $this->expectException(InvalidRequestException::class);
        $this->expectExceptionMessageIs('invalid_request: This client makes a backchannel authentication request signed with the algorithm it registered in backchannel_authentication_request_signing_alg, and no other way (CIBA Core section 4).');

        // When
        $rule->accept(null, self::signingWithEs256());
    }

    /**
     * CIBA Core §7.1.1
     */
    #[Test]
    public function aRequestRefusedForItsAlgorithmLeavesItsJtiToTheRequestSignedAsRegistered(): void
    {
        // Given
        $client = self::signingWithEs256();
        $replays = new InMemoryRequestObjectReplayGuard();
        $rule = new SignedBackchannelRequest($replays, new DateInterval('PT30S'));
        try {
            $rule->accept(new ResolvedRequestObject(self::signedWith('RS256'), []), $client);
        } catch (InvalidRequestException) {
        }

        // When
        $rule->accept(new ResolvedRequestObject(self::signedWith('ES256'), []), $client);

        // Then
        static::assertCount(1, $replays->seen);
    }

    private static function signingWithEs256(): Client
    {
        return Clients::backchannel(
            Fixtures::tenant(),
            new FakePasswordHasher()->hash(Clients::SECRET),
            jwks: ClientAssertions::publishedKeys(),
            backchannelAuthenticationRequestSigning: Algorithms::es256(),
        );
    }

    private static function signedWith(string $algorithm): RequestObject
    {
        return new RequestObject(
            new UnverifiedJwt(
                'header.payload.signature',
                [
                    'alg' => $algorithm,
                ],
                [
                    'iat' => 1_774_512_000,
                    'exp' => 1_774_512_300,
                    'jti' => 'b2f1c0a9-8e7d-4c6b-9a5f-0d1e2f3a4b5c',
                ],
            ),
        );
    }
}
