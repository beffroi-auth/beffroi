<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Client\RequestObject;

use Beffroi\Core\Domain\Key\SignatureAlgorithmInterface;
use Beffroi\Core\Tests\Fixture\Algorithms;
use Beffroi\Oidc\Domain\Client\RequestObject\AnyRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\OneRegisteredAlgorithm;
use Beffroi\Oidc\Domain\Client\RequestObject\RequestObjectSigningInterface;
use Beffroi\Oidc\Domain\Client\RequestObject\UnsignedRequestObjects;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class RequestObjectSigningTest extends TestCase
{
    private const array WIRED = ['RS256', 'PS256', 'ES256', 'EdDSA'];

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideRegistrations')]
    public function aRegistrationAcceptsTheAlgorithmsItNames(RequestObjectSigningInterface $registration, ?string $algorithm, bool $accepted): void
    {
        // When / Then
        static::assertSame($accepted, $registration->accepts($algorithm, self::WIRED));
    }

    /**
     * @return iterable<string, array{RequestObjectSigningInterface, string|null, bool}>
     */
    public static function provideRegistrations(): iterable
    {
        yield 'nothing registered, an algorithm the provider verifies' => [new AnyRegisteredAlgorithm(), 'PS256', true];
        yield 'nothing registered, an algorithm nothing verifies' => [new AnyRegisteredAlgorithm(), 'HS256', false];
        yield 'nothing registered, no algorithm at all' => [new AnyRegisteredAlgorithm(), null, false];
        yield 'nothing registered, an unsigned object' => [new AnyRegisteredAlgorithm(), 'none', false];
        yield 'ES256 registered, ES256' => [new OneRegisteredAlgorithm(Algorithms::es256()), 'ES256', true];
        yield 'ES256 registered, another wired algorithm' => [new OneRegisteredAlgorithm(Algorithms::es256()), 'PS256', false];
        yield 'ES256 registered, an unsigned object' => [new OneRegisteredAlgorithm(Algorithms::es256()), 'none', false];
        yield 'none registered, an unsigned object' => [new UnsignedRequestObjects(), 'none', true];
        yield 'none registered, a signed object' => [new UnsignedRequestObjects(), 'ES256', false];
        yield 'none registered, no algorithm at all' => [new UnsignedRequestObjects(), null, false];
    }

    /**
     * Decision 0006
     */
    #[Test]
    public function anAlgorithmNothingVerifiesAnyMoreIsRefusedForTheClientThatRegisteredIt(): void
    {
        // Given
        $registration = new OneRegisteredAlgorithm(Algorithms::rs256());

        // When / Then
        static::assertFalse($registration->accepts('RS256', ['PS256', 'ES256', 'EdDSA']));
    }

    /**
     * OIDC Registration §2
     */
    #[Test]
    #[DataProvider('provideRegistrationShapes')]
    public function aRegistrationSaysWhatItNeedsAndWhatItAccepts(RequestObjectSigningInterface $registration, bool $unsigned, bool $needsKeys): void
    {
        // When / Then
        static::assertSame($unsigned, $registration->acceptsUnsigned());
        static::assertSame($needsKeys, $registration->needsPublishedKeys());
    }

    /**
     * @return iterable<string, array{RequestObjectSigningInterface, bool, bool}>
     */
    public static function provideRegistrationShapes(): iterable
    {
        yield 'nothing registered' => [new AnyRegisteredAlgorithm(), false, false];
        yield 'an algorithm registered' => [new OneRegisteredAlgorithm(Algorithms::es256()), false, true];
        yield 'none registered' => [new UnsignedRequestObjects(), true, false];
    }

    /**
     * OIDC Registration §2, CIBA Core §7.1.1
     */
    #[Test]
    #[DataProvider('provideAlgorithmsObjectsAreSignedWith')]
    public function aRegistrationSaysWhetherAnObjectSignedWithAWiredAlgorithmIsRead(
        RequestObjectSigningInterface $registration,
        SignatureAlgorithmInterface $algorithm,
        bool $read,
    ): void {
        // When / Then
        static::assertSame($read, $registration->readsObjectsSignedWith($algorithm));
    }

    /**
     * @return iterable<string, array{RequestObjectSigningInterface, SignatureAlgorithmInterface, bool}>
     */
    public static function provideAlgorithmsObjectsAreSignedWith(): iterable
    {
        yield 'nothing registered' => [new AnyRegisteredAlgorithm(), Algorithms::rs256(), true];
        yield 'ES256 registered, ES256' => [new OneRegisteredAlgorithm(Algorithms::es256()), Algorithms::es256(), true];
        yield 'ES256 registered, another algorithm' => [new OneRegisteredAlgorithm(Algorithms::es256()), Algorithms::rs256(), false];
        yield 'none registered' => [new UnsignedRequestObjects(), Algorithms::es256(), false];
    }
}
