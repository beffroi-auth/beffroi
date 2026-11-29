<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Http;

use App\Http\InteractionPages;
use App\Http\LoginTarget;
use Beffroi\Oidc\Domain\Interaction\LoginRequirement;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Twig\Environment;

/**
 * OIDC Registration §2
 */
final class LoginTargetTest extends TestCase
{
    private const string ASKED_AT = '2026-10-10T12:00:00+00:00';

    #[Test]
    public function theMomentAPersonWasSentToSignInAgainIsReadBackForThatApproval(): void
    {
        // Given
        $httpSession = self::httpSession();
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // When
        $askedAt = self::loginTarget()->askedToSignInAgainAt($httpSession, 'an-approval');

        // Then
        static::assertEquals(new DateTimeImmutable(self::ASKED_AT), $askedAt);
    }

    #[Test]
    public function theMomentIsReadForNoOtherApproval(): void
    {
        // Given
        $httpSession = self::httpSession();
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // When / Then
        static::assertNull(self::loginTarget()->askedToSignInAgainAt($httpSession, 'another-approval'));
    }

    #[Test]
    public function theMomentOutlivesThePageWaitingForTheLogin(): void
    {
        // Given
        $httpSession = self::httpSession();
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // When
        self::loginTarget()->forget($httpSession);

        // Then
        static::assertEquals(new DateTimeImmutable(self::ASKED_AT), self::loginTarget()->askedToSignInAgainAt($httpSession, 'an-approval'));
    }

    #[Test]
    public function theMomentIsForgottenOnceItsApprovalIsAnswered(): void
    {
        // Given
        $httpSession = self::httpSession();
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // When
        self::loginTarget()->forgetAskedToSignInAgain($httpSession, 'an-approval');

        // Then
        static::assertNull(self::loginTarget()->askedToSignInAgainAt($httpSession, 'an-approval'));
    }

    #[Test]
    public function anotherApprovalAnsweredLeavesTheMomentInPlace(): void
    {
        // Given
        $httpSession = self::httpSession();
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // When
        self::loginTarget()->forgetAskedToSignInAgain($httpSession, 'another-approval');

        // Then
        static::assertEquals(new DateTimeImmutable(self::ASKED_AT), self::loginTarget()->askedToSignInAgainAt($httpSession, 'an-approval'));
    }

    #[Test]
    public function aPersonSentToSignInAgainIsToldTheSessionIsTooOld(): void
    {
        // Given
        $httpSession = self::httpSession();

        // When
        self::loginTarget()->sendToSignInAgain($httpSession, 'a_route', [], 'an-approval', new DateTimeImmutable(self::ASKED_AT));

        // Then
        static::assertSame(LoginRequirement::MaxAgeExceeded, self::loginTarget()->pendingRequirement($httpSession));
    }

    private static function loginTarget(): LoginTarget
    {
        $urls = static::createStub(UrlGeneratorInterface::class);
        $urls->method('generate')->willReturn('/login');

        return new LoginTarget(new InteractionPages(static::createStub(Environment::class), $urls));
    }

    private static function httpSession(): SessionInterface
    {
        return new Session(new MockArraySessionStorage());
    }
}
