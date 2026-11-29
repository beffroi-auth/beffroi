<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Ciba;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Ciba\PendingApproval;
use Beffroi\Oidc\Domain\Client\LanguageTagged;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function preg_replace;
use function serialize;
use Symfony\Component\Uid\Uuid;
use function unserialize;

/**
 * CIBA Core §7, RFC 7591 §2.2
 */
final class PendingApprovalTest extends TestCase
{
    #[Test]
    public function itNamesTheClientInTheLanguageOfThePerson(): void
    {
        // Given
        $approval = self::approval(new LanguageTagged('Payment terminal at the counter', [
            'fr' => 'Terminal de paiement au comptoir',
        ]));

        // When / Then
        static::assertSame('Terminal de paiement au comptoir', $approval->clientNameIn('fr'));
    }

    #[Test]
    public function anApprovalQueuedWithoutTheNamesInEachLanguageNamesTheClientWithoutATag(): void
    {
        // Given
        $queued = (string) preg_replace(
            '/^O:(\d+):"([^"]+)":7:\{(.*)s:11:"clientNames";N;\}$/s',
            'O:$1:"$2":6:{$3}',
            serialize(self::approval(null)),
        );

        // When
        $approval = unserialize($queued);

        // Then
        static::assertInstanceOf(PendingApproval::class, $approval);
        static::assertSame('Payment terminal at the counter', $approval->clientNameIn('fr'));
    }

    /**
     * @param LanguageTagged<string>|null $names
     */
    private static function approval(?LanguageTagged $names): PendingApproval
    {
        return new PendingApproval(
            Fixtures::tenant(),
            Uuid::v7(),
            'Payment terminal at the counter',
            null,
            new DateTimeImmutable('2026-09-28T09:05:00+00:00'),
            'https://id.acme.example/approvals',
            $names,
        );
    }
}
