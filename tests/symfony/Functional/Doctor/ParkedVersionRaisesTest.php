<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctor;

use App\Doctor\Finding;
use App\Doctor\ParkedVersionRaises;
use App\Message\RaiseTheVersionsOfGroups;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\Transport\TransportInterface;
use Symfony\Component\Uid\Uuid;

/**
 * P-14 of the SCIM module, on the failure transport of this kernel, which lists what it holds.
 */
final class ParkedVersionRaisesTest extends KernelTestCase
{
    #[Test]
    public function aFailureTransportThatHoldsNoRaiseIsGreen(): void
    {
        // When
        $finding = self::finding();

        // Then
        static::assertSame([true, ['No raise of a version waits in the failure transport.']], [$finding->green, $finding->lines]);
    }

    #[Test]
    public function aRaiseThatRanOutOfItsAttemptsIsNamedWithWhatItCostsAndWhatToDo(): void
    {
        // Given
        $failed = self::getContainer()->get('messenger.transport.failed');
        static::assertInstanceOf(TransportInterface::class, $failed);
        $failed->send(new Envelope(new RaiseTheVersionsOfGroups([Uuid::v7()], new DateTimeImmutable())));

        // When
        $finding = self::finding();

        // Then
        static::assertSame(
            [
                false,
                [
                    '1 message(s) raising versions ran out of their attempts and wait in the failure transport.',
                    ParkedVersionRaises::WHAT_IT_COSTS,
                    ParkedVersionRaises::WHAT_TO_DO,
                ],
            ],
            [$finding->green, $finding->lines],
        );
    }

    private static function finding(): Finding
    {
        $check = self::getContainer()->get(ParkedVersionRaises::class);
        static::assertInstanceOf(ParkedVersionRaises::class, $check);

        return $check->finding();
    }
}
