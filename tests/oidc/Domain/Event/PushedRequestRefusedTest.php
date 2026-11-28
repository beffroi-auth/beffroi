<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Domain\Event;

use Beffroi\Core\Tests\Fixture\Fixtures;
use Beffroi\Oidc\Domain\Event\PushedRequestRefusalReason;
use Beffroi\Oidc\Domain\Event\PushedRequestRefused;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use function count;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function serialize;
use function sprintf;
use function strlen;
use function unserialize;

final class PushedRequestRefusedTest extends TestCase
{
    /**
     * Decision 0062
     */
    #[Test]
    public function aRefusalReadBackFromItsQueueNamesTheClientsItNamed(): void
    {
        // Given
        $written = serialize(self::refusal());

        // When
        $read = unserialize($written);

        // Then
        static::assertInstanceOf(PushedRequestRefused::class, $read);
        static::assertSame(['spa', 'oidc-demo'], [$read->presentedBy, $read->pushedBy]);
    }

    /**
     * Decision 0062
     */
    #[Test]
    public function aRefusalQueuedWithTheClientsAsTheRequestSentThemNamesNone(): void
    {
        // Given
        $refusal = self::refusal();
        $queued = self::laidOutAsAnEarlierReleaseWroteIt([
            'occurredAt' => $refusal->occurredAt,
            'tenant' => $refusal->tenant,
            'reason' => $refusal->reason,
            'presentedBy' => 'chosen-by-the-caller',
            'pushedBy' => 'a-client-of-another-tenant',
            'context' => $refusal->context,
        ]);

        // When
        $read = unserialize($queued);

        // Then
        static::assertInstanceOf(PushedRequestRefused::class, $read);
        static::assertSame([null, null, null], [$read->presentedBy, $read->pushedBy, $read->clientId]);
    }

    /**
     * Decision 0062
     *
     * @param array<string, mixed> $members
     */
    #[Test]
    #[DataProvider('provideWhatNoRefusalIs')]
    public function whatIsNoRefusalOfAPushedRequestDoesNotReadBackAsOne(array $members): void
    {
        // Given
        $queued = self::laidOutAsAnEarlierReleaseWroteIt($members);

        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIs('A refused pushed request reads back with its moment, its tenant, its reason and its provenance.');

        // When
        unserialize($queued);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideWhatNoRefusalIs(): iterable
    {
        $refusal = self::refusal();
        $members = [
            'occurredAt' => $refusal->occurredAt,
            'tenant' => $refusal->tenant,
            'reason' => $refusal->reason,
            'presentedBy' => null,
            'pushedBy' => null,
            'context' => $refusal->context,
        ];

        yield 'no moment' => [[
            ...$members,
            'occurredAt' => '2026-09-15T10:00:00+00:00',
        ]];
        yield 'no tenant' => [[
            ...$members,
            'tenant' => 'acme',
        ]];
        yield 'no reason' => [[
            ...$members,
            'reason' => 'expired_request_uri',
        ]];
        yield 'no provenance' => [[
            ...$members,
            'context' => null,
        ]];
    }

    private static function refusal(): PushedRequestRefused
    {
        return new PushedRequestRefused(Fixtures::now(), Fixtures::tenant(), PushedRequestRefusalReason::OtherClient, 'spa', 'oidc-demo', Fixtures::context());
    }

    /**
     * What PHP writes of an object without its own serialization: the class, then each property and its value.
     *
     * @param array<string, mixed> $members
     */
    private static function laidOutAsAnEarlierReleaseWroteIt(array $members): string
    {
        $written = '';
        foreach ($members as $name => $value) {
            $written .= serialize($name) . serialize($value);
        }

        return sprintf('O:%d:"%s":%d:{%s}', strlen(PushedRequestRefused::class), PushedRequestRefused::class, count($members), $written);
    }
}
