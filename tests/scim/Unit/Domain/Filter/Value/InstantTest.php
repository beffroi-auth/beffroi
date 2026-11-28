<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Value\Instant;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.7
 */
final class InstantTest extends TestCase
{
    /**
     * RFC 7643 §2.3.5, RFC 7644 §3.4.2.2, Table 3: a chronological comparison
     */
    #[Test]
    #[DataProvider('provideInstants')]
    public function twoDateTimesCompareInTime(string $one, string $other, int $order): void
    {
        // Given
        $instant = Instant::parse($one) ?? static::fail('The dateTime was not read.');
        $otherInstant = Instant::parse($other) ?? static::fail('The other dateTime was not read.');

        // When / Then
        static::assertSame($order, $instant->compareTo($otherInstant) <=> 0);
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function provideInstants(): iterable
    {
        yield 'one instant at two offsets' => ['2011-05-13T04:42:34Z', '2011-05-13T06:42:34+02:00', 0];
        yield 'a negative offset' => ['2011-05-13T04:42:34Z', '2011-05-12T23:42:34-05:00', 0];
        yield 'an offset across a year' => ['2011-01-01T00:30:00+01:00', '2010-12-31T23:30:00Z', 0];
        yield 'the end of a day and the next' => ['2011-05-13T24:00:00Z', '2011-05-14T00:00:00Z', 0];
        yield 'the zeros that end a fraction' => ['2011-05-13T04:42:34.50Z', '2011-05-13T04:42:34.5Z', 0];
        yield 'a fraction of a second, before' => ['2011-05-13T04:42:34.45Z', '2011-05-13T04:42:34.5Z', -1];
        yield 'a fraction of a second, after' => ['2011-05-13T04:42:34.0000001Z', '2011-05-13T04:42:34Z', 1];
        yield 'a second before' => ['2011-05-13T04:42:33.999Z', '2011-05-13T04:42:34Z', -1];
        yield 'a leap day' => ['2012-02-29T00:00:00Z', '2012-03-01T00:00:00Z', -1];
        yield 'the first year' => ['0001-01-01T00:00:00Z', '1970-01-01T00:00:00Z', -1];
    }

    /**
     * RFC 7643 §2.3.5, spec/scim.md section 6.7
     */
    #[Test]
    public function aDateTimeIsEqualToTheSameInstantWrittenAtAnotherOffset(): void
    {
        // Given
        $instant = Instant::parse('2011-05-13T04:42:34Z') ?? static::fail('The dateTime was not read.');

        // When / Then
        static::assertTrue($instant->equals(Instant::parse('2011-05-13T05:42:34.000+01:00') ?? static::fail('The other dateTime was not read.')));
    }

    /**
     * The seconds since the epoch and the digits of the fraction, which a column kept in clear compares
     */
    #[Test]
    public function aDateTimeIsReadAsItsSecondsSinceTheEpoch(): void
    {
        // When
        $instant = Instant::parse('2011-05-13T06:42:34.250+02:00');

        // Then
        static::assertSame([1_305_261_754, '25'], [$instant?->seconds, $instant?->fraction]);
    }
}
