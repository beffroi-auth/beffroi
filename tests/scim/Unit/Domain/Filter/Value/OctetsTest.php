<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Value\Octets;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.7
 */
final class OctetsTest extends TestCase
{
    /**
     * RFC 7643 §2.3.6: « trailing padding characters MAY be omitted »
     */
    #[Test]
    #[DataProvider('provideOneValueInTwoWritings')]
    public function aBinaryValueIsEqualWhateverItsPadding(string $one, string $other): void
    {
        // Given
        $octets = Octets::ofBase64($one) ?? static::fail('The value was not read.');

        // When / Then
        static::assertTrue($octets->equals(Octets::ofBase64($other) ?? static::fail('The other value was not read.')));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideOneValueInTwoWritings(): iterable
    {
        yield 'two characters of padding' => ['QQ==', 'QQ'];
        yield 'one character of padding' => ['QUI=', 'QUI'];
        yield 'no padding at all' => ['QUJD', 'QUJD'];
    }

    /**
     * RFC 7643 §2.3.6: « A binary is case exact »
     */
    #[Test]
    public function aBinaryValueIsCaseExact(): void
    {
        // Given
        $octets = Octets::ofBase64('QUJD') ?? static::fail('The value was not read.');

        // When / Then
        static::assertFalse($octets->equals(Octets::ofBase64('qujd') ?? static::fail('The other value was not read.')));
    }
}
