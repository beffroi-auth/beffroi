<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Tests\Fixture\CountedColours;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.8, P-12: the time of an answer says no more than the answer
 */
final class EveryComparisonTest extends TestCase
{
    /**
     * Section 6.8: every comparison of a filter on every candidate and every value, whatever the others answer
     */
    #[Test]
    #[DataProvider('provideFiltersDecidedEarly')]
    public function everyComparisonIsMadeWhateverTheFirstOnesAnswer(string $filter, int $comparisons): void
    {
        // Given
        $palette = new CountedColours();
        $parsed = FilterParser::parse($filter, $palette);

        // When
        $parsed->matches(new Representation(['colours' => ['red'], 'shades' => ['dark', 'light'], 'tints' => [['name' => 'pale'], ['name' => 'deep']]]));

        // Then
        static::assertSame($comparisons, $palette->comparisons);
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function provideFiltersDecidedEarly(): iterable
    {
        yield 'an or whose first side holds' => ['colours eq "red" or shades eq "x"', 3];
        yield 'an and whose first side fails' => ['colours eq "blue" and shades eq "dark"', 3];
        yield 'a comparison whose first value holds' => ['shades eq "dark"', 2];
        yield 'a value path whose first value matches' => ['tints[name eq "pale"]', 2];
        yield 'a not of an or whose first side holds' => ['not (colours eq "red" or shades eq "x")', 3];
    }
}
