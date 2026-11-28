<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Tests\Fixture\CountedColours;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 7, P-12
 */
final class RepresentationTest extends TestCase
{
    /**
     * Section 7: each value of a candidate is put in its form once, however many comparisons read it
     */
    #[Test]
    public function aValueIsReadOnceHoweverManyComparisonsNameIt(): void
    {
        // Given
        $palette = new CountedColours();
        $filter = FilterParser::parse('colours co "x" or colours co "y" or colours sw "z" or colours eq "w"', $palette);

        // When
        $filter->matches(new Representation(['colours' => ['red', 'green', 'blue']]));

        // Then
        static::assertSame(3, $palette->valuesRead);
    }
}
