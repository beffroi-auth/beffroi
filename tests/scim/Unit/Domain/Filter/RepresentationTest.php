<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Tests\Fixture\CountedColours;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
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
        $filter = FilterParser::parse('colours eq "x" or colours eq "y" or colours ne "z" or colours eq "w"', $palette);

        // When
        $filter->matches(new Representation(['colours' => ['red', 'green', 'blue']]));

        // Then
        static::assertSame(3, $palette->valuesRead);
    }

    /**
     * Section 6.7: a value the attribute cannot hold matches nothing, as an unassigned one, and fails no request
     */
    #[Test]
    public function aValueTheAttributeCannotHoldIsLeftOut(): void
    {
        // Given
        $filter = FilterParser::parse('x509Certificates.value eq "QQ=="', ExampleDirectory::users());

        // When
        $matches = $filter->matches(new Representation(['x509Certificates' => [['value' => 'not base64!'], ['value' => 'QQ']]]));

        // Then
        static::assertTrue($matches);
    }

    /**
     * RFC 7644 §3.4.2.2, Table 3, pr: an empty string, an empty list and null are absent, and every value is read
     */
    #[Test]
    public function aPathCountsEveryValuePresent(): void
    {
        // Given
        $path = FilterNames::resolve('emails.display', ExampleDirectory::users());

        // When
        $present = $path->presentValues(['emails' => [['display' => 'Work'], ['display' => ''], ['display' => null], [], ['display' => 'Home']]]);

        // Then
        static::assertSame(2, $present);
    }
}
