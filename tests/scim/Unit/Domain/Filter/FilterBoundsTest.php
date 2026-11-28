<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Domain\Filter\FilterBounds;
use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\Representation;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_fill;
use function implode;
use function str_repeat;

/**
 * spec/scim.md P-5, section 7
 */
final class FilterBoundsTest extends TestCase
{
    /**
     * Section 7: 4 096 bytes
     */
    #[Test]
    public function aFilterOfTheLengthOfTheBoundIsRead(): void
    {
        // Given
        $filter = 'title eq "' . str_repeat('a', 4096 - 11) . '"';

        // When
        $parsed = FilterParser::parse($filter, ExampleDirectory::users());

        // Then
        static::assertTrue($parsed->matches(new Representation(['title' => str_repeat('a', 4096 - 11)])));
    }

    /**
     * Section 7: 4 096 bytes, P-5: the string left open is never read
     */
    #[Test]
    public function aFilterOverTheLengthIsRefusedBeforeItIsParsed(): void
    {
        // Given
        $filter = 'title eq "' . str_repeat('a', 4096 - 9);

        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([400, ScimType::InvalidFilter, FilterBounds::TOO_LONG], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * Section 7: 10 levels
     */
    #[Test]
    public function aFilterNestedToTheBoundIsRead(): void
    {
        // Given
        $filter = str_repeat('(', 9) . 'emails[type pr]' . str_repeat(')', 9);

        // When
        $parsed = FilterParser::parse($filter, ExampleDirectory::users());

        // Then
        static::assertTrue($parsed->matches(new Representation(['emails' => [['type' => 'work']]])));
    }

    /**
     * Section 7: 10 levels, each parenthesis and each bracket, those of a not among them, P-5
     */
    #[Test]
    #[DataProvider('provideFiltersNestedOverTheBound')]
    public function aFilterNestedOverTheBoundIsRefusedBeforeItIsParsed(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([400, ScimType::InvalidFilter, FilterBounds::TOO_DEEP], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideFiltersNestedOverTheBound(): iterable
    {
        yield 'eleven parentheses' => [str_repeat('(', 11) . 'title pr' . str_repeat(')', 11)];
        yield 'ten parentheses and a value path' => [str_repeat('(', 10) . 'emails[type pr]' . str_repeat(')', 10)];
        yield 'eleven not' => [str_repeat('not (', 11) . 'title pr' . str_repeat(')', 11)];
        yield 'eleven parentheses never closed, which the grammar would refuse later' => [str_repeat('(', 11)];
        yield 'a thousand parentheses' => [str_repeat('(', 1000) . 'title pr' . str_repeat(')', 1000)];
    }

    /**
     * Section 7: what a string holds is no level
     */
    #[Test]
    public function theParenthesesOfAStringAreNoLevel(): void
    {
        // Given
        $filter = 'title eq "' . str_repeat('(', 11) . '\"' . str_repeat('[', 11) . '"';

        // When
        $parsed = FilterParser::parse($filter, ExampleDirectory::users());

        // Then
        static::assertTrue($parsed->matches(new Representation(['title' => str_repeat('(', 11) . '"' . str_repeat('[', 11)])));
    }

    /**
     * Section 7: 100 attribute expressions
     */
    #[Test]
    public function aFilterOfTheTermsOfTheBoundIsRead(): void
    {
        // Given
        $filter = implode(' or ', array_fill(0, 100, 'title pr'));

        // When
        $parsed = FilterParser::parse($filter, ExampleDirectory::users());

        // Then
        static::assertTrue($parsed->matches(new Representation(['title' => 'Tour Guide'])));
    }

    /**
     * Section 7: 100 attribute expressions, P-5: the or left open is never read
     */
    #[Test]
    public function aFilterOverTheTermsIsRefusedBeforeItIsParsed(): void
    {
        // Given
        $filter = implode(' or ', array_fill(0, 101, 'title pr')) . ' or';

        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([400, ScimType::InvalidFilter, FilterBounds::TOO_MANY_TERMS], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * Section 7: an operator a string holds is no term
     */
    #[Test]
    public function theOperatorsOfAStringAreNoTerms(): void
    {
        // Given
        $filter = 'title eq "' . str_repeat(' eq', 200) . '"';

        // When
        $parsed = FilterParser::parse($filter, ExampleDirectory::users());

        // Then
        static::assertTrue($parsed->matches(new Representation(['title' => str_repeat(' eq', 200)])));
    }
}
