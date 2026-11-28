<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Resource\GroupResourceType;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 7
 */
final class ValuesComparedTest extends TestCase
{
    /**
     * Section 7: each comparison counts the values its attribute holds at most, a comparison inside a value path once
     * for each value of its parent
     */
    #[Test]
    #[DataProvider('provideFilters')]
    public function aFilterCountsTheValuesItComparesOnOneResource(string $filter, int $values): void
    {
        // When / Then
        static::assertSame($values, FilterParser::parse($filter, ExampleDirectory::users())->valuesCompared());
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function provideFilters(): iterable
    {
        yield 'a singular attribute' => ['title co "Guide"', 1];
        yield 'a sub-attribute of a singular attribute' => ['name.givenName eq "Barbara"', 1];
        yield 'a multi-valued attribute named alone' => ['emails co "example.com"', 100];
        yield 'a sub-attribute of a multi-valued attribute' => ['emails.type eq "work"', 100];
        yield 'pr on a multi-valued attribute' => ['emails pr', 100];
        yield 'eq null' => ['phoneNumbers.value eq null', 100];
        yield 'an and' => ['title pr and emails.type eq "work"', 101];
        yield 'an or' => ['title pr or emails.type eq "work"', 101];
        yield 'a not' => ['not (emails.type eq "work")', 100];
        yield 'a value path, for each value of its parent' => ['emails[type eq "work" and value co "@example.com"]', 200];
        yield 'a value path on a singular attribute' => ['name[givenName eq "Barbara" or familyName eq "Jensen"]', 2];
    }

    /**
     * Section 7: the members an answer carries
     */
    #[Test]
    public function theMembersOfAGroupCountAsManyAsAnAnswerCarries(): void
    {
        // When / Then
        static::assertSame(10_000, FilterParser::parse('members.type eq "User"', new GroupResourceType())->valuesCompared());
    }
}
