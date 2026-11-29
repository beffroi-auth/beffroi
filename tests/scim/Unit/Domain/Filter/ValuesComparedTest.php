<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Resource\GroupResourceType;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_map;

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
        static::assertSame($values, FilterParser::parse($filter, ExampleDirectory::users())->valuesCompared()->perResource);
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
     * Section 7: no bound holds the memberships, whose values the database counts, each meeting the comparisons the
     * filter makes on one
     *
     * @param array<string, int> $perValue
     */
    #[Test]
    #[DataProvider('provideFiltersOnMemberships')]
    public function aFilterOnTheMembershipsCountsTheComparisonsEachOneMeets(string $filter, bool $onGroups, int $perResource, array $perValue): void
    {
        // Given
        $type = $onGroups ? new GroupResourceType() : ExampleDirectory::users();

        // When
        $values = FilterParser::parse($filter, $type)->valuesCompared();

        // Then
        static::assertSame([$perResource, $perValue], [$values->perResource, array_map(static fn (array $counted): int => $counted[1], $values->perValue)]);
    }

    /**
     * @return iterable<string, array{string, bool, int, array<string, int>}>
     */
    public static function provideFiltersOnMemberships(): iterable
    {
        yield 'the groups of a person' => ['groups.display co "Tour"', false, 0, ['groups' => 1]];
        yield 'a value path on the groups of a person' => ['groups[display co "Tour" and type eq "direct"]', false, 0, ['groups' => 2]];
        yield 'the groups beside a title' => ['title pr or groups.display co "Tour" or groups.type eq "direct"', false, 1, ['groups' => 2]];
        yield 'the members of a group' => ['members.type eq "User"', true, 0, ['members' => 1]];
    }
}
