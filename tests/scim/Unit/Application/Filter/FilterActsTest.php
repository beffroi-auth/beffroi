<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Domain\Resource\GroupResourceType;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md P-11, decision 0022
 */
final class FilterActsTest extends TestCase
{
    /**
     * P-11: each person a filter matches when it compares anything but id, externalId or userName by eq or pr
     *
     * @param list<string> $acts
     */
    #[Test]
    #[DataProvider('provideFiltersAndTheirActs')]
    public function eachPersonAFilterMatchesBeyondAnIdentifierIsAnAct(string $filter, array $acts): void
    {
        // Given
        $resources = ExampleDirectory::resources();

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter);

        // Then
        static::assertSame($acts, $filtered->acts());
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function provideFiltersAndTheirActs(): iterable
    {
        yield 'a sealed attribute, evaluated in memory' => ['title co "e"', [ExampleDirectory::BARBARA, ExampleDirectory::KIM]];
        yield 'an address, which the database answers' => ['emails.value eq "bjensen@example.com"', [ExampleDirectory::BARBARA]];
        yield 'a state, which the database answers' => ['active eq false', [ExampleDirectory::JOHN]];
        yield 'an identifier by ne' => ['userName ne "jsmith"', [ExampleDirectory::BARBARA, ExampleDirectory::KIM]];
        yield 'an identifier beside a sealed attribute' => ['id eq "' . ExampleDirectory::BARBARA . '" and title pr', [ExampleDirectory::BARBARA]];
        yield 'a value path' => ['emails[type eq "work"]', [ExampleDirectory::BARBARA, ExampleDirectory::JOHN]];
        yield 'the username by eq' => ['userName eq "bjensen"', []];
        yield 'the id by eq' => ['id eq "' . ExampleDirectory::JOHN . '"', []];
        yield 'an identifier the client issued by pr' => ['externalId pr', []];
        yield 'an or of identifiers' => ['id eq "' . ExampleDirectory::KIM . '" or userName eq "bjensen"', []];
        yield 'a not of an identifier' => ['not (userName eq "jsmith")', []];
        yield 'an identifier by eq null' => ['externalId eq null', []];
    }

    /**
     * P-11: « whether the page returns the person or not, count=0 and a page past the end included »
     */
    #[Test]
    public function thePersonsAFilterMatchesAreActsWhateverPageIsRead(): void
    {
        // Given
        $resources = ExampleDirectory::resources();
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), 'phoneNumbers pr or title sw "Tour"');

        // When
        $page = $filtered->page(0, 0);

        // Then
        static::assertSame([[], [ExampleDirectory::BARBARA]], [$page, $filtered->acts()]);
    }

    /**
     * P-11: a group returns no person
     */
    #[Test]
    public function aFilterOnGroupsIsNoAct(): void
    {
        // Given
        $resources = ExampleDirectory::resources();

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, new GroupResourceType(), 'displayName co "tour"');

        // Then
        static::assertSame([[ExampleDirectory::GROUP], []], [$filtered->page(0, 100), $filtered->acts()]);
    }
}
