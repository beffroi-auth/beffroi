<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\RecordingResources;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_map;

/**
 * spec/scim.md P-12, section 6.8
 */
final class FilterPlanningTest extends TestCase
{
    /**
     * Section 6.8: an index compares the form a comparison in memory compares, so that a filter has one answer
     * whichever of the two serves it
     */
    #[Test]
    #[DataProvider('provideFiltersTheDatabaseAnswers')]
    public function aFilterHasOneAnswerWhetherTheDatabaseOrTheMemoryServesIt(string $filter): void
    {
        // Given
        $resources = ExampleDirectory::resources();
        $filtering = new ResourceFilter($resources, $resources);
        $byTheDatabase = $filtering->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter)->page(0, 100);

        // When
        $inMemory = $filtering->filter(ExampleDirectory::NAME, ExampleDirectory::users(), '(' . $filter . ') or title eq "nobody holds it"');

        // Then
        static::assertSame($byTheDatabase, $inMemory->page(0, 100));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideFiltersTheDatabaseAnswers(): iterable
    {
        yield 'the id' => ['id eq "' . ExampleDirectory::JOHN . '"'];
        yield 'an identifier the client issued' => ['externalId eq "701984"'];
        yield 'a username in another case' => ['userName eq "BJENSEN"'];
        yield 'a username PRECIS refuses' => ['userName eq "b jensen"'];
        yield 'an address in another case' => ['emails.value eq "JOHN.SMITH@example.org"'];
        yield 'an address named by its attribute' => ['emails eq "bjensen@EXAMPLE.com"'];
        yield 'a group in capitals' => ['groups.value eq "E9E30DBA-F08F-4109-8486-D5C6A331660A"'];
        yield 'a state' => ['active eq true'];
        yield 'a state that differs' => ['active ne true'];
        yield 'a creation after an instant at another offset' => ['meta.created gt "2011-01-23T05:56:22+01:00"'];
        yield 'a change at or before an instant' => ['meta.lastModified le "2013-07-14T08:30:00.25Z"'];
        yield 'the presence of an identifier' => ['externalId pr'];
        yield 'an or of identifiers' => ['id eq "' . ExampleDirectory::KIM . '" or externalId eq "701985"'];
        yield 'an and of an identifier and a state' => ['userName pr and active eq true'];
        yield 'a not' => ['not (userName eq "jsmith")'];
    }

    /**
     * P-12: a candidate is opened for the attributes the filter reads
     */
    #[Test]
    public function aCandidateIsOpenedForTheAttributesTheFilterReads(): void
    {
        // Given
        $resources = new RecordingResources(ExampleDirectory::resources());

        // When
        new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), 'title co "Guide" or emails[type eq "work"]');

        // Then
        static::assertSame(['title', 'emails', 'emails.type'], array_map(static fn (AttributePath $path): string => $path->name(), $resources->opened));
    }

    /**
     * P-12, section 6.8: nothing but the comparisons of section 6.8 reaches the database, and what holds a comparison
     * evaluated in memory takes the candidates of the side the database answers, or every resource
     *
     * @param list<string> $asked
     */
    #[Test]
    #[DataProvider('provideWhatTheDatabaseIsAsked')]
    public function theDatabaseIsAskedNothingButWhatItAnswers(string $filter, array $asked): void
    {
        // Given
        $resources = new RecordingResources(ExampleDirectory::resources());

        // When
        new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter);

        // Then
        static::assertSame($asked, $resources->asked);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function provideWhatTheDatabaseIsAsked(): iterable
    {
        yield 'an identifier, answered whole' => ['userName eq "bjensen"', ['count: userName eq']];
        yield 'an and, on the candidates of the side the database answers' => [
            'userName eq "bjensen" and title co "Guide"',
            ['count: userName eq', 'open: userName eq'],
        ];
        yield 'a value path, counted on every resource and opened on the candidates of the equality it holds' => [
            'emails[type eq "work" and value eq "bjensen@example.com"]',
            ['count: every resource', 'open: emails.value eq'],
        ];
        yield 'an or of two comparisons the database answers in a value path' => [
            'emails[value eq "bjensen@example.com" or value eq "babs@jensen.org"]',
            ['count: every resource', 'open: emails.value eq, emails.value eq'],
        ];
        yield 'a membership beside a state, counted on the state' => [
            'groups.value eq "' . ExampleDirectory::GROUP . '" and active eq true and title co "Guide"',
            ['count: active eq', 'count the values of groups: active eq', 'open: groups.value eq, active eq'],
        ];
        yield 'a not in a value path, on every resource' => [
            'emails[not (value eq "bjensen@example.com")]',
            ['count: every resource', 'open: every resource'],
        ];
        yield 'an or that holds a comparison evaluated in memory, on every resource' => [
            'userName eq "bjensen" or title co "Guide"',
            ['count: every resource', 'open: every resource'],
        ];
        yield 'a not of a comparison evaluated in memory, on every resource' => [
            'not (title co "Guide")',
            ['count: every resource', 'open: every resource'],
        ];
        yield 'a sealed attribute beside an identifier' => [
            'id eq "' . ExampleDirectory::BARBARA . '" and phoneNumbers.value sw "+3361"',
            ['count: id eq', 'open: id eq'],
        ];
        yield 'an attribute of no entropy' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "Tour Operations"',
            ['count: every resource', 'open: every resource'],
        ];
        yield 'eq null, evaluated in memory' => ['externalId eq null', ['count: every resource', 'open: every resource']];
        yield 'a username PRECIS refuses, which no index is asked of' => ['userName eq "b jensen"', ['count: nothing']];
        yield 'an address, whose persons are acts, counted on every resource' => [
            'emails.value eq "bjensen@example.com"',
            ['count: every resource', 'page: emails.value eq'],
        ];
        yield 'the memberships a filter reads, counted by the database' => [
            'groups.display co "Tour"',
            ['count: every resource', 'count the values of groups: every resource', 'open: every resource'],
        ];
    }
}
