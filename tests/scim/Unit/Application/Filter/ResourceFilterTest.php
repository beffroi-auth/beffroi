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
 * spec/scim.md P-12, sections 6.7, 6.8
 */
final class ResourceFilterTest extends TestCase
{
    private const string B = ExampleDirectory::BARBARA;

    private const string J = ExampleDirectory::JOHN;

    private const string K = ExampleDirectory::KIM;

    /**
     * RFC 7644 §3.4.2.2, Tables 3, 4 and 5, Figures 1 and 2
     *
     * @param list<string> $matched
     */
    #[Test]
    #[DataProvider('provideFilters')]
    public function aFilterMatchesTheResourcesItDescribes(string $filter, array $matched): void
    {
        // Given
        $resources = ExampleDirectory::resources();

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter);

        // Then
        static::assertSame($matched, $filtered->page(0, 100));
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function provideFilters(): iterable
    {
        yield 'eq on the username, by its form' => ['userName eq "BJensen"', [self::B]];
        yield 'eq on an identifier the client issued, case exact' => ['externalId eq "701984"', [self::B]];
        yield 'eq on the id, case exact' => ['id eq "2819C223-7F76-453A-919D-413861904646"', []];
        yield 'eq on a string, without case' => ['title eq "TOUR GUIDE"', [self::B]];
        yield 'eq on a string, by the full case folding' => ['displayName eq "straße"', [self::K]];
        yield 'eq on a boolean' => ['active eq false', [self::J]];
        yield 'eq on an address, by its form' => ['emails.value eq "john.smith@example.org"', [self::J]];
        yield 'eq on a multi-valued attribute named alone' => ['emails eq "BJENSEN@example.com"', [self::B]];
        yield 'eq on a dateTime, in time' => ['meta.created eq "2010-01-23T05:56:22+01:00"', [self::B]];
        yield 'eq on a binary value, its padding written' => ['x509Certificates.value eq "TUlJRGNEQ0NBaUNnQXdJQkFnSUpBTkFNRQ=="', [self::B]];
        yield 'eq on the groups of a person, named alone' => ['groups eq "E9E30DBA-F08F-4109-8486-D5C6A331660A"', [self::B]];
        yield 'eq on a reference, case exact' => ['profileUrl eq "HTTPS://login.example.com/bjensen"', []];
        yield 'eq on the schemas' => ['schemas eq "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"', [self::B]];
        yield 'eq on an attribute of the extension, under its URN' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "Tour Operations"',
            [self::B],
        ];
        yield 'eq on an attribute of the extension, without its URN' => ['department eq "tour operations"', [self::B]];
        yield 'eq on a sub-attribute of the extension' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value eq "' . self::J . '"',
            [self::B],
        ];
        yield 'ne' => ['userType ne "Employee"', [self::J]];
        yield 'ne on an attribute some resources leave unassigned' => ['title ne "Tour Guide"', [self::K]];
        yield 'co' => ["name.familyName co \"O'Malley\"", [self::B]];
        yield 'co without case' => ['emails.value co "EXAMPLE"', [self::B, self::J]];
        yield 'co where a combining mark follows' => ['title co "generale"', []];
        yield 'co of the letter with its mark' => ['title co "GÉNÉRALE"', [self::K]];
        yield 'sw' => ['userName sw "J"', [self::J]];
        yield 'sw under the URN of the base schema' => ['urn:ietf:params:scim:schemas:core:2.0:User:userName sw "b"', [self::B]];
        yield 'ew' => ['emails.value ew ".org"', [self::B, self::J]];
        yield 'pr' => ['title pr', [self::B, self::K]];
        yield 'pr on an identifier' => ['externalId pr', [self::B, self::J]];
        yield 'pr on a singular complex attribute' => ['name pr', [self::B, self::J]];
        yield 'pr on a multi-valued complex attribute' => ['emails pr', [self::B, self::J]];
        yield 'gt on a dateTime' => ['meta.lastModified gt "2011-05-13T04:42:34Z"', [self::J, self::K]];
        yield 'ge on a dateTime' => ['meta.lastModified ge "2011-05-13T04:42:34Z"', [self::B, self::J, self::K]];
        yield 'lt on a dateTime' => ['meta.lastModified lt "2011-05-13T04:42:34Z"', []];
        yield 'le on a dateTime' => ['meta.lastModified le "2011-05-13T04:42:34Z"', [self::B]];
        yield 'gt on a fraction of a second' => ['meta.lastModified gt "2013-07-14T08:30:00.2Z"', [self::J, self::K]];
        yield 'gt on the username, by its form' => ['userName gt "k"', [self::K]];
        yield 'lt on a string, without case' => ['title lt "U"', [self::B, self::K]];
        yield 'and' => ['title pr and userType eq "Employee"', [self::B, self::K]];
        yield 'or' => ['title pr or userType eq "Intern"', [self::B, self::J, self::K]];
        yield 'not, with a space' => ['not (userType eq "Employee")', [self::J]];
        yield 'not, without a space' => ['not(userType eq "Employee")', [self::J]];
        yield 'operators read without case' => ['title PR AND userType Eq "Employee"', [self::B, self::K]];
        yield 'and before or' => ['userType eq "Intern" or userType eq "Employee" and active eq false', [self::J]];
        yield 'grouping before and' => ['(userType eq "Intern" or userType eq "Employee") and active eq false', [self::J]];
        yield 'a group of or under and' => ['userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")', [self::B]];
        yield 'a not of a state beside a comparison in memory, on the persons it leaves' => ['not (active eq true) and userType co "intern"', [self::J]];
        yield 'a not of an or' => ['userType ne "Employee" and not (emails co "example.com" or emails.value co "example.org")', []];
        yield 'a sub-attribute of a multi-valued attribute' => ['userType eq "Employee" and (emails.type eq "work")', [self::B]];
        yield 'a value path' => ['userType eq "Employee" and emails[type eq "work" and value co "@example.com"]', [self::B]];
        yield 'two value paths' => ['emails[type eq "work" and value co "@example.com"] or ims[type eq "xmpp" and value co "@foo.com"]', [self::B, self::J]];
        yield 'a value path on one value at a time' => ['emails[type eq "home" and value co "@example.com"]', []];
        yield 'a not in a value path' => ['emails[not (type eq "work")]', [self::B]];
        yield 'a value path on a singular complex attribute' => ['name[givenName eq "John"]', [self::J]];
        yield 'eq null' => ['title eq null', [self::J]];
        yield 'ne null' => ['title ne null', [self::B, self::K]];
        yield 'eq on a username PRECIS refuses' => ['userName eq "b jensen"', []];
        yield 'ne on a username PRECIS refuses' => ['userName ne "b jensen"', [self::B, self::J, self::K]];
        yield 'co on a username PRECIS refuses' => ['userName co "b jensen"', []];
    }

    /**
     * RFC 7644 §3.4.2.2, P-11: a group is no person
     */
    #[Test]
    public function aFilterOnGroupsMatchesTheGroupsItDescribes(): void
    {
        // Given
        $resources = ExampleDirectory::resources();

        // When
        $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, new GroupResourceType(), 'members eq "' . self::B . '"');

        // Then
        static::assertSame([ExampleDirectory::GROUP], $filtered->page(0, 100));
    }
}
