<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Schema\EnterpriseUserSchema;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\NestedUrns;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md P-21, section 6.8
 */
final class FilterNamesTest extends TestCase
{
    /**
     * P-21, RFC 7644 §3.4.2.2: « Attribute names and attribute operators used in filters are case insensitive »,
     * §3.10
     */
    #[Test]
    #[DataProvider('provideNames')]
    public function aNameResolvesToTheAttributeItNames(string $name, string $resolved): void
    {
        // When / Then
        static::assertSame($resolved, FilterNames::resolve($name, ExampleDirectory::users())->name());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideNames(): iterable
    {
        yield 'an attribute' => ['userName', 'userName'];
        yield 'an attribute in another case' => ['USERNAME', 'userName'];
        yield 'a sub-attribute in another case' => ['NAME.givenname', 'name.givenName'];
        yield 'an attribute under the URN of the base schema in capitals' => ['URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:userName', 'userName'];
        yield 'a common attribute under the URN of the base schema' => ['urn:ietf:params:scim:schemas:core:2.0:User:meta.created', 'meta.created'];
        yield 'an attribute of the extension under its URN' => [EnterpriseUserSchema::URN . ':employeeNumber', EnterpriseUserSchema::URN . ':employeeNumber'];
        yield 'an attribute of the extension without its URN' => ['costcenter', EnterpriseUserSchema::URN . ':costCenter'];
    }

    /**
     * P-21: the longest URN first, so that no URN is ever read as an attribute of a shorter one
     */
    #[Test]
    public function aUrnResolvesBeforeAShorterOneItBeginsWith(): void
    {
        // When
        $path = FilterNames::resolve(NestedUrns::EXTENSION . ':colour', new NestedUrns());

        // Then
        static::assertSame(NestedUrns::EXTENSION . ':colour', $path->name());
    }

    /**
     * P-21: the URN of an extension is its container, never an attribute of a shorter URN
     */
    #[Test]
    public function theUrnOfAnExtensionIsNeverAnAttributeOfTheBaseSchema(): void
    {
        // When
        $error = Refusals::of(static fn () => FilterNames::resolve(NestedUrns::EXTENSION, new NestedUrns()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterNames::UNKNOWN], [$error->scimType, $error->detail]);
    }
}
