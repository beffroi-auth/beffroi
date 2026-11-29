<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter;

use Beffroi\Scim\Domain\Error\ScimType;
use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Filter\FilterParser;
use Beffroi\Scim\Domain\Filter\Value\BinaryType;
use Beffroi\Scim\Domain\Filter\Value\DateTimeType;
use Beffroi\Scim\Domain\Filter\Value\JsonTypes;
use Beffroi\Scim\Domain\Resource\GroupResourceType;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\Refusals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function str_repeat;

/**
 * spec/scim.md sections 6.7, 6.8, 6.12
 */
final class FilterParserTest extends TestCase
{
    /**
     * RFC 7644 §3.4.2.2: « Providers MUST decline to filter results if the specified filter operation is not
     * recognized », section 6.8
     */
    #[Test]
    public function anOperatorTheLanguageDoesNotDefineIsRefused(): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse('userName regex "^b"', ExampleDirectory::users()));

        // Then
        static::assertSame([400, ScimType::InvalidFilter, FilterParser::UNKNOWN_OPERATOR], [$error->status, $error->scimType, $error->detail]);
    }

    /**
     * P-8, RFC 7643 §7, decision 0067
     */
    #[Test]
    #[DataProvider('provideSpellingsOfThePassword')]
    public function thePasswordIsNeverAFilterAttribute(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterNames::PASSWORD], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideSpellingsOfThePassword(): iterable
    {
        yield 'its name' => ['password eq "hunter2"'];
        yield 'its name in capitals' => ['PASSWORD eq "hunter2"'];
        yield 'under its URN' => ['urn:ietf:params:scim:schemas:core:2.0:User:password eq "hunter2"'];
        yield 'under its URN in capitals' => ['URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:PassWord sw "h"'];
        yield 'with pr' => ['password pr'];
        yield 'behind an identifier' => ['userName eq "bjensen" and password eq "hunter2"'];
        yield 'as the parent of a value path' => ['password[value eq "hunter2"]'];
    }

    /**
     * P-21: no folding of Unicode brings a name onto another
     */
    #[Test]
    #[DataProvider('provideNamesOutsideUsAscii')]
    public function aNameOutsideUsAsciiIsRefused(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterNames::NOT_A_NAME], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNamesOutsideUsAscii(): iterable
    {
        yield 'a long s, which folds onto s' => ["pa\u{17F}\u{17F}word eq \"hunter2\""];
        yield 'a KELVIN SIGN, which folds onto k' => ["nic\u{212A}Name eq \"Babs\""];
        yield 'a sub-attribute with a dotless i' => ["name.g\u{131}venName eq \"Barbara\""];
        yield 'under a URN' => ["urn:ietf:params:scim:schemas:core:2.0:User:pa\u{17F}\u{17F}word eq \"hunter2\""];
        yield 'a dollar sign, which the ATTRNAME of a filter holds not' => ['groups.$ref eq "x"'];
    }

    /**
     * Section 6.8, P-21
     */
    #[Test]
    #[DataProvider('provideAttributesNoFilterNames')]
    public function anAttributeTheEndpointDoesNotServeIsRefused(string $filter, string $detail): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, $detail], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideAttributesNoFilterNames(): iterable
    {
        yield 'an attribute no schema defines' => ['costCentre eq "4130"', FilterNames::UNKNOWN];
        yield 'a sub-attribute its attribute does not define' => ['name.nickName eq "Babs"', FilterNames::UNKNOWN];
        yield 'a sub-attribute of a simple attribute' => ['userName.value eq "bjensen"', FilterNames::UNKNOWN];
        yield 'an attribute of a group' => ['members eq "x"', FilterNames::UNKNOWN];
        yield 'a URN the provider does not serve' => ['urn:ietf:params:scim:schemas:extension:other:2.0:User:userName eq "x"', FilterNames::UNKNOWN];
        yield 'an attribute of the base schema under the URN of the extension' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:userName eq "x"',
            FilterNames::UNKNOWN,
        ];
        yield 'the URN of the extension, never an attribute User of a shorter URN' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User eq "x"',
            FilterNames::UNKNOWN,
        ];
        yield 'the displayName of a manager, which the provider does not keep' => [
            'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.displayName eq "John"',
            FilterNames::NOT_KEPT,
        ];
        yield 'a URN with no attribute' => ['urn:ietf:params:scim:schemas:core:2.0:User: eq "x"', FilterNames::NOT_A_NAME];
        yield 'two sub-attributes' => ['name.givenName.value eq "x"', FilterNames::NOT_A_NAME];
    }

    /**
     * Sections 6.5, 6.8
     */
    #[Test]
    public function theDisplayOfAMemberIsRefused(): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse('members[display eq "Babs Jensen"]', new GroupResourceType()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterNames::NOT_KEPT], [$error->scimType, $error->detail]);
    }

    /**
     * RFC 7644 §3.4.2.2, Figure 1, section 6.8
     */
    #[Test]
    #[DataProvider('provideWhatTheGrammarDoesNotRead')]
    public function aFilterTheGrammarDoesNotReadIsRefused(string $filter, string $detail): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, $detail], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideWhatTheGrammarDoesNotRead(): iterable
    {
        yield 'nothing' => ['', FilterParser::NOT_THE_GRAMMAR];
        yield 'an attribute alone' => ['userName', FilterParser::NOT_THE_GRAMMAR];
        yield 'an operator without its value' => ['userName eq', FilterParser::NOT_THE_GRAMMAR];
        yield 'two spaces' => ['userName  eq "bjensen"', FilterParser::NOT_THE_GRAMMAR];
        yield 'a tab, which makes one word of two' => ["userName\teq \"bjensen\"", FilterNames::NOT_A_NAME];
        yield 'a space before the filter' => [' userName eq "bjensen"', FilterParser::NOT_THE_GRAMMAR];
        yield 'a space after the filter' => ['userName eq "bjensen" ', FilterParser::NOT_THE_GRAMMAR];
        yield 'a space inside a parenthesis' => ['( userName eq "bjensen")', FilterParser::NOT_THE_GRAMMAR];
        yield 'two spaces after not, which reads it as a name' => ['not  (userName eq "bjensen")', FilterNames::UNKNOWN];
        yield 'a logical operator without its spaces' => ['(title pr)and(userName eq "bjensen")', FilterParser::NOT_THE_GRAMMAR];
        yield 'a logical operator with nothing after it' => ['title pr and', FilterParser::NOT_THE_GRAMMAR];
        yield 'a logical operator without the space after it' => ['title pr and(title pr', FilterParser::NOT_THE_GRAMMAR];
        yield 'a parenthesis left open' => ['(title pr', FilterParser::NOT_THE_GRAMMAR];
        yield 'a parenthesis closed twice' => ['(title pr))', FilterParser::NOT_THE_GRAMMAR];
        yield 'a bracket left open' => ['emails[type eq "work"', FilterParser::NOT_THE_GRAMMAR];
        yield 'not without its parenthesis, which reads it as a name' => ['not title pr', FilterNames::UNKNOWN];
        yield 'a value without its quotes' => ['userName eq bjensen', FilterParser::NOT_A_LITERAL];
        yield 'a literal in capitals' => ['active eq True', FilterParser::NOT_A_LITERAL];
        yield 'a string left open' => ['userName eq "bjensen', FilterParser::NOT_A_LITERAL];
        yield 'an escape JSON does not define' => ['userName eq "bj\x"', FilterParser::NOT_A_LITERAL];
        yield 'a control character in a string' => ["userName eq \"bj\x01\"", FilterParser::NOT_A_LITERAL];
        yield 'a lone surrogate' => ['userName eq "\ud800"', FilterParser::NOT_A_LITERAL];
        yield 'bytes that are not UTF-8' => ["userName eq \"\xC3\x28\"", FilterParser::NOT_A_LITERAL];
        yield 'a string followed by a letter' => ['userName eq "bjensen"x', FilterParser::NOT_A_LITERAL];
        yield 'a number JSON does not write' => ['title eq 01', FilterParser::NOT_A_LITERAL];
        yield 'a value path followed by a sub-attribute' => ['emails[type eq "work"].value eq "bjensen@example.com"', FilterParser::VALUE_PATH_FOLLOWED];
        yield 'a value path in a value path' => ['emails[type[value eq "work"]]', FilterParser::NESTED_VALUE_PATH];
        yield 'a value path on a simple attribute' => ['userName[value eq "bjensen"]', FilterParser::VALUE_PATH_OF_A_SIMPLE_ATTRIBUTE];
        yield 'a URN inside a value path' => ['emails[urn:ietf:params:scim:schemas:core:2.0:User:type eq "work"]', FilterNames::NOT_A_NAME];
    }

    /**
     * P-9, section 6.8, UAX #15 §13: no string of a filter costs its normalization the square of its length
     */
    #[Test]
    public function aStringThatIsNotStreamSafeIsRefused(): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse('title co "a' . str_repeat('\u0301', 31) . '"', ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterParser::NOT_STREAM_SAFE], [$error->scimType, $error->detail]);
    }

    /**
     * RFC 7644 §3.4.2.2: « For complex attributes, a fully qualified sub-attribute MUST be specified », section 6.8,
     * decision 0067
     */
    #[Test]
    #[DataProvider('provideComplexAttributesCompared')]
    public function aComplexAttributeComparedWithoutItsSubAttributeIsRefused(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterParser::COMPLEX_COMPARED], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideComplexAttributesCompared(): iterable
    {
        yield 'manager eq, which a connector sends' => ['manager eq "' . ExampleDirectory::JOHN . '"'];
        yield 'manager eq under its URN' => ['urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager eq "x"'];
        yield 'a singular complex attribute of the base schema' => ['name co "Barbara"'];
        yield 'a common complex attribute' => ['meta eq "x"'];
        yield 'a multi-valued complex attribute without a value' => ['addresses co "Paris"'];
    }

    /**
     * RFC 7644 §3.4.2.2, Table 3, sections 6.7, 6.8
     */
    #[Test]
    #[DataProvider('provideOperatorsOfAnotherType')]
    public function anOperatorOnATypeItDoesNotApplyToIsRefused(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, FilterParser::OPERATOR_OF_ANOTHER_TYPE], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideOperatorsOfAnotherType(): iterable
    {
        yield 'gt on a boolean' => ['active gt false'];
        yield 'co on a boolean' => ['emails.primary co true'];
        yield 'le on a binary value' => ['x509Certificates.value le "QQ"'];
        yield 'sw on a binary value' => ['x509Certificates.value sw "QQ"'];
        yield 'co on a dateTime' => ['meta.created co "2010"'];
        yield 'co with null' => ['title co null'];
        yield 'gt with null' => ['meta.created gt null'];
    }

    /**
     * Section 6.8: « a value of another JSON type than the attribute answers 400 invalidFilter », P-6
     */
    #[Test]
    #[DataProvider('provideValuesOfAnotherType')]
    public function aValueOfAnotherJsonTypeThanItsAttributeIsRefused(string $filter): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse($filter, ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, JsonTypes::NOT_OF_ITS_TYPE], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideValuesOfAnotherType(): iterable
    {
        yield 'a string for a boolean, which a cast would read as true' => ['active eq "False"'];
        yield 'a boolean for a string' => ['userName eq true'];
        yield 'a number for a string' => ['title eq 1'];
        yield 'a number for a dateTime' => ['meta.created gt 1262304000'];
        yield 'a number for a boolean' => ['active eq 0'];
    }

    /**
     * RFC 7643 §2.3.5, section 6.7
     */
    #[Test]
    #[DataProvider('provideWhatIsNoDateTime')]
    public function aDateTimeWithoutAnOffsetOrOutsideItsLexicalSpaceIsRefused(string $value): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse('meta.lastModified gt "' . $value . '"', ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, DateTimeType::NOT_A_DATE_TIME], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWhatIsNoDateTime(): iterable
    {
        yield 'no offset to UTC' => ['2011-05-13T04:42:34'];
        yield 'no time' => ['2011-05-13'];
        yield 'a lower case designator' => ['2011-05-13t04:42:34z'];
        yield 'a thirteenth month' => ['2011-13-13T04:42:34Z'];
        yield 'the thirtieth of February' => ['2011-02-30T04:42:34Z'];
        yield 'the twenty-fifth hour' => ['2011-05-13T25:00:00Z'];
        yield 'past midnight' => ['2011-05-13T24:00:01Z'];
        yield 'a sixtieth second' => ['2011-05-13T04:42:60Z'];
        yield 'an offset past fourteen hours' => ['2011-05-13T04:42:34+14:30'];
        yield 'the year zero' => ['0000-05-13T04:42:34Z'];
        yield 'a year of five digits' => ['10000-05-13T04:42:34Z'];
    }

    /**
     * RFC 7643 §2.3.6, RFC 4648 §4, section 6.7
     */
    #[Test]
    #[DataProvider('provideWhatIsNoBase64')]
    public function aBinaryValueThatIsNotBase64IsRefused(string $value): void
    {
        // When
        $error = Refusals::of(static fn () => FilterParser::parse('x509Certificates.value eq "' . $value . '"', ExampleDirectory::users()));

        // Then
        static::assertSame([ScimType::InvalidFilter, BinaryType::NOT_BASE64], [$error->scimType, $error->detail]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideWhatIsNoBase64(): iterable
    {
        yield 'a space, which the strict decoding of PHP skips' => ['Q Q=='];
        yield 'a character outside the alphabet' => ['QQ*='];
        yield 'the alphabet of URLs' => ['_-=='];
        yield 'a padding in the middle' => ['QQ==QQ=='];
        yield 'one character too many' => ['QUJDR'];
    }
}
