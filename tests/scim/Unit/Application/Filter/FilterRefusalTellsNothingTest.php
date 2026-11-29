<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Application\Filter;

use Beffroi\Scim\Application\Filter\ResourceFilter;
use Beffroi\Scim\Exception\ScimRefusedException;
use Beffroi\Scim\Tests\Fixture\ExampleDirectory;
use Beffroi\Scim\Tests\Fixture\OracleDirectory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function array_fill;
use function count;
use function implode;
use function sprintf;

/**
 * spec/scim.md P-11, section 7: a refusal never depends on a personal value
 */
final class FilterRefusalTellsNothingTest extends TestCase
{
    /**
     * P-11, section 7: the bounds are counted on what the database keeps in clear and on the identifiers, so that a
     * tooMany answers alike whoever holds the address, and reads no address without an act
     */
    #[Test]
    #[DataProvider('provideFiltersThatWouldReadAnAddress')]
    public function aFilterIsAnsweredAlikeWhoeverHoldsTheAddress(string $filter): void
    {
        // Given
        $answers = [];

        // When
        foreach ([5, 17, 23] as $holder) {
            $answers[] = self::answer($holder, $filter);
        }

        // Then
        static::assertSame([['tooMany', 0], ['tooMany', 0], ['tooMany', 0]], $answers);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideFiltersThatWouldReadAnAddress(): iterable
    {
        // 4 901 values a candidate: twenty candidates are within the bound, twenty-one past it.
        $heavy = 'emails[' . implode(' and ', array_fill(0, 48, 'display eq "zz"')) . ']';
        yield 'the address or the twenty persons created first' => [
            '(emails.value eq "' . OracleDirectory::ADDRESS . '" or meta.created lt "2020-01-01T00:00:21Z") and ' . $heavy,
        ];
        yield 'an address nobody holds or the same twenty' => [
            '(emails.value eq "nobody@example.com" or meta.created lt "2020-01-01T00:00:21Z") and ' . $heavy,
        ];
        for ($from = 1; $from <= 21; $from += 5) {
            $window = sprintf('not (meta.created gt "2020-01-01T00:00:%02dZ" and meta.created lt "2020-01-01T00:00:%02dZ")', $from - 1, $from + 5);
            yield sprintf('the address or all but the persons %d to %d', $from, $from + 4) => [
                '(emails.value eq "' . OracleDirectory::ADDRESS . '" or ' . $window . ') and ' . $heavy,
            ];
        }
    }

    /**
     * P-11, section 7: within the bounds, a filter that matches nobody whoever holds the address is answered alike,
     * and writes no act
     */
    #[Test]
    public function aFilterWithinTheBoundsIsAnsweredAlikeWhoeverHoldsTheAddress(): void
    {
        // Given
        $filter =
            '(emails.value eq "'
            . OracleDirectory::ADDRESS
            . '" or meta.created lt "2020-01-01T00:00:21Z") and emails['
            . implode(' and ', array_fill(0, 38, 'display eq "zz"'))
            . ']';
        $answers = [];

        // When
        foreach ([5, 17, 23] as $holder) {
            $answers[] = self::answer($holder, $filter);
        }

        // Then
        static::assertSame([['0 persons', 0], ['0 persons', 0], ['0 persons', 0]], $answers);
    }

    /**
     * @return array{string, int} the keyword of the refusal or the persons matched, and the acts written
     */
    private static function answer(int $holder, string $filter): array
    {
        $resources = OracleDirectory::holdingTheAddress($holder);
        try {
            $filtered = new ResourceFilter($resources, $resources)->filter(ExampleDirectory::NAME, ExampleDirectory::users(), $filter);
        } catch (ScimRefusedException $refusal) {
            return [$refusal->error->scimType->value ?? '', count($refusal->acts)];
        }

        return [sprintf('%d persons', $filtered->total()), count($filtered->acts())];
    }
}
