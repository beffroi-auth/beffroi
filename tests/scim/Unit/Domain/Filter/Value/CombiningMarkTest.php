<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Value\CombiningMark;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.7
 */
final class CombiningMarkTest extends TestCase
{
    /**
     * Section 6.7: a combining mark is of the general category Mn, Mc or Me, as the ICU of the intl extension reads it
     */
    #[Test]
    #[DataProvider('provideCodePoints')]
    public function aCodePointIsACombiningMarkByItsGeneralCategory(string $text, int $offset, bool $mark): void
    {
        // When / Then
        static::assertSame($mark, CombiningMark::beginsAt($text, $offset));
    }

    /**
     * @return iterable<string, array{string, int, bool}>
     */
    public static function provideCodePoints(): iterable
    {
        yield 'a letter' => ['ee', 1, false];
        yield 'the end of the text' => ['e', 1, false];
        yield 'the last letter before the marks' => ["e\u{2FF}", 1, false];
        yield 'the first mark, of two bytes' => ["e\u{300}", 1, true];
        yield 'an enclosing mark, of three bytes' => ["e\u{20DD}", 1, true];
        yield 'a spacing mark' => ["\u{915}\u{93E}", 3, true];
        yield 'a mark of four bytes that PCRE 10.44 does not read as one' => ["e\u{10D69}", 1, true];
        yield 'a mark of Unicode 16 of three bytes that PCRE 10.44 does not read as one' => ["e\u{897}", 1, true];
        yield 'a letter of four bytes' => ["e\u{1F600}", 1, false];
    }
}
