<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Text;

use Beffroi\Scim\Domain\Text\StreamSafeText;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function str_repeat;

/**
 * spec/scim.md P-9, UAX #15 §13
 */
final class StreamSafeTextTest extends TestCase
{
    /**
     * UAX #15 §13: no sequence of non-starters longer than 30 once normalized to NFKD
     */
    #[Test]
    #[DataProvider('provideTexts')]
    public function aTextIsStreamSafeWhenNoRunOfNonStartersPassesThirty(string $text, bool $holds): void
    {
        // When / Then
        static::assertSame($holds, StreamSafeText::holds($text));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideTexts(): iterable
    {
        yield 'ASCII' => ['Tour Guide', true];
        yield 'a letter and thirty marks' => ['a' . str_repeat("\u{301}", 30), true];
        yield 'a letter and thirty-one marks' => ['a' . str_repeat("\u{301}", 31), false];
        yield 'two runs of thirty a letter apart' => ['a' . str_repeat("\u{301}", 30) . 'b' . str_repeat("\u{316}", 30), true];
        yield 'two kinds of marks to reorder' => ['a' . str_repeat("\u{301}", 16) . str_repeat("\u{316}", 16), false];
        yield 'a starter whose NFKD is two non-starters, sixteen times' => [str_repeat("\u{F73}", 16), false];
        yield 'letters of Greek Extended, each three code points in NFKD' => [str_repeat("\u{1F8F}", 1023), true];
        yield 'nothing' => ['', true];
    }
}
