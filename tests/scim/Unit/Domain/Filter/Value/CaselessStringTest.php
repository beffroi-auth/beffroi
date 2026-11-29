<?php

declare(strict_types=1);

namespace Beffroi\Scim\Tests\Unit\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Value\CaselessString;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * spec/scim.md section 6.7
 */
final class CaselessStringTest extends TestCase
{
    /**
     * The Unicode Standard §3.13, D145: NFD(toCasefold(NFD(X))) = NFD(toCasefold(NFD(Y))), RFC 7643 §2.2
     */
    #[Test]
    #[DataProvider('provideCanonicalCaselessMatches')]
    public function twoStringsACanonicalCaselessMatchJoinsAreEqual(string $one, string $other): void
    {
        // When / Then
        static::assertTrue(CaselessString::of($one)->equals(CaselessString::of($other)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideCanonicalCaselessMatches(): iterable
    {
        yield 'a long s with a dot above and a dot below, and an s with both' => ["\u{1E9B}\u{323}", "\u{1E69}"];
        yield 'an s with both dots, decomposed in either order' => ["s\u{307}\u{323}", "S\u{323}\u{307}"];
        yield 'an eta with a ypogegrammeni, which folds to an iota' => ["\u{1FC3}", "\u{397}\u{399}"];
        yield 'a ypogegrammeni and an acute in either order, which the first NFD joins' => ["\u{3B1}\u{345}\u{301}", "\u{3B1}\u{301}\u{345}"];
        yield 'a sharp s, which full case folding writes ss' => ['Straße', 'STRASSE'];
        yield 'a ligature, which full case folding writes in two letters' => ["\u{FB01}ne", 'FINE'];
        yield 'a KELVIN SIGN' => ["\u{212A}elvin", 'kelvin'];
        yield 'an A with a ring, composed and decomposed' => ["\u{C5}ngstr\u{F6}m", "a\u{30A}ngstro\u{308}m"];
        yield 'a final sigma' => ['ΟΔΟΣ', 'οδος'];
        yield 'ASCII in either case' => ['Tour Guide', 'TOUR GUIDE'];
    }

    /**
     * The Unicode Standard §3.13, D145
     */
    #[Test]
    #[DataProvider('provideStringsNoCaselessMatchJoins')]
    public function twoStringsNoCanonicalCaselessMatchJoinsDiffer(string $one, string $other): void
    {
        // When / Then
        static::assertFalse(CaselessString::of($one)->equals(CaselessString::of($other)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideStringsNoCaselessMatchJoins(): iterable
    {
        yield 'a letter and the same letter with a mark' => ['e', "\u{E9}"];
        yield 'a dotless i and an i' => ["\u{131}", 'i'];
        yield 'a fullwidth letter, which D146 alone would join' => ["\u{FF26}", 'f'];
        yield 'a circled digit, which D146 alone would join' => ["\u{2460}", '1'];
        yield 'a space more' => ['Tour Guide', 'Tour  Guide'];
    }

    /**
     * Section 6.7: an occurrence a combining mark follows is none
     */
    #[Test]
    #[DataProvider('provideContainments')]
    public function aStringContainsAnotherOnlyWhereNoMarkFollowsIt(string $value, string $operand, bool $contains): void
    {
        // When / Then
        static::assertSame($contains, CaselessString::of($value)->contains(CaselessString::of($operand)));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideContainments(): iterable
    {
        yield 'a letter its mark follows' => ['café', 'e', false];
        yield 'the letter with its mark' => ['café', 'É', true];
        yield 'a letter no mark follows' => ['cafe', 'E', true];
        yield 'a later occurrence no mark follows' => ['été en mer', 'e', true];
        yield 'the empty string' => ['café', '', true];
        yield 'a string longer than the value' => ['caf', 'café', false];
        yield 'a letter a mark of Unicode 16 follows' => ["x\u{10D69}", 'X', false];
    }

    /**
     * Section 6.7: an occurrence a combining mark follows is none
     */
    #[Test]
    #[DataProvider('provideBeginnings')]
    public function aStringStartsWithAnotherOnlyWhereNoMarkFollowsIt(string $value, string $operand, bool $startsWith): void
    {
        // When / Then
        static::assertSame($startsWith, CaselessString::of($value)->startsWith(CaselessString::of($operand)));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideBeginnings(): iterable
    {
        yield 'a beginning no mark follows' => ['Café', 'caf', true];
        yield 'a beginning its mark follows' => ['Café', 'cafe', false];
        yield 'the whole string' => ['Café', 'CAFÉ', true];
        yield 'the empty string' => ['Café', '', true];
    }

    /**
     * RFC 7644 §3.4.2.2, Table 3: ew is satisfied if the two strings are identical
     */
    #[Test]
    #[DataProvider('provideEndings')]
    public function aStringEndsWithAnother(string $value, string $operand, bool $endsWith): void
    {
        // When / Then
        static::assertSame($endsWith, CaselessString::of($value)->endsWith(CaselessString::of($operand)));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function provideEndings(): iterable
    {
        yield 'its last letter with its mark' => ['café', 'É', true];
        yield 'its last letter without its mark' => ['café', 'e', false];
        yield 'the whole string' => ['café', 'Café', true];
    }

    /**
     * RFC 7644 §3.4.2.2, Table 3: a lexicographical comparison, section 6.7
     */
    #[Test]
    #[DataProvider('provideOrders')]
    public function stringsAreOrderedByTheCodePointsOfTheirForm(string $one, string $other, int $order): void
    {
        // When / Then
        static::assertSame($order, CaselessString::of($one)->compareTo(CaselessString::of($other)) <=> 0);
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function provideOrders(): iterable
    {
        yield 'before' => ['Apple', 'banana', -1];
        yield 'with' => ['STRASSE', 'straße', 0];
        yield 'after' => ['zebra', 'Yak', 1];
    }
}
