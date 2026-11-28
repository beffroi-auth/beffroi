<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Exception\ScimRefusedException;
use function in_array;
use function strcspn;
use function strlen;
use function strtolower;
use function substr;

/**
 * P-5, spec/scim.md section 7: the length, the nesting and the terms of a filter, counted in one pass over its bytes
 * before anything is parsed or built from it. A string literal is skipped, so that nothing it holds counts.
 */
final readonly class FilterBounds
{
    public const int LENGTH = 4096;

    public const int NESTING = 10;

    public const int TERMS = 100;

    public const string TOO_LONG = 'A filter is 4 096 bytes at most (spec/scim.md section 7).';

    public const string TOO_DEEP = 'A filter nests 10 levels of parentheses and brackets at most (spec/scim.md section 7).';

    public const string TOO_MANY_TERMS = 'A filter holds 100 attribute expressions at most (spec/scim.md section 7).';

    /**
     * RFC 7644 §3.4.2.2, Table 3: an attribute expression holds one of them.
     */
    private const array ATTRIBUTE_OPERATORS = ['eq', 'ne', 'co', 'sw', 'ew', 'pr', 'gt', 'ge', 'lt', 'le'];

    private const string DELIMITERS = ' ()[]"';

    /**
     * @throws ScimRefusedException
     */
    public static function assertWithin(string $filter): void
    {
        $length = strlen($filter);
        if ($length > self::LENGTH) {
            throw FilterRefusal::invalid(self::TOO_LONG);
        }
        $depth = 0;
        $terms = 0;
        $at = 0;
        while ($at < $length) {
            $byte = $filter[$at];
            if ($byte === '"') {
                $at = self::afterString($filter, $at + 1, $length);
                continue;
            }
            if ($byte === '(' || $byte === '[') {
                ++$depth;
                if ($depth > self::NESTING) {
                    throw FilterRefusal::invalid(self::TOO_DEEP);
                }
                ++$at;
                continue;
            }
            if ($byte === ')' || $byte === ']') {
                $depth = $depth > 0 ? $depth - 1 : 0;
                ++$at;
                continue;
            }
            $word = strcspn($filter, self::DELIMITERS, $at);
            if ($word === 0) {
                ++$at;
                continue;
            }
            // Every word of two bytes that spells an operator counts, an attribute named so among them: counting too
            // many only refuses earlier.
            if ($word === 2 && in_array(strtolower(substr($filter, $at, 2)), self::ATTRIBUTE_OPERATORS, true)) {
                ++$terms;
                if ($terms > self::TERMS) {
                    throw FilterRefusal::invalid(self::TOO_MANY_TERMS);
                }
            }
            $at += $word;
        }
    }

    /**
     * @return int the offset after the quotation mark that ends the string, or the length when none does
     */
    private static function afterString(string $filter, int $at, int $length): int
    {
        while ($at < $length) {
            $at += strcspn($filter, '"\\', $at);
            if ($at >= $length) {
                return $length;
            }
            if ($filter[$at] === '\\') {
                $at += 2;
                continue;
            }

            return $at + 1;
        }

        return $length;
    }
}
