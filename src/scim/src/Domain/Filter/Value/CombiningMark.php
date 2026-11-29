<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use IntlChar;
use function ord;

/**
 * Whether a code point of a string of UTF-8 is a combining mark, Mn, Mc or Me, as the ICU of the intl extension
 * reads Unicode: the \p{M} of PCRE lags behind it.
 */
final readonly class CombiningMark
{
    /**
     * @param int $offset the first byte of a code point, or the length of the string
     */
    public static function beginsAt(string $text, int $offset): bool
    {
        $lead = ord($text[$offset] ?? "\0");
        // U+0300, the first combining mark, is written 0xCC 0x80: no lead byte below 0xCC begins one.
        if ($lead < 0xCC) {
            return false;
        }
        $codePoint = match (true) {
            $lead < 0xE0 => (($lead & 0x1F) << 6) | (ord($text[$offset + 1]) & 0x3F),
            $lead < 0xF0 => (($lead & 0x0F) << 12) | ((ord($text[$offset + 1]) & 0x3F) << 6) | (ord($text[$offset + 2]) & 0x3F),
            default => (($lead & 0x07) << 18)
                | ((ord($text[$offset + 1]) & 0x3F) << 12)
                | ((ord($text[$offset + 2]) & 0x3F) << 6)
                | (ord($text[$offset + 3]) & 0x3F),
        };
        $type = IntlChar::charType($codePoint);

        return (
            $type === IntlChar::CHAR_CATEGORY_NON_SPACING_MARK
            || $type === IntlChar::CHAR_CATEGORY_COMBINING_SPACING_MARK
            || $type === IntlChar::CHAR_CATEGORY_ENCLOSING_MARK
        );
    }
}
