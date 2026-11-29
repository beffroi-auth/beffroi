<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Text;

use IntlChar;
use function is_string;
use function mb_ord;
use function mb_str_split;
use Normalizer;
use function preg_match;

/**
 * UAX #15 §13, the Stream-Safe Text Format: no run of more than 30 non-starters once the string is in NFKD, past which
 * the canonical reordering of a normalization costs the square of the run. Each string of the record is held to it
 * (spec/scim.md P-9), and each string of a filter.
 */
final readonly class StreamSafeText
{
    public const int NON_STARTERS = 30;

    public static function holds(string $text): bool
    {
        if (preg_match('/[^\x00-\x7F]/', $text) !== 1) {
            return true;
        }
        $decompositions = [];
        $run = 0;
        foreach (mb_str_split($text) as $character) {
            foreach ($decompositions[$character] ??= self::nonStarters($character) as $nonStarter) {
                $run = $nonStarter ? $run + 1 : 0;
                if ($run > self::NON_STARTERS) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * The NFKD of one code point alone, which a run reads as the NFKD of the whole string: the reordering of the whole
     * moves non-starters inside their run and changes no run's length.
     *
     * @return list<bool> whether each code point of its NFKD is a non-starter
     */
    private static function nonStarters(string $character): array
    {
        $decomposed = Normalizer::normalize($character, Normalizer::FORM_KD);
        $nonStarters = [];
        foreach (mb_str_split(is_string($decomposed) ? $decomposed : $character) as $codePoint) {
            $nonStarters[] = IntlChar::getCombiningClass(mb_ord($codePoint)) !== 0;
        }

        return $nonStarters;
    }
}
