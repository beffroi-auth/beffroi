<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Exception\LogicException;
use function is_string;
use const MB_CASE_FOLD;
use function mb_convert_case;
use Normalizer;
use function preg_match;
use function str_ends_with;
use function str_starts_with;
use function strcmp;
use function strlen;
use function strpos;
use function strtolower;

/**
 * A case insensitive string in the form of the canonical caseless match, NFD(toCasefold(NFD(x))) (The Unicode
 * Standard §3.13, D145), with the full case folding of mbstring (spec/scim.md section 6.7).
 */
final readonly class CaselessString implements SubstringInterface, OrderedInterface
{
    private function __construct(
        private string $form,
    ) {
    }

    /**
     * @throws LogicException when the value is not UTF-8, which no JSON string can be
     */
    public static function of(string $value): self
    {
        // US-ASCII is its own NFD, and its full case folding is its lower case.
        if (preg_match('/[^\x00-\x7F]/', $value) !== 1) {
            return new self(strtolower($value));
        }
        // D145: « Normalization is not required before case folding, except for the character U+0345 COMBINING GREEK
        // YPOGEGRAMMENI and any characters that have it as part of their canonical decomposition », all of which
        // the block of Greek Extended holds.
        $folded = preg_match('/[\x{345}\x{1F00}-\x{1FFF}]/u', $value) === 1 ? self::decomposed($value) : $value;

        return new self(self::decomposed(mb_convert_case($folded, MB_CASE_FOLD, 'UTF-8')));
    }

    public function equalityForm(): string
    {
        return $this->form;
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->form === $this->form;
    }

    /**
     * Section 6.7: an occurrence a combining mark follows is none, so that "e" is no substring of "é".
     */
    public function contains(ComparableInterface $other): bool
    {
        if (! $other instanceof self) {
            return false;
        }
        if ($other->form === '') {
            return true;
        }
        $from = 0;
        while (($found = strpos($this->form, $other->form, $from)) !== false) {
            if (! $this->markAt($found + strlen($other->form))) {
                return true;
            }
            $from = $found + 1;
        }

        return false;
    }

    public function startsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && str_starts_with($this->form, $other->form) && ($other->form === '' || ! $this->markAt(strlen($other->form)));
    }

    public function endsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && str_ends_with($this->form, $other->form);
    }

    public function compareTo(ComparableInterface $other): int
    {
        if (! $other instanceof self) {
            throw new LogicException('A string is ordered beside another string only.');
        }

        return strcmp($this->form, $other->form);
    }

    /**
     * The offset is the end of an occurrence of a string of UTF-8, so the first byte of a code point or the end.
     */
    private function markAt(int $offset): bool
    {
        return preg_match('/\p{M}/Au', $this->form, offset: $offset) === 1;
    }

    private static function decomposed(string $value): string
    {
        $decomposed = Normalizer::normalize($value, Normalizer::FORM_D);
        if (! is_string($decomposed)) {
            throw new LogicException('A string compared without case is written in UTF-8.');
        }

        return $decomposed;
    }
}
