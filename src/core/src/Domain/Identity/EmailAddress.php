<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use const FILTER_FLAG_EMAIL_UNICODE;
use const FILTER_VALIDATE_EMAIL;
use function filter_var;
use function is_string;
use function mb_strtolower;
use function preg_replace;
use Beffroi\Core\Exception\InvalidArgumentException;
use Normalizer;
use function sprintf;
use Stringable;
use function str_contains;
use function str_ends_with;
use function str_starts_with;
use function strlen;
use function strrpos;
use function strtolower;
use function substr;

final readonly class EmailAddress implements Stringable
{
    public function __construct(
        public string $value,
    ) {
        if (filter_var($value, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE) === false) {
            throw new InvalidArgumentException(sprintf('"%s" is not a valid email address.', $value));
        }
        if (! self::isQuotedWholeOrNotAtAll(substr($value, 0, (int) strrpos($value, '@')))) {
            throw new InvalidArgumentException(sprintf('"%s" is not a valid email address: its local part is quoted whole or not at all.', $value));
        }
    }

    /**
     * RFC 5322 §3.4.1: the obsolete forms that quote a word of a local part, "alice".x, spell the mailbox alice.x
     * otherwise than it folds; only a local part quoted as a whole is read unquoted (`unquoted()`).
     */
    private static function isQuotedWholeOrNotAtAll(string $localPart): bool
    {
        if (! str_contains($localPart, '"')) {
            return true;
        }
        if (strlen($localPart) < 2 || ! str_starts_with($localPart, '"') || ! str_ends_with($localPart, '"')) {
            return false;
        }

        return ! str_contains(preg_replace('/\\\\./su', '', substr($localPart, 1, -1)) ?? '"', '"');
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function ofAnySpelling(string $address): self
    {
        $domain = EmailDomain::ofAddress($address);

        return new self(substr($address, 0, (int) strrpos($address, '@')) . '@' . $domain->value);
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }

    /**
     * RFC 4343 §3
     *
     * Federation reads the domain through EmailDomain::ofAddress(), never through this.
     */
    public function domain(): string
    {
        return strtolower(substr($this->value, (int) strrpos($this->value, '@') + 1));
    }

    /**
     * The local part too is folded, as the blind index of an address folds it; RFC 5321 §2.4 leaves it to the
     * receiving server.
     */
    public function isTheSameMailboxAs(self $other): bool
    {
        return $this->localPart() === $other->localPart() && $this->domain() === $other->domain();
    }

    /**
     * RFC 6532 §3.1: read unquoted, brought to Normalization Form C, then lowercased.
     */
    public static function foldedLocalPart(string $localPart): string
    {
        $unquoted = self::unquoted($localPart);
        $normalized = Normalizer::normalize($unquoted, Normalizer::FORM_C);

        return mb_strtolower(is_string($normalized) ? $normalized : $unquoted);
    }

    private function localPart(): string
    {
        return self::foldedLocalPart(substr($this->value, 0, (int) strrpos($this->value, '@')));
    }

    /**
     * RFC 5322 §3.2.4: a quoted local part is its content, each quoted pair its character, so that "alice" is alice and
     * no quoting makes a mailbox another one; one that quotes what an atom cannot hold matches no unquoted local part.
     */
    public static function unquoted(string $localPart): string
    {
        if (strlen($localPart) < 2 || ! str_starts_with($localPart, '"') || ! str_ends_with($localPart, '"')) {
            return $localPart;
        }

        return preg_replace('/\\\\(.)/su', '$1', substr($localPart, 1, -1)) ?? $localPart;
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
