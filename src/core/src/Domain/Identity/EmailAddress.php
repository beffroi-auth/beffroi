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
use ReflectionClass;
use ReflectionProperty;
use SensitiveParameter;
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
    /**
     * An address said, which a local part quoted in part is not: RFC 5322 §3.4.1 keeps the obsolete forms that quote a
     * word of it, "alice".x, which spell the mailbox alice.x otherwise than it folds.
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        public string $value,
    ) {
        self::assertIsAnAddress($value, sprintf('"%s" is not a valid email address.', $value));
        if (self::quotesAPart(self::localPartOf($value))) {
            throw new InvalidArgumentException(sprintf('"%s" is not a valid email address: its local part is quoted whole or not at all.', $value));
        }
    }

    /**
     * An address read back as it was written, a local part quoted in part included: one written before such a local
     * part was refused is folded as written, and named by beffroi:user:reindex until it is changed. Its refusal quotes
     * no value, which is personal data (decision 0011).
     *
     * @throws InvalidArgumentException
     */
    public static function asWritten(#[SensitiveParameter] string $value): self
    {
        self::assertIsAnAddress($value, 'A stored email address is not a valid email address.');
        $address = new ReflectionClass(self::class)->newInstanceWithoutConstructor();
        new ReflectionProperty(self::class, 'value')->setValue($address, $value);

        return $address;
    }

    /**
     * A local part quoted in part, which only an address read as written holds.
     */
    public function isQuotedInPart(): bool
    {
        return self::quotesAPart(self::localPartOf($this->value));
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
        return self::foldedLocalPart(self::localPartOf($this->value));
    }

    /**
     * RFC 5322 §3.2.4: a local part quoted whole is its content, each quoted pair its character, so that "alice" is
     * alice and no quoting makes a mailbox another one; one that quotes what an atom cannot hold matches no unquoted
     * local part, and one quoted in part is read as written. In one pass: a quoted pair gives a byte away and a quote
     * outside a pair none, so that what was replaced beyond the bytes given away tells such a quote.
     */
    private static function unquoted(string $localPart): string
    {
        $length = strlen($localPart);
        if ($length < 2 || ! str_starts_with($localPart, '"') || ! str_ends_with($localPart, '"')) {
            return $localPart;
        }
        $unquoted = preg_replace('/\\\\(.)|(")/su', '$1$2', substr($localPart, 1, -1), -1, $replaced);

        return $unquoted !== null && $replaced === ($length - 2 - strlen($unquoted)) ? $unquoted : $localPart;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertIsAnAddress(#[SensitiveParameter] string $value, string $refusal): void
    {
        if (filter_var($value, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE) === false) {
            throw new InvalidArgumentException($refusal);
        }
    }

    private static function quotesAPart(string $localPart): bool
    {
        return str_contains($localPart, '"') && ! self::isQuotedWhole($localPart);
    }

    /**
     * RFC 5322 §3.2.4: quotes around the whole local part, and none inside but in a quoted pair.
     */
    private static function isQuotedWhole(string $localPart): bool
    {
        return self::unquoted($localPart) !== $localPart;
    }

    private static function localPartOf(string $value): string
    {
        return substr($value, 0, (int) strrpos($value, '@'));
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
