<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Scim\Exception\LogicException;
use function is_string;
use function mb_strtolower;
use Normalizer;
use function strrpos;
use function substr;

/**
 * spec/scim.md section 6.7, decision 0065: an address is equal to another by its local part in NFC and in lower case
 * and its domain as the A-label EmailDomain writes, a value whose domain is no name of the DNS by its caseless form;
 * its other operators compare its caseless form.
 */
final class Address implements SubstringInterface, OrderedInterface
{
    private ?string $form = null;

    private ?CaselessString $caseless = null;

    /**
     * Each form is computed when a comparison first asks for it, and once: an equality needs the IDNA of the domain,
     * the other operators the canonical caseless match.
     */
    private function __construct(
        private readonly string $value,
    ) {
    }

    public static function of(string $value): self
    {
        return new self($value);
    }

    public function equalityForm(): string
    {
        return $this->form ??= self::addressForm($this->value) ?? $this->caseless()->equalityForm();
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->equalityForm() === $this->equalityForm();
    }

    public function contains(ComparableInterface $other): bool
    {
        return $other instanceof self && $this->caseless()->contains($other->caseless());
    }

    public function startsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && $this->caseless()->startsWith($other->caseless());
    }

    public function endsWith(ComparableInterface $other): bool
    {
        return $other instanceof self && $this->caseless()->endsWith($other->caseless());
    }

    public function compareTo(ComparableInterface $other): int
    {
        if (! $other instanceof self) {
            throw new LogicException('An address is ordered beside another address only.');
        }

        return $this->caseless()->compareTo($other->caseless());
    }

    private function caseless(): CaselessString
    {
        return $this->caseless ??= CaselessString::of($this->value);
    }

    private static function addressForm(string $value): ?string
    {
        try {
            $domain = EmailDomain::ofAddress($value);
        } catch (InvalidArgumentException) {
            return null;
        }
        $localPart = Normalizer::normalize(substr($value, 0, (int) strrpos($value, '@')), Normalizer::FORM_C);

        return is_string($localPart) ? mb_strtolower($localPart) . '@' . $domain->value : null;
    }
}
