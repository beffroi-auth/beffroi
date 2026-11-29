<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Core\Domain\Identity\EmailAddressFold;
use Beffroi\Scim\Exception\LogicException;

/**
 * spec/scim.md section 6.7, decision 0065: an address is equal to another by the fold the blind index of an address
 * holds (EmailAddressFold); its other operators compare its caseless form.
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
        return $this->form ??= new EmailAddressFold($this->value)->value;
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
}
