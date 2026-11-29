<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use function is_bool;
use function is_string;

/**
 * RFC 7644 §3.4.2.2, Figure 1: the compValue of an attribute expression, a JSON literal, a number or a string as
 * RFC 8259 writes them. A number keeps the digits it was written with: no attribute the provider serves is a number.
 */
final readonly class Literal
{
    private function __construct(
        private string|bool|null $value,
        private bool $number,
    ) {
    }

    public static function string(string $value): self
    {
        return new self($value, false);
    }

    public static function number(string $digits): self
    {
        return new self($digits, true);
    }

    public static function boolean(bool $value): self
    {
        return new self($value, false);
    }

    public static function null(): self
    {
        return new self(null, false);
    }

    public function isNull(): bool
    {
        return $this->value === null;
    }

    public function asString(): ?string
    {
        return is_string($this->value) && ! $this->number ? $this->value : null;
    }

    public function asBoolean(): ?bool
    {
        return is_bool($this->value) ? $this->value : null;
    }
}
