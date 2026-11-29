<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;
use Beffroi\Scim\Domain\Filter\Value\OrderedInterface;
use Beffroi\Scim\Domain\Filter\Value\OrderedKindInterface;
use Beffroi\Scim\Domain\Filter\Value\SubstringInterface;
use Beffroi\Scim\Domain\Filter\Value\SubstringKindInterface;
use Beffroi\Scim\Domain\Filter\Value\ValueKindInterface;
use function strtolower;

/**
 * RFC 7644 §3.4.2.2, Figure 1, compareOp: the attribute operators of Table 3 that take a value, read without case.
 */
enum ComparisonOperator: string
{
    case Equal = 'eq';
    case NotEqual = 'ne';
    case Contains = 'co';
    case StartsWith = 'sw';
    case EndsWith = 'ew';
    case GreaterThan = 'gt';
    case GreaterThanOrEqual = 'ge';
    case LessThan = 'lt';
    case LessThanOrEqual = 'le';

    /**
     * strtolower() folds ASCII alone, so that no folding of Unicode brings a word onto an operator.
     */
    public static function named(string $word): ?self
    {
        return self::tryFrom(strtolower($word));
    }

    /**
     * Table 3, spec/scim.md section 6.8: co, sw and ew take strings, gt, ge, lt and le what has an order.
     */
    public function appliesTo(ValueKindInterface $kind): bool
    {
        return match ($this) {
            self::Equal, self::NotEqual => true,
            self::Contains, self::StartsWith, self::EndsWith => $kind instanceof SubstringKindInterface,
            self::GreaterThan, self::GreaterThanOrEqual, self::LessThan, self::LessThanOrEqual => $kind instanceof OrderedKindInterface,
        };
    }

    /**
     * RFC 7643 §2.5, spec/scim.md section 6.7: eq null matches an unassigned attribute, ne null an assigned one.
     */
    public function takesNull(): bool
    {
        return $this === self::Equal || $this === self::NotEqual;
    }

    public function holds(ComparableInterface $value, ComparableInterface $operand): bool
    {
        return match ($this) {
            self::Equal => $value->equals($operand),
            self::NotEqual => ! $value->equals($operand),
            self::Contains => $value instanceof SubstringInterface && $value->contains($operand),
            self::StartsWith => $value instanceof SubstringInterface && $value->startsWith($operand),
            self::EndsWith => $value instanceof SubstringInterface && $value->endsWith($operand),
            self::GreaterThan => $value instanceof OrderedInterface && $value->compareTo($operand) > 0,
            self::GreaterThanOrEqual => $value instanceof OrderedInterface && $value->compareTo($operand) >= 0,
            self::LessThan => $value instanceof OrderedInterface && $value->compareTo($operand) < 0,
            self::LessThanOrEqual => $value instanceof OrderedInterface && $value->compareTo($operand) <= 0,
        };
    }

    /**
     * Over the values of an attribute, compared to null.
     *
     * @param bool $assigned whether the attribute holds a value
     */
    public function holdsAgainstNull(bool $assigned): bool
    {
        return $this === self::Equal ? ! $assigned : $assigned;
    }

    /**
     * Over the values of an attribute, compared to a literal that names no value it can hold: every value differs
     * from it, and none is equal to it, contains it or is ordered beside it.
     *
     * @param bool $assigned whether the attribute holds a value
     */
    public function holdsAgainstNothing(bool $assigned): bool
    {
        return $this === self::NotEqual && $assigned;
    }
}
