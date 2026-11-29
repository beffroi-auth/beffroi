<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;

/**
 * Section 7: the values a filter compares on one candidate, counted before one is opened: those of the attributes a
 * resource holds a bounded number of values of, and, for the memberships, which no bound holds, the comparisons each
 * of their values meets, which the database counts.
 */
final readonly class ValuesCompared
{
    /**
     * @param array<string, array{AttributePath, int}> $perValue by the name of the attribute whose values the database
     *                                                           counts, its path and the comparisons each value meets
     */
    private function __construct(
        public int $perResource,
        public array $perValue,
    ) {
    }

    public static function ofAComparisonOn(AttributePath $path): self
    {
        return self::onEachValueOf($path, new self(1, []));
    }

    /**
     * A value path, whose filter is evaluated on each value of its attribute.
     */
    public static function onEachValueOf(AttributePath $path, self $filter): self
    {
        $most = $path->mostValues();
        if ($most !== null) {
            return new self($most * $filter->perResource, $filter->perValue);
        }
        $attribute = new AttributePath($path->extension, $path->attribute);

        return new self(0, [$attribute->name() => [$attribute, $filter->perResource]]);
    }

    public function plus(self $other): self
    {
        $perValue = $this->perValue;
        foreach ($other->perValue as $name => [$path, $comparisons]) {
            $perValue[$name] = [$path, ($perValue[$name][1] ?? 0) + $comparisons];
        }

        return new self($this->perResource + $other->perResource, $perValue);
    }
}
