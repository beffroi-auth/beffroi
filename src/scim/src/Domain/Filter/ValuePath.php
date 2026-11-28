<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use function array_any;

/**
 * RFC 7644 §3.4.2.2, Table 5, valuePath: it matches when one value of its attribute matches its filter whole.
 */
final readonly class ValuePath implements FilterInterface
{
    public function __construct(
        private AttributePath $path,
        private FilterInterface $filter,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return array_any($resource->nodes($this->path), fn (Representation $value): bool => $this->filter->matches($value));
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return true;
    }

    /**
     * Its filter is evaluated on each value of its attribute.
     */
    public function valuesCompared(): int
    {
        return $this->path->mostValues() * $this->filter->valuesCompared();
    }

    /**
     * Section 6.8: the database knows of a value of an attribute, never of which value matched which comparison.
     */
    public function exactCondition(): ?DatabaseConditionInterface
    {
        return null;
    }

    public function candidateCondition(): ?DatabaseConditionInterface
    {
        return $this->filter->candidateCondition();
    }
}
