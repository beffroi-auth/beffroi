<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;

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

    /**
     * Section 6.8: its filter is evaluated on every value, whatever the first ones answer.
     */
    public function matches(Representation $resource): bool
    {
        $matches = false;
        foreach ($resource->nodes($this->path) as $value) {
            $matches = $this->filter->matches($value) || $matches;
        }

        return $matches;
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return true;
    }

    /**
     * Its filter is evaluated on each value of its attribute.
     */
    public function valuesCompared(): ValuesCompared
    {
        return ValuesCompared::onEachValueOf($this->path, $this->filter->valuesCompared());
    }

    public function paths(): array
    {
        return [$this->path, ...$this->filter->paths()];
    }

    /**
     * Section 6.8: the database knows of a value of an attribute, never of which value matched which comparison.
     */
    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return null;
    }

    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->filter->candidateCondition($counted);
    }
}
