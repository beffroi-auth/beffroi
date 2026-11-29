<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\ComparedInTheDatabase;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\NoResource;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;

/**
 * RFC 7644 §3.4.2.2, attrExp with a compareOp: it matches when one value of the attribute holds (Table 3).
 */
final readonly class Comparison implements FilterInterface
{
    /**
     * @param ComparableInterface|null $operand null when the value of the filter names none the attribute can hold
     */
    public function __construct(
        private AttributePath $path,
        private ComparisonOperator $operator,
        private ?ComparableInterface $operand,
    ) {
    }

    /**
     * Section 6.8: every value is compared, whatever the first ones answer.
     */
    public function matches(Representation $resource): bool
    {
        $operand = $this->operand;
        if ($operand === null) {
            return $this->operator->holdsAgainstNothing($resource->values($this->path) !== []);
        }
        $holds = false;
        foreach ($resource->comparables($this->path) as $value) {
            $holds = $this->operator->holds($value, $operand) || $holds;
        }

        return $holds;
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return ! ($this->path->leaf()->identifier && $this->operator === ComparisonOperator::Equal);
    }

    public function valuesCompared(): ValuesCompared
    {
        return ValuesCompared::ofAComparisonOn($this->path);
    }

    public function paths(): array
    {
        return [$this->path->outsideAValuePath()];
    }

    public function exactCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->path->insideAValuePath ? null : $this->condition($counted);
    }

    public function candidateCondition(bool $counted = false): ?DatabaseConditionInterface
    {
        return $this->condition($counted);
    }

    /**
     * @param bool $counted whether the condition is the one a bound is counted on, which no personal value decides
     */
    private function condition(bool $counted): ?DatabaseConditionInterface
    {
        $leaf = $this->path->leaf();
        if (! $leaf->answersInTheDatabase($this->operator) || $counted && $leaf->personal) {
            return null;
        }

        return $this->operand === null
            ? new NoResource()
            : new ComparedInTheDatabase($this->path->outsideAValuePath(), $this->operator, $this->operand);
    }
}
