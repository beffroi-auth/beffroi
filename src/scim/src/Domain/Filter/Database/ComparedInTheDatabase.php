<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\ComparableInterface;

final readonly class ComparedInTheDatabase implements DatabaseConditionInterface
{
    public function __construct(
        public AttributePath $path,
        public ComparisonOperator $operator,
        public ComparableInterface $operand,
    ) {
    }

    public function accept(DatabaseConditionVisitorInterface $visitor): mixed
    {
        return $visitor->comparison($this->path, $this->operator, $this->operand);
    }
}
