<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

final readonly class AnyOf implements DatabaseConditionInterface
{
    public function __construct(
        public DatabaseConditionInterface $left,
        public DatabaseConditionInterface $right,
    ) {
    }

    public function accept(DatabaseConditionVisitorInterface $visitor): mixed
    {
        return $visitor->anyOf($this->left, $this->right);
    }
}
