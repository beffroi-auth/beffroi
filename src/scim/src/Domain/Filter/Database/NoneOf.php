<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

final readonly class NoneOf implements DatabaseConditionInterface
{
    public function __construct(
        public DatabaseConditionInterface $condition,
    ) {
    }

    public function accept(DatabaseConditionVisitorInterface $visitor): mixed
    {
        return $visitor->noneOf($this->condition);
    }
}
