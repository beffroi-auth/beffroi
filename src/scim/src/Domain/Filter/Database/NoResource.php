<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

final readonly class NoResource implements DatabaseConditionInterface
{
    public function accept(DatabaseConditionVisitorInterface $visitor): mixed
    {
        return $visitor->nothing();
    }
}
