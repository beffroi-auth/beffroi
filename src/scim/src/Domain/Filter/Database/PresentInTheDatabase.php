<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Database;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;

final readonly class PresentInTheDatabase implements DatabaseConditionInterface
{
    public function __construct(
        public AttributePath $path,
    ) {
    }

    public function accept(DatabaseConditionVisitorInterface $visitor): mixed
    {
        return $visitor->presence($this->path);
    }
}
