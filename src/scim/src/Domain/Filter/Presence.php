<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Database\DatabaseConditionInterface;
use Beffroi\Scim\Domain\Filter\Database\PresentInTheDatabase;

/**
 * RFC 7644 §3.4.2.2, Table 3, pr: a value that is neither null nor empty, or a complex value that holds one.
 */
final readonly class Presence implements FilterInterface
{
    public function __construct(
        private AttributePath $path,
    ) {
    }

    public function matches(Representation $resource): bool
    {
        return $resource->isPresent($this->path);
    }

    public function comparesBeyondIdentifiers(): bool
    {
        return ! $this->path->leaf()->identifier;
    }

    public function valuesCompared(): int
    {
        return $this->path->mostValues();
    }

    public function exactCondition(): ?DatabaseConditionInterface
    {
        return $this->path->insideAValuePath ? null : $this->condition();
    }

    public function candidateCondition(): ?DatabaseConditionInterface
    {
        return $this->condition();
    }

    private function condition(): ?DatabaseConditionInterface
    {
        return $this->path->leaf()->presenceInTheDatabase ? new PresentInTheDatabase($this->path->outsideAValuePath()) : null;
    }
}
