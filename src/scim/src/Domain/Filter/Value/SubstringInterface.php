<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * RFC 7644 §3.4.2.2, Table 3: co, sw and ew.
 */
interface SubstringInterface extends ComparableInterface
{
    public function contains(ComparableInterface $other): bool;

    public function startsWith(ComparableInterface $other): bool;

    public function endsWith(ComparableInterface $other): bool;
}
