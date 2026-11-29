<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Exception\LogicException;

/**
 * RFC 7644 §3.4.2.2, Table 3: gt, ge, lt and le.
 */
interface OrderedInterface extends ComparableInterface
{
    /**
     * @return int below zero, zero or above zero as this value comes before the other, with it or after it
     *
     * @throws LogicException when the other is no value of the same kind
     */
    public function compareTo(ComparableInterface $other): int;
}
