<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * A kind whose values are OrderedInterface: gt, ge, lt and le apply to it.
 */
interface OrderedKindInterface extends ValueKindInterface
{
}
