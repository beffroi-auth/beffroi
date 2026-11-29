<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

/**
 * A kind whose values are normalized and folded before they compare, a cost that varies with the script of the text
 * and that the bytes folded bound (spec/scim.md section 7).
 */
interface FoldingKindInterface extends ValueKindInterface
{
}
