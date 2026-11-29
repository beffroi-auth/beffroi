<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Domain\Filter\Literal;

/**
 * RFC 7643 §4.1.1, RFC 7644 §5, decision 0065: a userName compared by the form PRECIS enforces. A value the profile
 * refuses names no username (spec/scim.md section 6.7).
 */
final readonly class UsernameType implements SubstringKindInterface, OrderedKindInterface, FoldingKindInterface
{
    public function __construct(
        private UsernameFormInterface $usernames,
    ) {
    }

    public function operand(Literal $literal): ?ExactString
    {
        $enforced = $this->usernames->enforced(JsonTypes::stringOperand($literal));

        return $enforced === null ? null : new ExactString($enforced);
    }

    /**
     * A directory writes no username the profile refuses; one written before it applied is compared as written, as
     * the core compares it.
     */
    public function value(mixed $value): ?ExactString
    {
        $username = JsonTypes::string($value);

        return $username === null ? null : new ExactString($this->usernames->enforced($username) ?? $username);
    }
}
