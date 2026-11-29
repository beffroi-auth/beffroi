<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use function base64_decode;
use function is_string;
use function preg_match;
use function rtrim;
use function strlen;

/**
 * RFC 7643 §2.3.6: a binary value, compared by the octets its base64 encodes, its trailing padding optional; it has
 * no order (RFC 7644 §3.4.2.2, Table 3).
 */
final readonly class Octets implements ComparableInterface
{
    private function __construct(
        private string $octets,
    ) {
    }

    /**
     * RFC 4648 §4
     */
    public static function ofBase64(string $value): ?self
    {
        // The strict decoding of PHP still skips the spaces RFC 4648 §3.3 has rejected: the alphabet is read first.
        if (preg_match('/^[A-Za-z0-9+\/]*+={0,2}$/D', $value) !== 1) {
            return null;
        }
        $unpadded = rtrim($value, '=');
        $octets = (strlen($unpadded) % 4) === 1 ? false : base64_decode($unpadded, true);

        return is_string($octets) ? new self($octets) : null;
    }

    public function equalityForm(): string
    {
        return $this->octets;
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->octets === $this->octets;
    }
}
