<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\RequestObject;

use Beffroi\Core\Domain\Key\SignatureAlgorithmInterface;

/**
 * OIDC Registration §2, RFC 9101 §6.1
 */
interface RequestObjectSigningInterface
{
    /**
     * @param list<non-empty-string> $wired the algorithms the provider verifies signatures with
     */
    public function accepts(?string $algorithm, array $wired): bool;

    /**
     * Whether an object signed with this algorithm, one the provider verifies signatures with, is read.
     */
    public function readsObjectsSignedWith(SignatureAlgorithmInterface $algorithm): bool;

    public function acceptsUnsigned(): bool;

    public function needsPublishedKeys(): bool;
}
