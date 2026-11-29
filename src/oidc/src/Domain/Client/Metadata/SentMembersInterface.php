<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Metadata;

use Beffroi\Oidc\Exception\InvalidClientMetadataException;

/**
 * RFC 7591 §2
 *
 * What a client sends, in its request or under a statement an authority signed, which a registration reads without the
 * members this provider does not understand.
 */
interface SentMembersInterface extends ClientMetadataSourceInterface
{
    /**
     * Of the same kind, so that what the provider believes of its members does not change.
     *
     * @param list<string> $members
     *
     * @throws InvalidClientMetadataException
     */
    public function without(array $members): static;
}
