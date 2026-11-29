<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Metadata;

/**
 * RFC 7591 §2
 *
 * What a client sends, in its request or under a statement an authority signed, which a registration reads without the
 * members this provider does not understand.
 */
interface SentMembersInterface extends ClientMetadataSourceInterface
{
    /**
     * @param list<string> $members
     */
    public function without(array $members): self;
}
