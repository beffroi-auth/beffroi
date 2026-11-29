<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\Metadata;

/**
 * RFC 7591 §3.2.1
 *
 * What the provider takes for a member the client did not send, which a registration answers with what it registered.
 */
interface ProvisionedMembersInterface extends ClientMetadataSourceInterface
{
}
