<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client;

use Beffroi\Oidc\Domain\Client\ClientRegistration;

/**
 * RFC 7591 §3.2.1
 */
final readonly class ProvisionedRegistration
{
    /**
     * @param array<string, mixed> $provisioned what the provider takes for each member the client left out, or applies
     *                                          in place of what it sent, as a client would register it, none of the
     *                                          members of the provider (decision 0043)
     */
    public function __construct(
        public ClientRegistration $registration,
        public array $provisioned,
    ) {
    }
}
