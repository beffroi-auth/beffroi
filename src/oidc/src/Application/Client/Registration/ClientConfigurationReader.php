<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Port\ClientConfigurationEndpointInterface;
use SensitiveParameter;

/**
 * RFC 7592 §2.1, §3
 *
 * A read writes: it answers a registration access token drawn anew. The secret is not answered again, what is kept
 * recognising it without reading it back. Built without a renewal, it answers no token.
 */
final readonly class ClientConfigurationReader
{
    public function __construct(
        private ClientConfigurationAccess $access,
        private ClientConfigurationEndpointInterface $endpoints,
        private ?RegistrationAccessTokenRenewal $renewal = null,
    ) {
    }

    /**
     * @throws UnauthorizedClientConfigurationException
     */
    public function read(Tenant $tenant, string $clientId, #[SensitiveParameter] ?string $authorizationHeader): ClientInformationResponse
    {
        $record = $this->access->granted($tenant, $clientId, $authorizationHeader);
        $token = $this->renewal?->renew($record);

        return new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            $record,
            $this->endpoints->clientConfigurationFor($tenant, $record->clientId),
            registrationAccessToken: $token,
        );
    }
}
