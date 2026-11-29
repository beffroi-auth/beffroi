<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Application\Client\ClientMetadataReader;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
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
        private ?ClientMetadataReader $reader = null,
    ) {
    }

    /**
     * @throws UnauthorizedClientConfigurationException
     */
    public function read(Tenant $tenant, string $clientId, #[SensitiveParameter] ?string $authorizationHeader): ClientInformationResponse
    {
        $granted = $this->access->grantedConfiguration($tenant, $clientId, $authorizationHeader);
        $endpoint = $this->endpoints->clientConfigurationFor($tenant, $granted->record->clientId);
        $provisioned = $this->provisionedFor($granted->record);
        // Last: once the token is renewed, nothing but the answer that carries it may fail.
        $token = $this->renewal?->renew($granted->record, $granted->presentedDigest);

        return new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            $granted->record,
            $endpoint,
            registrationAccessToken: $token,
            provisioned: $provisioned,
        );
    }

    /**
     * RFC 7592 §3
     *
     * A row the reader refuses now serves as no client, and is answered as it is kept.
     *
     * @return array<string, mixed>
     */
    private function provisionedFor(ClientRecord $record): array
    {
        if ($this->reader === null) {
            return [];
        }
        try {
            return $this->reader->readWithWhatItProvisions($record->clientId, $record->asRegistered(), $record->secret !== null)->provisioned;
        } catch (UnreadableClientMetadataException) {
            return [];
        }
    }
}
