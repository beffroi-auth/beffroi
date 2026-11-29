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
        [$provisioned, $absent] = $this->readAgain($granted->record);
        // Last: once the token is renewed, nothing but the answer that carries it may fail.
        $token = $this->renewal?->renew($granted->record, $granted->presentedDigest);

        return new ClientInformationResponse(
            ClientInformationResponse::INFORMED,
            $granted->record,
            $endpoint,
            registrationAccessToken: $token,
            provisioned: $provisioned,
            absent: $absent,
        );
    }

    /**
     * RFC 7592 §3, RFC 7591 §5
     *
     * What the provider takes for the members the row leaves out, and the pages of the row it reads as absent, which the
     * row keeps until the client replaces itself. A row the reader refuses now serves as no client, and is answered as it
     * is kept.
     *
     * @return array{array<string, mixed>, list<string>}
     */
    private function readAgain(ClientRecord $record): array
    {
        if ($this->reader === null) {
            return [[], []];
        }
        $registered = $record->asRegistered();
        try {
            return [
                $this->reader->readWithWhatItProvisions($record->clientId, $registered, $record->secret !== null)->provisioned,
                $this->reader->unshownPagesIn($record->clientId, $registered),
            ];
        } catch (UnreadableClientMetadataException) {
            return [[], []];
        }
    }
}
