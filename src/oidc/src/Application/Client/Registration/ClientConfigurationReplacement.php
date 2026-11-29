<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use function array_key_exists;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Application\Client\ClientMetadataReader;
use Beffroi\Oidc\Application\Client\Method\SecretKeepingMethodInterface;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Client\Metadata\RegisteredMembers;
use Beffroi\Oidc\Domain\Client\Registration\ClientInformationResponse;
use Beffroi\Oidc\Domain\Client\Registration\RegistrationRequest;
use Beffroi\Oidc\Exception\InvalidClientMetadataException;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Exception\UnreadableClientMetadataException;
use Beffroi\Oidc\Port\ClientConfigurationEndpointInterface;
use Beffroi\Oidc\Port\ClientRegistrationPolicyInterface;
use Beffroi\Oidc\Port\ClientStoreInterface;
use function is_string;
use function sprintf;

/**
 * RFC 7592 §2.2, §3
 *
 * The replacement is written with the registration access token it answers, drawn anew, in one write: a request that
 * lost the token to another writes nothing. Built without a renewal, it answers no token.
 *
 * A signed statement's members still outrank the replacement: an attested client keeps what its authority signed, and a
 * client keeps what the initial access token that registered it gave.
 */
final readonly class ClientConfigurationReplacement
{
    /**
     * @var list<string>
     */
    private const array ASSIGNED_BY_THE_PROVIDER = [
        'client_id_issued_at',
        'client_secret_expires_at',
        'registration_access_token',
        'registration_client_uri',
    ];

    private const string CLIENT_ID = 'client_id';

    private const string CLIENT_SECRET = 'client_secret';

    public function __construct(
        private ClientConfigurationAccess $access,
        private ClientMetadataReader $reader,
        private ClientRegistrationPolicyInterface $policies,
        private RegistrationUnderThePolicy $registrations,
        private ClientStoreInterface $clients,
        private ClientConfigurationEndpointInterface $endpoints,
        private ?RegistrationAccessTokenRenewal $renewal = null,
    ) {
    }

    /**
     * @throws UnauthorizedClientConfigurationException
     * @throws UnreadableClientMetadataException
     */
    public function replace(Tenant $tenant, string $clientId, RegistrationRequest $request): ClientInformationResponse
    {
        $granted = $this->access->grantedConfiguration($tenant, $clientId, $request->authorizationHeader);
        $record = $granted->record;
        $members = $request->members();
        self::assertItNamesItself($record, $members);
        self::assertItWritesNothingTheProviderAssigned($record, $members);
        $this->assertItEchoesItsOwnSecret($record, $members);
        unset($members[self::CLIENT_ID], $members[self::CLIENT_SECRET]);

        $kept = $this->registrations->read(
            $tenant,
            $record->clientId,
            $record->attestation(),
            $members,
            $this->policies->policyFor($tenant),
            $record->secret,
            $record->grants(),
            $record->administration,
            self::statementOf($record),
        );
        $record->replaceWith($kept->metadata, $kept->assigned, $kept->secret);
        $endpoint = $this->endpoints->clientConfigurationFor($tenant, $record->clientId);
        // Last: once the token is renewed, nothing but the answer that carries it may fail.
        $token = $this->renewal?->renew($record, $granted->presentedDigest);
        if ($token === null) {
            $this->clients->save($record);
        }

        return new ClientInformationResponse(ClientInformationResponse::INFORMED, $record, $endpoint, $kept->drawnSecret, $token, $kept->provisioned);
    }

    /**
     * @param array<string, mixed> $members
     *
     * @throws InvalidClientMetadataException
     */
    private static function assertItNamesItself(ClientRecord $record, array $members): void
    {
        $named = $members[self::CLIENT_ID] ?? null;
        if (! is_string($named) || $named !== $record->clientId) {
            throw new InvalidClientMetadataException(
                self::CLIENT_ID,
                self::source(),
                sprintf(
                    'A client replacing its own registration names itself, and the client "%s" is the one this endpoint answers for (RFC 7592 section 2.2).',
                    $record->clientId,
                ),
            );
        }
    }

    /**
     * @param array<string, mixed> $members
     *
     * @throws InvalidClientMetadataException
     */
    private static function assertItWritesNothingTheProviderAssigned(ClientRecord $record, array $members): void
    {
        foreach (self::ASSIGNED_BY_THE_PROVIDER as $member) {
            if (array_key_exists($member, $members)) {
                throw new InvalidClientMetadataException(
                    $member,
                    self::source(),
                    sprintf(
                        'The member "%s" of the client "%s" is what the provider assigned, and a replacement does not carry it (RFC 7592 section 2.2).',
                        $member,
                        $record->clientId,
                    ),
                );
            }
        }
    }

    /**
     * @param array<string, mixed> $members
     *
     * @throws InvalidClientMetadataException
     */
    private function assertItEchoesItsOwnSecret(ClientRecord $record, array $members): void
    {
        if (! array_key_exists(self::CLIENT_SECRET, $members)) {
            return;
        }
        $kept = $record->secret;
        $presented = $members[self::CLIENT_SECRET];
        $method = $this->reader->authenticationMethodOf($record->clientId, $record->asRegistered());
        $holds = is_string($presented) && $kept !== null && $method instanceof SecretKeepingMethodInterface && $method->holdsSecret($presented, $kept);
        if (! $holds) {
            throw new InvalidClientMetadataException(
                self::CLIENT_SECRET,
                self::source(),
                sprintf(
                    'The "%s" of the client "%s" is not the secret it holds (RFC 7592 section 2.2).',
                    self::CLIENT_SECRET,
                    $record->clientId,
                ),
            );
        }
    }

    /**
     * RFC 7591 §3.2.1, RFC 7592 §2.2
     *
     * The statement the registration was read with, whatever the replacement carries in its place.
     */
    private static function statementOf(ClientRecord $record): ?string
    {
        $statement = $record->metadata[SoftwareStatementAuthorization::MEMBER] ?? null;

        return $record->attested !== null && is_string($statement) ? $statement : null;
    }

    /**
     * @return non-empty-string
     */
    private static function source(): string
    {
        return new RegisteredMembers([])->source();
    }
}
