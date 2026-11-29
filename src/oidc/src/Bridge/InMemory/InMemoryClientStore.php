<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Bridge\InMemory;

use function array_filter;
use function array_find;
use function array_values;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use function array_slice;
use Beffroi\Oidc\Domain\Client\Registration\ClientRetention;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use Beffroi\Oidc\Port\UnusedClientsInterface;

final class InMemoryClientStore implements RenewedRegistrationStoreInterface, UnusedClientsInterface
{
    /**
     * @var list<ClientRecord>
     */
    public private(set) array $records = [];

    /**
     * The digest of the registration access token each record was last saved with, by the identifier of its row: the
     * records are the objects the callers change, so what they held when saved is kept apart.
     *
     * @var array<string, string>
     */
    private array $savedDigests = [];

    public function save(ClientRecord $record): void
    {
        $this->savedDigests[$record->id->toRfc4122()] = $record->registrationAccessTokenDigest;
        $this->records = [
            ...array_values(array_filter(
                $this->records,
                static fn (ClientRecord $kept): bool => ! $kept->id->equals($record->id),
            )),
            $record,
        ];
    }

    public function saveRenewed(ClientRecord $record, string $presentedDigest, string $renewedDigest): bool
    {
        if (($this->savedDigests[$record->id->toRfc4122()] ?? null) !== $presentedDigest) {
            return false;
        }
        $record->renewRegistrationAccessToken($renewedDigest);
        $this->save($record);

        return true;
    }

    public function findRecord(Tenant $tenant, string $clientId): ?ClientRecord
    {
        return array_find(
            $this->records,
            static fn (ClientRecord $record): bool => $record->belongsTo($tenant) && $record->clientId === $clientId,
        );
    }

    public function unusedIn(Tenant $tenant, ClientRetention $retention, int $limit): array
    {
        $unused = array_values(array_filter(
            $this->records,
            static fn (ClientRecord $record): bool => (
                $record->belongsTo($tenant)
                && (
                    $record->lastUsedAt === null
                        ? $record->issuedAt < $retention->registeredSince
                        : $record->lastUsedAt < $retention->usedSince
                )
            ),
        ));

        return $limit < 1 ? [] : array_slice($unused, 0, $limit);
    }

    public function remove(ClientRecord $record): void
    {
        unset($this->savedDigests[$record->id->toRfc4122()]);
        $this->records = array_values(array_filter(
            $this->records,
            static fn (ClientRecord $kept): bool => ! $kept->id->equals($record->id),
        ));
    }
}
