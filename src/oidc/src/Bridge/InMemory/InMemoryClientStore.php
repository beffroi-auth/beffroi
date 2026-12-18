<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Bridge\InMemory;

use function array_filter;
use function array_map;
use function array_find;
use function array_values;
use function hash_equals;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use function array_slice;
use Beffroi\Oidc\Domain\Client\Registration\ClientRetention;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;
use Beffroi\Oidc\Port\UnusedClientsInterface;

/**
 * It keeps a copy of what it is handed and hands out copies, as a database keeps rows: a caller that changes a record
 * and never saves it, or loses a renewal, changes nothing stored.
 */
final class InMemoryClientStore implements RenewedRegistrationStoreInterface, UnusedClientsInterface
{
    /**
     * @var list<ClientRecord>
     */
    public private(set) array $records = [];

    public function save(ClientRecord $record): void
    {
        $this->records = [
            ...array_values(array_filter(
                $this->records,
                static fn (ClientRecord $kept): bool => ! $kept->id->equals($record->id),
            )),
            clone $record,
        ];
    }

    public function saveRenewed(ClientRecord $record, string $presentedDigest, string $renewedDigest): bool
    {
        $stored = array_find($this->records, static fn (ClientRecord $kept): bool => $kept->id->equals($record->id));
        if ($stored === null || ! hash_equals($stored->registrationAccessTokenDigest, $presentedDigest)) {
            return false;
        }
        $record->renewRegistrationAccessToken($renewedDigest);
        $this->save($record);

        return true;
    }

    public function findRecord(Tenant $tenant, string $clientId): ?ClientRecord
    {
        $record = array_find(
            $this->records,
            static fn (ClientRecord $record): bool => $record->belongsTo($tenant) && $record->clientId === $clientId,
        );

        return $record === null ? null : clone $record;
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

        return $limit < 1 ? [] : array_map(static fn (ClientRecord $record): ClientRecord => clone $record, array_slice($unused, 0, $limit));
    }

    public function remove(ClientRecord $record): void
    {
        $this->records = array_values(array_filter(
            $this->records,
            static fn (ClientRecord $kept): bool => ! $kept->id->equals($record->id),
        ));
    }
}
