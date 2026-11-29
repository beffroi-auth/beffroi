<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Port;

use Beffroi\Oidc\Domain\Client\ClientRecord;

/**
 * RFC 7592 §2.1, §2.2
 *
 * A store of the clients that registered themselves which renews their registration access token: the store that
 * registers a client is the one that renews it.
 */
interface RenewedRegistrationStoreInterface extends ClientStoreInterface
{
    /**
     * Writes the record under the token whose digest is $renewedDigest, only where its row still holds $presentedDigest:
     * of two requests that presented one token, one writes and the other writes nothing. The record holds the renewed
     * digest once it is written, and the one it held otherwise.
     *
     * @return bool whether it wrote
     */
    public function saveRenewed(ClientRecord $record, string $presentedDigest, string $renewedDigest): bool;
}
