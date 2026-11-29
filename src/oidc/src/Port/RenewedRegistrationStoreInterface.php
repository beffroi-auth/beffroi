<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Port;

use Beffroi\Oidc\Domain\Client\ClientRecord;

/**
 * RFC 7592 §2.1, §2.2
 */
interface RenewedRegistrationStoreInterface
{
    /**
     * Writes the record, with the registration access token it now holds, only where its row still holds the digest
     * that was presented: of two requests that presented one token, one writes, and the other writes nothing.
     *
     * @return bool whether it wrote
     */
    public function saveRenewed(ClientRecord $record, string $presentedDigest): bool;
}
