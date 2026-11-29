<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use Beffroi\Oidc\Domain\Client\ClientRecord;

/**
 * RFC 7592 §2
 *
 * The client a request at its configuration endpoint is granted, with the digest of the token it presented, which a
 * renewal conditions its write on.
 */
final readonly class GrantedClientConfiguration
{
    public function __construct(
        public ClientRecord $record,
        public string $presentedDigest,
    ) {
    }
}
