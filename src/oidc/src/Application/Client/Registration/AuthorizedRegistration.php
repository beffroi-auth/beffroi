<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use Beffroi\Oidc\Domain\Client\Metadata\ClientMetadataSourceInterface;
use Beffroi\Oidc\Domain\Client\Metadata\GrantedMembers;

/**
 * What a mode of registration answers once it authorised a registration (decision 0009): what it puts in front of the
 * members the client sent, what the tenant gives the client beside them (decision 0043), whether the client is a
 * client of the administration API of the tenant (decision 0038), which only a token the tenant issued for its
 * administration says, and the software statement it read, which the registration answers unmodified (RFC 7591
 * §3.2.1).
 */
final readonly class AuthorizedRegistration
{
    /**
     * @param list<ClientMetadataSourceInterface> $inFront in the order they win; empty for a mode that reads none
     * @param non-empty-string|null $statement as the client sent it; null for a mode that reads none
     */
    public function __construct(
        public array $inFront = [],
        public ?GrantedMembers $granted = null,
        public bool $administration = false,
        public ?string $statement = null,
    ) {
    }
}
