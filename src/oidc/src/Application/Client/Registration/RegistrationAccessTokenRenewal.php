<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Client\Registration;

use Beffroi\Oidc\Application\Secret\SecretDrawer;
use Beffroi\Oidc\Domain\Client\ClientRecord;
use Beffroi\Oidc\Domain\Secret\DrawnSecret;
use Beffroi\Oidc\Exception\UnauthorizedClientConfigurationException;
use Beffroi\Oidc\Port\RenewedRegistrationStoreInterface;

/**
 * RFC 7592 §2.1, §2.2, §3
 *
 * A read and a replacement answer a registration access token, which the provider can only draw anew: it keeps the
 * digest of the one it answered, never the token.
 */
final readonly class RegistrationAccessTokenRenewal
{
    public function __construct(
        private SecretDrawer $secrets,
        private RenewedRegistrationStoreInterface $store,
    ) {
    }

    /**
     * Writes the record as it now is under a token drawn anew, and answers that token once.
     *
     * @param ClientRecord $record as ClientConfigurationAccess::granted() returned it, still holding the digest presented
     *
     * @throws UnauthorizedClientConfigurationException when another request presented the same token and renewed it first
     */
    public function renew(ClientRecord $record): string
    {
        $presented = $record->registrationAccessTokenDigest;
        $token = $this->secrets->draw();
        $record->renewRegistrationAccessToken(DrawnSecret::digestOf($token));
        if (! $this->store->saveRenewed($record, $presented)) {
            throw new UnauthorizedClientConfigurationException();
        }

        return $token;
    }
}
