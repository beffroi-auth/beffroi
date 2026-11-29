<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Introspection;

use function array_find;
use Beffroi\Core\Application\Key\HeldSigningAlgorithms;
use Beffroi\Core\Domain\Key\SignatureAlgorithmInterface;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\KeyNotFoundException;
use Beffroi\Core\Exception\KmsUnavailableException;
use Beffroi\Core\Port\SignatureAlgorithmsInterface;
use Beffroi\Oidc\Application\Client\ClientDocumentIssuer;
use Beffroi\Oidc\Domain\Client\Client;
use Beffroi\Oidc\Domain\Client\ResponseFormat;
use Beffroi\Oidc\Domain\Introspection\IntrospectionResponse;
use Beffroi\Oidc\Exception\ClientKeysUnavailableException;

/**
 * RFC 9701 §5, §6
 *
 * Left unnamed by the client, the algorithm is RS256 when the tenant holds a key for it, as §6 says, and otherwise the
 * first one it holds, so that what signs a response is what the discovery document announces.
 */
final readonly class IntrospectionResponseIssuer
{
    private const string DEFAULT_ALGORITHM = 'RS256';

    public function __construct(
        private ClientDocumentIssuer $documents,
        private HeldSigningAlgorithms $held,
        private SignatureAlgorithmsInterface $algorithms,
    ) {
    }

    /**
     * @param array<string, mixed> $claims
     *
     * @throws KeyNotFoundException when the client names an algorithm the tenant holds no key for, or the tenant holds none
     * @throws KmsUnavailableException
     * @throws ClientKeysUnavailableException when the response is encrypted to a key the client does not publish
     */
    public function issue(Tenant $tenant, Client $client, array $claims): string
    {
        $format = $client->registration->introspectionResponse;
        $signed = $format->signature === null ? ResponseFormat::signed($this->defaultOf($tenant), $format->encryption) : $format;
        $typed = [
            'typ' => IntrospectionResponse::JWT_TYPE,
        ];

        // The JWE says what it carries as well (RFC 8725 §3.11), the "cty" of a nested JWT naming only a JWT.
        return $this->documents->issue($client, $this->documents->address($client, $signed), $claims, $typed, $typed);
    }

    /**
     * One lookup of a key when the tenant holds RS256, the list of what it holds only when it does not.
     */
    private function defaultOf(Tenant $tenant): ?SignatureAlgorithmInterface
    {
        $preferred = array_find(
            $this->algorithms->all(),
            static fn (SignatureAlgorithmInterface $algorithm): bool => $algorithm->name() === self::DEFAULT_ALGORITHM,
        );
        if ($preferred !== null && $this->held->holds($tenant, $preferred)) {
            return $preferred;
        }

        return $this->held->of($tenant)[0] ?? null;
    }
}
