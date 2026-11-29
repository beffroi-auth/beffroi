<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Application\Discovery;

use Beffroi\Core\Port\ContentEncryptionAlgorithmsInterface;
use Beffroi\Core\Port\KeyEncryptionAlgorithmsInterface;
use Beffroi\Core\Port\SignatureAlgorithmsInterface;
use Beffroi\Oidc\Application\Client\AssertionAlgorithmNames;
use Beffroi\Oidc\Application\Key\AlgorithmNames;
use Beffroi\Oidc\Domain\Client\ClientAuthenticationMethodInterface;

final readonly class AnnouncedAlgorithms
{
    public function __construct(
        private SignatureAlgorithmsInterface $signature,
        private KeyEncryptionAlgorithmsInterface $keyEncryption,
        private ContentEncryptionAlgorithmsInterface $contentEncryption,
    ) {
    }

    /**
     * The wired algorithms, those a signature of a client is verified with: what the tenant signs with is what it holds
     * a key for (HeldSigningAlgorithms).
     *
     * @return non-empty-list<string>
     */
    public function signing(): array
    {
        return AlgorithmNames::of($this->signature->all());
    }

    /**
     * Empty unless both halves are wired: two empty lists would announce encrypting with nothing.
     *
     * @return array<string, list<string>>
     */
    public function encryptionOf(string $member): array
    {
        $keys = $this->keyEncryption->all();
        $contents = $this->contentEncryption->all();
        if ($keys === [] || $contents === []) {
            return [];
        }

        return [
            $member . '_alg_values_supported' => AlgorithmNames::of($keys),
            $member . '_enc_values_supported' => AlgorithmNames::of($contents),
        ];
    }

    /**
     * @param list<ClientAuthenticationMethodInterface> $methods
     *
     * @return list<string>
     */
    public function assertionSigning(array $methods): array
    {
        return AssertionAlgorithmNames::of($methods);
    }
}
