<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Bridge\JwtLibrary\JoseContentEncryptionAlgorithmInterface;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A128CBCHS256 as JoseA128CbcHs256;
use Jose\Component\Encryption\Algorithm\ContentEncryptionAlgorithm as JoseAlgorithm;

/**
 * RFC 7518 §5.2.3: the default "enc" of OIDC Registration §2, which the application does not wire.
 */
final readonly class A128CbcHs256 implements JoseContentEncryptionAlgorithmInterface
{
    public function name(): string
    {
        return 'A128CBC-HS256';
    }

    public function joseAlgorithm(): JoseAlgorithm
    {
        return new JoseA128CbcHs256();
    }
}
