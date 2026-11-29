<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

use Beffroi\Oidc\Domain\Client\RedirectUri;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use function in_array;
use function sprintf;

/**
 * OIDC Registration §2
 *
 * A custom scheme, which §2 admits as well, is refused by the provider for every client (ClientUri).
 */
final readonly class NativeApplication implements ApplicationTypeInterface
{
    /**
     * @var list<string>
     */
    private const array LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    public function name(): string
    {
        return 'native';
    }

    public function assertAdmits(string $clientId, RedirectUri $redirectUri): void
    {
        if ($redirectUri->scheme === 'http' && in_array($redirectUri->host, self::LOOPBACK_HOSTS, true)) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The client "%s" is a native application and registers "%s": a native client sends its browser back in plain HTTP to localhost, 127.0.0.1 or [::1] (OIDC Registration section 2).',
            $clientId,
            $redirectUri->value,
        ));
    }
}
