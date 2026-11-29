<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client\ApplicationType;

/**
 * OIDC Registration §2
 */
final readonly class ApplicationTypes
{
    /**
     * @return non-empty-list<ApplicationTypeInterface> the default first
     */
    public static function all(): array
    {
        return [new WebApplication(), new NativeApplication()];
    }
}
