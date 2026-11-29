<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Ciba;

use DateTimeImmutable;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Oidc\Domain\Client\LanguageTagged;
use Symfony\Component\Uid\Uuid;

/**
 * CIBA Core §7, BCP 10027 §5.2
 *
 * It carries no identifier and no link: one that leads straight into an approval is the attack BCP 10027 describes.
 */
final readonly class PendingApproval
{
    /**
     * @param string $clientName its name without a language tag
     * @param LanguageTagged<string>|null $clientNames its name in each language it registered
     */
    public function __construct(
        public Tenant $tenant,
        public Uuid $userId,
        public string $clientName,
        public ?BindingMessage $bindingMessage,
        public DateTimeImmutable $expiresAt,
        public string $approvalUri,
        public ?LanguageTagged $clientNames = null,
    ) {
    }

    /**
     * RFC 7591 §2.2
     */
    public function clientNameIn(string $locale): string
    {
        // An approval queued by 0.1.0 reads back without the property, which isset() tells without reading it.
        return isset($this->clientNames) ? $this->clientNames->in($locale) : $this->clientName;
    }
}
