<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use function array_any;
use function array_values;

/**
 * The domains an upstream provider or a directory answers for, each once, compared whole: a subdomain is not its parent
 * (beffroi/saml S-44, spec/scim.md P-10).
 */
final readonly class EmailDomains
{
    /**
     * @var list<EmailDomain>
     */
    public array $all;

    /**
     * @param list<EmailDomain> $domains
     */
    public function __construct(array $domains)
    {
        $folded = [];
        foreach ($domains as $domain) {
            $folded[$domain->value] ??= $domain;
        }
        $this->all = array_values($folded);
    }

    public function answerFor(EmailDomain $domain): bool
    {
        return array_any($this->all, static fn (EmailDomain $declared): bool => $declared->equals($domain));
    }
}
