<?php

declare(strict_types=1);

namespace Beffroi\Core\Bridge\Configuration;

use function array_values;
use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Port\DirectoriesInterface;
use function is_array;
use function is_string;
use function sprintf;

/**
 * Decision 0063
 *
 * The directories a deployment declares for its tenant, each under its name, read once, when this service is built: a
 * name the author of what a directory writes cannot hold, or a domain that is no name of the DNS, refuses that
 * construction, so that no act a directory authors is ever left without its author. Asked about another tenant, this
 * answers as a tenant no directory pushes to.
 */
final readonly class ConfigurationDirectories implements DirectoriesInterface
{
    /**
     * @var array<string, Directory>
     */
    private array $directories;

    /**
     * @param array<array-key, mixed> $definitions by name, each with the list of its domains
     *
     * @throws InvalidArgumentException when a directory is declared without a name, under a name no author holds, or with a domain that is no name of the DNS
     */
    public function __construct(
        private string $tenantSlug,
        array $definitions = [],
    ) {
        $directories = [];
        foreach ($definitions as $name => $definition) {
            if (! is_string($name)) {
                throw new InvalidArgumentException(sprintf(
                    'A directory of the tenant "%s" is declared under its name, the key of its entry, and not under the position %d of a list.',
                    $this->tenantSlug,
                    $name,
                ));
            }
            $directories[$name] = $this->declared($name, $definition);
        }
        $this->directories = $directories;
    }

    public function of(Tenant $tenant): array
    {
        return $tenant->slug === $this->tenantSlug ? array_values($this->directories) : [];
    }

    public function named(Tenant $tenant, string $name): ?Directory
    {
        return $tenant->slug === $this->tenantSlug ? $this->directories[$name] ?? null : null;
    }

    /**
     * The name is held to the rule of the author first, and only then printed in a refusal.
     *
     * @throws InvalidArgumentException
     */
    private function declared(string $name, mixed $definition): Directory
    {
        try {
            new ADirectory($name);
        } catch (InvalidArgumentException $refusal) {
            throw new InvalidArgumentException(
                sprintf('A directory of the tenant "%s" is declared under a name that is refused: %s', $this->tenantSlug, $refusal->getMessage()),
                0,
                $refusal,
            );
        }
        $domains = [];
        foreach (is_array($definition) && is_array($definition['domains'] ?? null) ? $definition['domains'] : [] as $domain) {
            if (! is_string($domain)) {
                throw new InvalidArgumentException(sprintf(
                    'The directory "%s" declares each of its domains as a name of the DNS, written as a string.',
                    $name,
                ));
            }
            try {
                $domains[] = new EmailDomain($domain);
            } catch (InvalidArgumentException $refusal) {
                throw new InvalidArgumentException(
                    sprintf('The directory "%s" declares a domain that is refused: %s', $name, $refusal->getMessage()),
                    0,
                    $refusal,
                );
            }
        }

        return new Directory($name, $domains);
    }
}
