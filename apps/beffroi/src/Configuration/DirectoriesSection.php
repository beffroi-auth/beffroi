<?php

declare(strict_types=1);

namespace App\Configuration;

use Beffroi\Core\Bridge\Configuration\ConfigurationDirectories;
use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;
use Symfony\Component\Config\Definition\Builder\NodeBuilder;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;

/**
 * Decision 0063
 */
final readonly class DirectoriesSection extends ConfigurationSection
{
    public function name(): string
    {
        return 'directories';
    }

    public function describe(NodeBuilder $children): void
    {
        $children->append(self::directories());
    }

    /**
     * @throws InvalidConfigurationException when the tree refuses the list, or a directory does not hold together
     */
    public static function declaredDirectories(string $tenantSlug, mixed $definitions): ConfigurationDirectories
    {
        $directories = self::directories()->normalized($definitions, 'directories');
        try {
            return new ConfigurationDirectories($tenantSlug, $directories);
        } catch (InvalidArgumentException $refusal) {
            throw new InvalidConfigurationException(sprintf('Invalid configuration for path "beffroi.directories": %s', $refusal->getMessage()), 0, $refusal);
        }
    }

    private static function directories(): EnvironmentListDefinition
    {
        $directories = new EnvironmentListDefinition('directories');
        $directories
            ->info('The directory that pushes the persons and the groups of this tenant by SCIM 2.0 (RFC 7643, RFC 7644, decision 0063), one at most, keyed by its name: the name the person reads on the pages of their account beside what the directory holds of them and in their journal beside what it did, plain text of at most 255 characters, never blank. The name is the identity of the directory, which the source of each person it created names: it is never changed, a directory declared under another name being another directory, and the persons of the first then held by a name nothing declares. A directory the deployment does not declare does not exist, and a second one refuses the start. None by default.')
            ->useAttributeAsKey('name')
            ->normalizeKeys(false)
            ->arrayPrototype()
            ->children()
            ->arrayNode('domains')
            ->info('The e-mail domains this directory answers for, one at least, each a name of the DNS read without regard to case, a name outside ASCII written as its A-label. A domain is the whole part of an address after its "@" and nothing under it: an address the directory pushes is verified when its domain is one of them, and accepted unverified otherwise, for the person to confirm.')
            ->isRequired()
            ->requiresAtLeastOneElement()
            ->scalarPrototype()
            ->end()
            ->end()
            ->end()
            ->end()
            ->defaultValue([]);

        return $directories;
    }

    public function load(array $config, ServicesConfigurator $services, bool $debug): void
    {
        $services->get(ConfigurationDirectories::class)->factory(self::declaredDirectories(...))->arg('$tenantSlug', self::string(
            self::section($config, 'tenant'),
            'slug',
        ))->arg('$definitions', $config['directories'] ?? []);
    }
}
