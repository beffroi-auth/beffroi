<?php

declare(strict_types=1);

/*
 * A server of its own creating, for a directory, the person its first argument names with the address its second
 * names: its own kernel and its own connection, as a request is. It says "ready" once booted, then waits on the
 * advisory lock its third argument names, which the test holds until every server is ready, so that all of them write
 * at once. APersonOfADirectoryUnderConcurrentCreationsTest starts several; each exits 0 when it created the person and
 * 3 when the person was refused.
 */

use App\Doctrine\TenantProvider;
use App\Kernel;
use Beffroi\Core\Application\Identity\DirectoryProvisioning;
use Beffroi\Core\Application\Identity\DirectoryProvisioningRefusedException;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Domain\Session\RequestContext;
use Doctrine\DBAL\Connection;
use Symfony\Component\Dotenv\Dotenv;

require dirname(__DIR__, 3) . '/vendor/autoload.php';

new Dotenv()->bootEnv(dirname(__DIR__, 3) . '/.env');

$kernel = new Kernel('test', false);
$kernel->boot();
$container = $kernel->getContainer()->get('test.service_container');
$tenants = $container->get('test.beffroi.tenant_provider');
$provisioning = $container->get('test.beffroi.directory_provisioning');
$database = $container->get('doctrine.dbal.default_connection');
if (! $tenants instanceof TenantProvider || ! $provisioning instanceof DirectoryProvisioning || ! $database instanceof Connection) {
    fwrite(STDERR, 'The kernel of the suite does not name the provisioning of a directory.' . PHP_EOL);

    exit(1);
}
$tenant = $tenants->provide();
echo 'ready', PHP_EOL;
$database->executeQuery('SELECT pg_advisory_lock_shared(:barrier)', ['barrier' => (int) $argv[3]]);
$database->executeQuery('SELECT pg_advisory_unlock_shared(:barrier)', ['barrier' => (int) $argv[3]]);
try {
    $provisioning->create(
        $tenant,
        new Directory('Entra ID', [new EmailDomain('acme.example')]),
        $argv[1],
        new EmailAddress($argv[2]),
        [],
        new RequestContext(new DateTimeImmutable(), '203.0.113.7', 'a directory'),
    );
} catch (DirectoryProvisioningRefusedException) {
    exit(3);
}
$kernel->shutdown();
