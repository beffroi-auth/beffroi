<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\Doctrine;

use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware;
use Doctrine\DBAL\Driver\Middleware\AbstractConnectionMiddleware;
use Doctrine\DBAL\Driver\Middleware\AbstractDriverMiddleware;
use Doctrine\DBAL\Driver\Statement;
use RuntimeException;
use function str_starts_with;

/**
 * A connection that loses the first UPDATE it is asked for, as a database lost under a write, then passes every other.
 */
final class FirstUpdateFails implements Middleware
{
    public bool $failed = false;

    public function wrap(Driver $driver): Driver
    {
        return new class($driver, $this) extends AbstractDriverMiddleware {
            public function __construct(
                Driver $driver,
                private readonly FirstUpdateFails $once,
            ) {
                parent::__construct($driver);
            }

            public function connect(array $params): DriverConnection
            {
                return new class(parent::connect($params), $this->once) extends AbstractConnectionMiddleware {
                    public function __construct(
                        DriverConnection $connection,
                        private readonly FirstUpdateFails $once,
                    ) {
                        parent::__construct($connection);
                    }

                    public function prepare(string $sql): Statement
                    {
                        if (! $this->once->failed && str_starts_with($sql, 'UPDATE ')) {
                            $this->once->failed = true;

                            throw new RuntimeException('The connection was lost.');
                        }

                        return parent::prepare($sql);
                    }
                };
            }
        };
    }
}
