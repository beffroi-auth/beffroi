<?php

declare(strict_types=1);

namespace Beffroi\Tui\Tests\Fixture;

use Amp\Socket\BindContext;
use Amp\Socket\ResourceServerSocketFactory;
use Amp\Socket\ServerSocket;
use Amp\Socket\ServerSocketFactory;
use Amp\Socket\SocketAddress;
use Amp\Socket\SocketException;
use function in_array;
use function is_string;
use function sprintf;
use function strrpos;
use function substr;

/**
 * The loopback interface of a machine that has only some of its addresses: listening on another is refused as the
 * system refuses an address it does not have, listening on one of them is the system's own, and every server socket
 * opened is kept, to be found open or closed.
 */
final class LoopbackInterfaces implements ServerSocketFactory
{
    /**
     * @var list<ServerSocket>
     */
    public private(set) array $opened = [];

    /**
     * @param list<string> $hosts the literals the machine has, among 127.0.0.1 and [::1]
     */
    public function __construct(
        private readonly array $hosts,
    ) {
    }

    public function listen(SocketAddress|string $address, ?BindContext $bindContext = null): ServerSocket
    {
        $text = is_string($address) ? $address : $address->toString();
        $separator = strrpos($text, ':');
        if (! in_array(substr($text, 0, $separator === false ? null : $separator), $this->hosts, true)) {
            throw new SocketException(sprintf('Could not create server tcp://%s: [Error: #99] Cannot assign requested address', $text));
        }
        $server = new ResourceServerSocketFactory()->listen($address, $bindContext);
        $this->opened[] = $server;

        return $server;
    }
}
