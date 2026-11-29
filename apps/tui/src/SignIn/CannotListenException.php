<?php

declare(strict_types=1);

namespace Beffroi\Tui\SignIn;

use RuntimeException;

/**
 * The redirect URIs of the client cannot be listened on: one is not of the loopback interface, or the machine lets
 * this program listen on none of their addresses.
 */
final class CannotListenException extends RuntimeException
{
}
