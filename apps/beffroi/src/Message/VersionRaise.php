<?php

declare(strict_types=1);

namespace App\Message;

/**
 * An increment of versions written in the transaction of the write that asks for it: its transport is a queue of the
 * database whatever names the lanes, so that it leaves once that write is committed, and never when it rolls back.
 * Never a Command as well: a message goes to every transport its types are routed to.
 */
interface VersionRaise
{
}
