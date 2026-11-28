<?php

declare(strict_types=1);

namespace App\Messenger;

use Symfony\Component\Messenger\Stamp\NonSendableStampInterface;

/**
 * Decision 0020
 *
 * A seal of stamps this process did not open, one whose protected header names another tenant or one that does not
 * open: it goes on as it came, in the header of the sealed stamps, and never as a stamp of its own.
 */
final readonly class UnopenedSeal implements NonSendableStampInterface
{
    public function __construct(
        public string $jwe,
    ) {
    }
}
