<?php

declare(strict_types=1);

namespace App\Messenger;

use Symfony\Component\Messenger\Stamp\NonSendableStampInterface;

/**
 * Decision 0020
 *
 * The stamp headers a seal held that did not read back, as they came: the next write seals them again, so that the
 * message keeps failing on them as it would on a header in clear.
 */
final readonly class UnreadStampHeaders implements NonSendableStampInterface
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public array $headers,
    ) {
    }
}
