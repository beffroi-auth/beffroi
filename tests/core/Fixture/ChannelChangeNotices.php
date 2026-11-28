<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Application\Notification\ChannelChangeNotice;
use Beffroi\Core\Port\ChannelChangeWindowInterface;

/**
 * The notice of a change of a channel, told to one notifier that records it for the channels of the person and for the
 * channel the change replaced.
 */
final class ChannelChangeNotices
{
    public static function recordedBy(
        RecordingCredentialChangeNotifier $notifier = new RecordingCredentialChangeNotifier(),
        ChannelChangeWindowInterface $window = new FakeChannelChangeWindow(),
    ): ChannelChangeNotice {
        return new ChannelChangeNotice($window, $notifier, $notifier);
    }
}
