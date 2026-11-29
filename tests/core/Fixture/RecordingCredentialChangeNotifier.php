<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Fixture;

use Beffroi\Core\Domain\Credential\CredentialChange;
use Beffroi\Core\Port\CredentialChangeNotifierInterface;
use Beffroi\Core\Port\ReplacedChannelNotifierInterface;
use DateTimeImmutable;

final class RecordingCredentialChangeNotifier implements CredentialChangeNotifierInterface, ReplacedChannelNotifierInterface
{
    /**
     * @var list<CredentialChange> told to the channels of the person
     */
    public private(set) array $told = [];

    /**
     * @var list<DateTimeImmutable|null> when each change was to be told to the channels of the person, in the order they were
     */
    public private(set) array $toldAt = [];

    /**
     * @var list<CredentialChange> told to the channel each replaced
     */
    public private(set) array $toldTheReplaced = [];

    /**
     * @var list<DateTimeImmutable|null> when each change was to be told to the channel it replaced, in the order they were
     */
    public private(set) array $toldTheReplacedAt = [];

    public function tell(CredentialChange $change, ?DateTimeImmutable $at = null): void
    {
        $this->told[] = $change;
        $this->toldAt[] = $at;
    }

    public function tellTheReplaced(CredentialChange $change, ?DateTimeImmutable $at = null): void
    {
        $this->toldTheReplaced[] = $change;
        $this->toldTheReplacedAt[] = $at;
    }

    /**
     * @return list<array{string, ?string}> the act and the kind of each change told to the channels of the person, in the order they were
     */
    public function acts(): array
    {
        $acts = [];
        foreach ($this->told as $change) {
            $acts[] = [$change->act, $change->kind];
        }

        return $acts;
    }

    /**
     * @return list<string|null> the value each change told to the channel it replaced had replaced, in the order they were
     */
    public function replacedValues(): array
    {
        $values = [];
        foreach ($this->toldTheReplaced as $change) {
            $values[] = $change->replaced?->value;
        }

        return $values;
    }
}
