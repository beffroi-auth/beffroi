<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Value;

use Beffroi\Scim\Exception\LogicException;
use function checkdate;
use function intdiv;
use function max;
use function preg_match;
use function rtrim;
use function sprintf;
use function str_pad;
use const STR_PAD_RIGHT;
use function strcmp;
use function strlen;

/**
 * RFC 7643 §2.3.5: an xsd:dateTime with a date, a time and an offset to UTC, compared in time to the fraction of a
 * second it was written with (spec/scim.md section 6.7). The years are those of four digits, 0001 to 9999.
 */
final readonly class Instant implements OrderedInterface
{
    private const string LEXICAL = '/^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$/D';

    /**
     * XML Schema 1.1 Part 2 §3.3.7: an offset lies between -14:00 and +14:00.
     */
    private const int LARGEST_OFFSET = 14 * 60;

    /**
     * @param int    $seconds  since 1970-01-01T00:00:00Z
     * @param string $fraction the digits of the fraction of a second, without the zeros that end it
     */
    private function __construct(
        public int $seconds,
        public string $fraction,
    ) {
    }

    public static function parse(string $value): ?self
    {
        if (preg_match(self::LEXICAL, $value, $parts) !== 1) {
            return null;
        }
        [$year, $month, $day, $hour, $minute, $second] = [(int) $parts[1], (int) $parts[2], (int) $parts[3], (int) $parts[4], (int) $parts[5], (int) $parts[6]];
        $fraction = rtrim($parts[7] ?? '', '0');
        $offsetMinutes = (int) ($parts[10] ?? 0);
        $offset = ((int) ($parts[9] ?? 0) * 60) + $offsetMinutes;
        $endOfDay = $hour === 24 && $minute === 0 && $second === 0 && $fraction === '';
        if (
            $year < 1
            || ! checkdate($month, $day, $year)
            || $hour > 23 && ! $endOfDay
            || $minute > 59
            || $second > 59
            || $offsetMinutes > 59
            || $offset > self::LARGEST_OFFSET
        ) {
            return null;
        }
        $local = (self::daysSinceTheEpoch($year, $month, $day) * 86_400) + ($hour * 3_600) + ($minute * 60) + $second;

        return new self($local - ((($parts[8] ?? '') === '-' ? -$offset : $offset) * 60), $fraction);
    }

    public function equalityForm(): string
    {
        return sprintf('%d.%s', $this->seconds, $this->fraction);
    }

    public function equals(ComparableInterface $other): bool
    {
        return $other instanceof self && $other->seconds === $this->seconds && $other->fraction === $this->fraction;
    }

    public function compareTo(ComparableInterface $other): int
    {
        if (! $other instanceof self) {
            throw new LogicException('A dateTime is ordered beside another dateTime only.');
        }
        if ($this->seconds !== $other->seconds) {
            return $this->seconds <=> $other->seconds;
        }
        $digits = max(strlen($this->fraction), strlen($other->fraction));

        return strcmp(str_pad($this->fraction, $digits, '0', STR_PAD_RIGHT), str_pad($other->fraction, $digits, '0', STR_PAD_RIGHT));
    }

    /**
     * The days of the proleptic Gregorian calendar from 1970-01-01, for a year from 1 on.
     */
    private static function daysSinceTheEpoch(int $year, int $month, int $day): int
    {
        $year -= $month <= 2 ? 1 : 0;
        $era = intdiv($year, 400);
        $yearOfEra = $year - ($era * 400);
        $dayOfYear = intdiv((153 * ($month + ($month > 2 ? -3 : 9))) + 2, 5) + $day - 1;
        $dayOfEra = ($yearOfEra * 365) + intdiv($yearOfEra, 4) - intdiv($yearOfEra, 100) + $dayOfYear;

        return ($era * 146_097) + $dayOfEra - 719_468;
    }
}
