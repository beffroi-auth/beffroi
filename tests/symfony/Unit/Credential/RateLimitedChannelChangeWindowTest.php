<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Unit\Credential;

use function hash_hmac;
use App\Credential\RateLimitedChannelChangeWindow;
use App\Tests\Symfony\Fixture\RecordingLimiterStorage;
use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Notification\ReplacedChannel;
use Beffroi\Core\Exception\RuntimeException;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Lock\Exception\LockAcquiringException;
use Symfony\Component\Lock\Key;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\PersistingStoreInterface;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

/**
 * Decision 0049
 */
final class RateLimitedChannelChangeWindowTest extends TestCase
{
    private const string ADDRESS = 'alice@acme.example';

    private const string SECRET = 'the secret of the kernel';

    private RateLimitedChannelChangeWindow $window;

    private User $alice;

    protected function setUp(): void
    {
        $this->window = new RateLimitedChannelChangeWindow(new InMemoryStorage(), new LockFactory(new InMemoryStore()), self::SECRET);
        $this->alice = Fixtures::user();
    }

    /**
     * Decision 0049, NIST SP 800-63A-4 §5.3
     */
    #[Test]
    public function theFirstChangeOfAChannelIsToldAtOnce(): void
    {
        // When
        $toldAt = $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // Then
        static::assertEquals(Fixtures::now(), $toldAt);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function theSecondChangeOfAChannelIsToldAtTheEndOfTheWindowTheFirstOpened(): void
    {
        // Given
        $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // When
        $toldAt = $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // Then
        static::assertEqualsWithDelta(3_600, ($toldAt?->getTimestamp() ?? 0) - Fixtures::now()->getTimestamp(), 2);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function aThirdChangeInTheWindowIsToldByTheNoticeAtItsEnd(): void
    {
        // Given
        $this->window->toldAt($this->alice, 'email', Fixtures::now());
        $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // When
        $toldAt = $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // Then
        static::assertNull($toldAt);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function anotherChannelOfThePersonOpensAWindowOfItsOwn(): void
    {
        // Given
        $this->window->toldAt($this->alice, 'email', Fixtures::now());
        $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // When
        $toldAt = $this->window->toldAt($this->alice, 'phone_number', Fixtures::now());

        // Then
        static::assertEquals(Fixtures::now(), $toldAt);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function anotherPersonOpensAWindowOfHerOwn(): void
    {
        // Given
        $this->window->toldAt($this->alice, 'email', Fixtures::now());
        $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // When
        $toldAt = $this->window->toldAt(Fixtures::user($this->alice->tenant, 'bob', 'bob-subject'), 'email', Fixtures::now());

        // Then
        static::assertEquals(Fixtures::now(), $toldAt);
    }

    /**
     * Decision 0049, CNIL délibération n° 2022-100 point 55: a window the channels of the person spent, by the person or
     * by a sync, delays nothing told to the channel a later change replaced.
     */
    #[Test]
    public function theChannelAChangeReplacedIsCountedApartFromTheChannelsOfThePerson(): void
    {
        // Given
        $this->window->toldAt($this->alice, 'email', Fixtures::now());
        $this->window->toldAt($this->alice, 'email', Fixtures::now());

        // When
        $toldAt = $this->window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // Then
        static::assertEquals(Fixtures::now(), $toldAt);
    }

    /**
     * Decision 0049: an address restored then taken again is told again, at the end of the window its first replacement
     * opened, and an address flipped back and forth costs it two notices a window.
     */
    #[Test]
    public function anAddressReplacedASecondTimeInItsWindowIsToldAtItsEnd(): void
    {
        // Given
        $this->window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // When
        $toldAt = $this->window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // Then
        static::assertEqualsWithDelta(3_600, ($toldAt?->getTimestamp() ?? 0) - Fixtures::now()->getTimestamp(), 2);
    }

    /**
     * Decision 0049
     */
    #[Test]
    public function anotherValueReplacedOpensAWindowOfItsOwn(): void
    {
        // Given
        $this->window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());
        $this->window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // When
        $toldAt = $this->window->toldToTheReplacedAt($this->alice, self::replaced('mallory@elsewhere.example'), Fixtures::now());

        // Then
        static::assertEquals(Fixtures::now(), $toldAt);
    }

    /**
     * Decision 0011: the store of the limiter is no column that seals; a window there names its key in its state.
     */
    #[Test]
    public function theStoreHoldsNoReplacedValueInClear(): void
    {
        // Given
        $store = new RecordingLimiterStorage();
        $window = new RateLimitedChannelChangeWindow($store, new LockFactory(new InMemoryStore()), self::SECRET);

        // When
        $window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // Then
        static::assertStringNotContainsString(self::ADDRESS, $store->written());
    }

    /**
     * Decision 0049: what the secret of the kernel keys here is keyed apart from what it keys elsewhere.
     */
    #[Test]
    public function theStoreHoldsNoBareKeyedHashOfTheReplacedValue(): void
    {
        // Given
        $store = new RecordingLimiterStorage();
        $window = new RateLimitedChannelChangeWindow($store, new LockFactory(new InMemoryStore()), self::SECRET);

        // When
        $window->toldToTheReplacedAt($this->alice, self::replaced(self::ADDRESS), Fixtures::now());

        // Then
        static::assertStringNotContainsString(hash_hmac('sha256', self::ADDRESS, self::SECRET), $store->written());
    }

    #[Test]
    public function aLockThatFailsIsAWindowThatCannotBeCounted(): void
    {
        // Given
        $window = new RateLimitedChannelChangeWindow(new InMemoryStorage(), new LockFactory(self::failingStore()), self::SECRET);

        // Then
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageIs('The window of the changes of a channel cannot be counted.');

        // When
        $window->toldAt($this->alice, 'email', Fixtures::now());
    }

    private static function replaced(string $address): ReplacedChannel
    {
        return ReplacedChannel::address(new EmailAddress($address), null);
    }

    private static function failingStore(): PersistingStoreInterface
    {
        return new class implements PersistingStoreInterface {
            public function save(Key $key): void
            {
                throw new LockAcquiringException('The database is gone.');
            }

            public function delete(Key $key): void
            {
            }

            public function exists(Key $key): bool
            {
                return false;
            }

            public function putOffExpiration(Key $key, float $ttl): void
            {
            }
        };
    }
}
