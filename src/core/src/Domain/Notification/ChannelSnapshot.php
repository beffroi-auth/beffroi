<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Notification;

use Beffroi\Core\Domain\Identity\EmailAddress;
use Beffroi\Core\Domain\Identity\MailEncryptionKey;
use Beffroi\Core\Domain\Identity\User;

/**
 * Decision 0049: the address and the number of a person as a write found them, taken before it, so that what it changed
 * of either is still known, with what it replaced, once it is written.
 */
final readonly class ChannelSnapshot
{
    /**
     * OIDC Core §5.1, the claims of the two channels a person holds.
     */
    public const string EMAIL = 'email';

    public const string PHONE_NUMBER = 'phone_number';

    private function __construct(
        private ?EmailAddress $email,
        private bool $emailVerified,
        private ?MailEncryptionKey $mailEncryption,
        private ?string $phoneNumber,
        private bool $phoneNumberVerified,
    ) {
    }

    public static function of(User $user): self
    {
        return new self($user->email, $user->emailVerified, $user->mailEncryption, $user->phoneNumber, $user->phoneNumberVerified);
    }

    /**
     * A channel changes with its value, and with its verification taken away, the channel then reaching the person no
     * more; a verification earned changes none, nor an address written otherwise for the same mailbox. What it replaced
     * is told only when it was verified, a channel nobody verified receiving nothing.
     *
     * @return array<string, ReplacedChannel|null> by the claim of each channel the write changed, the address first
     */
    public function changedIn(User $user): array
    {
        $changed = [];
        if (! $this->holdsTheSameMailboxAs($user) || $this->emailVerified && ! $user->emailVerified) {
            $changed[self::EMAIL] = $this->emailVerified && $this->email !== null
                ? ReplacedChannel::address($this->email, $this->mailEncryption)
                : null;
        }
        if ($this->phoneNumber !== $user->phoneNumber || $this->phoneNumberVerified && ! $user->phoneNumberVerified) {
            $changed[self::PHONE_NUMBER] = $this->phoneNumberVerified && $this->phoneNumber !== null
                ? ReplacedChannel::number($this->phoneNumber)
                : null;
        }

        return $changed;
    }

    private function holdsTheSameMailboxAs(User $user): bool
    {
        if ($this->email === null || $user->email === null) {
            return $this->email === $user->email;
        }

        return $this->email->isTheSameMailboxAs($user->email);
    }
}
