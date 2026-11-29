<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use Beffroi\Core\Domain\Encoding\PlainText;
use Beffroi\Core\Domain\Notification\ChosenChannels;
use Beffroi\Core\Domain\PersonalData\BlindIndex;
use Beffroi\Core\Domain\PersonalData\ClassifiedFieldsInterface;
use Beffroi\Core\Domain\PersonalData\FieldClassificationInterface;
use Beffroi\Core\Domain\PersonalData\NoPersonalDatum;
use Beffroi\Core\Domain\PersonalData\Reason;
use Beffroi\Core\Domain\PersonalData\Sealed;
use Beffroi\Core\Domain\Precis\UsernameCaseMapped;
use DateTimeImmutable;
use Beffroi\Core\Domain\Tenant\Tenant;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Exception\MailEncryptionRefusedException;
use Beffroi\Core\Exception\UsernameRefusedException;
use function sprintf;
use Symfony\Component\Uid\Uuid;
use function trim;

final class User implements ClassifiedFieldsInterface
{
    public private(set) ?DateTimeImmutable $disabledAt = null;

    /**
     * A blind index the storage fills on every write: a sealed column can be neither unique nor looked up.
     */
    public private(set) string $usernameIndex = '';

    /**
     * Filled the same way, and not unique: two local persons of a tenant may share an address.
     */
    public private(set) ?string $emailIndex = null;

    /**
     * What the mail of the provider is encrypted to once the person asked for it; a new address takes it back as it
     * takes back the verification.
     */
    public private(set) ?MailEncryptionKey $mailEncryption = null;
    public private(set) ChosenChannels $notificationChannels;

    /**
     * Raised once by every change of the person, never by a call that changes nothing (RFC 7644 §3.14).
     */
    public private(set) int $version = 1;

    public function __construct(
        public private(set) Uuid $id,
        public readonly Tenant $tenant,
        public readonly Subject $subject,
        public private(set) string $username,
        public private(set) ?EmailAddress $email,
        public private(set) bool $emailVerified,
        public private(set) Profile $profile,
        public private(set) ?string $phoneNumber,
        public private(set) bool $phoneNumberVerified,
        public private(set) ?Address $address,
        public readonly DateTimeImmutable $createdAt,
        public private(set) DateTimeImmutable $updatedAt,
        public private(set) UserSource $source,
    ) {
        $this->username = self::normalizeUsername($username);
        self::assertVerifiable($email, $emailVerified, 'email address');
        self::assertVerifiable($phoneNumber, $phoneNumberVerified, 'phone number');
        self::assertPhoneNumber($phoneNumber);
        $this->notificationChannels = ChosenChannels::none();
    }

    /**
     * @throws UsernameRefusedException
     */
    public static function create(
        Uuid $id,
        Tenant $tenant,
        Subject $subject,
        string $username,
        DateTimeImmutable $now,
        ?EmailAddress $email = null,
        bool $emailVerified = false,
        ?UserSource $source = null,
        ?Profile $profile = null,
        ?string $phoneNumber = null,
    ): self {
        return new self(
            $id,
            $tenant,
            $subject,
            $username,
            $email,
            $emailVerified,
            $profile ?? Profile::empty(),
            $phoneNumber,
            false,
            null,
            $now,
            $now,
            $source ?? UserSource::local(),
        );
    }

    /**
     * @throws UsernameRefusedException
     */
    public function rename(string $username, DateTimeImmutable $now): void
    {
        $username = self::normalizeUsername($username);
        if ($username === $this->username) {
            return;
        }
        $this->username = $username;
        $this->changed($now);
    }

    /**
     * Verification never carries over to a new address, nor does the key mail to it was encrypted to.
     */
    public function changeEmail(?EmailAddress $email, bool $verified, DateTimeImmutable $now): void
    {
        self::assertVerifiable($email, $verified, 'email address');
        $another = $email?->value !== $this->email?->value;
        if (! $another && $verified === $this->emailVerified) {
            return;
        }
        if ($another) {
            $this->mailEncryption = null;
        }
        $this->email = $email;
        $this->emailVerified = $verified;
        $this->changed($now);
    }

    /**
     * @throws InvalidArgumentException when an absent number is said verified, or the number is not plain text
     */
    public function changePhoneNumber(?string $phoneNumber, bool $verified, DateTimeImmutable $now): void
    {
        self::assertVerifiable($phoneNumber, $verified, 'phone number');
        self::assertPhoneNumber($phoneNumber);
        if ($phoneNumber === $this->phoneNumber && $verified === $this->phoneNumberVerified) {
            return;
        }
        $this->phoneNumber = $phoneNumber;
        $this->phoneNumberVerified = $verified;
        $this->changed($now);
    }

    public function verifiedEmail(): ?EmailAddress
    {
        return $this->emailVerified ? $this->email : null;
    }

    /**
     * @throws MailEncryptionRefusedException when no address is verified, the key names another one, or it is not
     *                                        valid at that moment
     */
    public function encryptMailTo(MailEncryptionKey $key, DateTimeImmutable $now): void
    {
        $verified = $this->verifiedEmail();
        if ($verified === null) {
            throw new MailEncryptionRefusedException(
                MailEncryptionRefusal::NoVerifiedAddress,
                'Mail is encrypted to a verified address, and this person has none.',
            );
        }
        if (! $key->binds($verified)) {
            throw new MailEncryptionRefusedException(
                MailEncryptionRefusal::AnotherAddress,
                'The certificate or the key does not name the verified address of this person.',
            );
        }
        if (! $key->isValidAt($now)) {
            throw new MailEncryptionRefusedException(MailEncryptionRefusal::NotValidNow, 'The certificate or the key is not valid at this moment.');
        }
        if ($key->toDocument() === $this->mailEncryption?->toDocument()) {
            return;
        }
        $this->mailEncryption = $key;
        $this->changed($now);
    }

    public function writeMailInClear(DateTimeImmutable $now): void
    {
        if ($this->mailEncryption === null) {
            return;
        }
        $this->mailEncryption = null;
        $this->changed($now);
    }

    public function verifiedPhoneNumber(): ?string
    {
        return $this->phoneNumberVerified ? $this->phoneNumber : null;
    }

    public function updateProfile(Profile $profile, DateTimeImmutable $now): void
    {
        if ($profile->toDocument() === $this->profile->toDocument()) {
            return;
        }
        $this->profile = $profile;
        $this->changed($now);
    }

    public function changeAddress(?Address $address, DateTimeImmutable $now): void
    {
        $address = $address?->isEmpty() === true ? null : $address;
        if ($address?->toDocument() === $this->address?->toDocument()) {
            return;
        }
        $this->address = $address;
        $this->changed($now);
    }

    /**
     * @throws InvalidArgumentException when the source names another creator than the one that created the person
     */
    public function heldBy(UserSource $source, DateTimeImmutable $now): void
    {
        if (! $this->source->isCreatedBy($source->creator)) {
            throw new InvalidArgumentException('What a source holds of a person changes, and the provider that created the person does not.');
        }
        if ($source->toDocument() === $this->source->toDocument()) {
            return;
        }
        $this->source = $source;
        $this->changed($now);
    }

    public function chooseChannels(ChosenChannels $chosen, DateTimeImmutable $now): void
    {
        if ($chosen->toDocument() === $this->notificationChannels->toDocument()) {
            return;
        }
        $this->notificationChannels = $chosen;
        $this->changed($now);
    }

    public function disable(DateTimeImmutable $now): void
    {
        if ($this->disabledAt !== null) {
            return;
        }
        $this->disabledAt = $now;
        $this->changed($now);
    }

    public function enable(DateTimeImmutable $now): void
    {
        if ($this->disabledAt === null) {
            return;
        }
        $this->disabledAt = null;
        $this->changed($now);
    }

    public function isEnabled(): bool
    {
        return $this->disabledAt === null;
    }

    public function belongsTo(Tenant $tenant): bool
    {
        return $this->tenant->equals($tenant);
    }

    public function maySayOfThemselves(string $claim): bool
    {
        return $this->tenant->selfServedClaims->opens($claim) && ! $this->source->holds($claim);
    }

    /**
     * The groups of a person are part of what a directory reads of them (RFC 7643 §4.1.2).
     */
    public function membershipChanged(DateTimeImmutable $now): void
    {
        $this->changed($now);
    }

    private function changed(DateTimeImmutable $now): void
    {
        $this->updatedAt = $now;
        ++$this->version;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertPhoneNumber(?string $phoneNumber): void
    {
        if ($phoneNumber !== null && ! PlainText::holds($phoneNumber, PlainText::MAX_PHONE_NUMBER_LENGTH)) {
            throw new InvalidArgumentException(sprintf(
                'A phone number is plain text of at most %d characters, with no control, format or line separator character.',
                PlainText::MAX_PHONE_NUMBER_LENGTH,
            ));
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertVerifiable(EmailAddress|string|null $value, bool $verified, string $what): void
    {
        if ($value === null && $verified) {
            throw new InvalidArgumentException(sprintf('An absent %s cannot be verified.', $what));
        }
    }

    /**
     * Kept as written: what compares is its enforced form, which the blind index of the storage holds.
     *
     * @throws UsernameRefusedException
     */
    private static function normalizeUsername(string $username): string
    {
        $username = trim($username);
        UsernameCaseMapped::enforce($username);

        return $username;
    }

    /**
     * @return array<string, FieldClassificationInterface>
     */
    public static function classifiedFields(): array
    {
        return [
            'subject' => new NoPersonalDatum(Reason::THE_SUBJECT),
            'username' => new Sealed('user'),
            'usernameIndex' => new BlindIndex(),
            'email' => new Sealed('user'),
            'emailIndex' => new BlindIndex(),
            'emailVerified' => new NoPersonalDatum('whether an address or a number was verified, which says nothing of either'),
            'profile' => new Sealed('user'),
            'phoneNumber' => new Sealed('user'),
            'phoneNumberVerified' => new NoPersonalDatum('whether an address or a number was verified, which says nothing of either'),
            'address' => new Sealed('user'),
            'source' => new Sealed('user'),
            'mailEncryption' => new Sealed('user'),
            'notificationChannels' => new Sealed('user'),
            'createdAt' => new NoPersonalDatum(Reason::NAMES_NO_PERSON),
            'updatedAt' => new NoPersonalDatum(Reason::NAMES_NO_PERSON),
            'version' => new NoPersonalDatum(Reason::NAMES_NO_PERSON),
            'disabledAt' => new NoPersonalDatum(Reason::NAMES_NO_PERSON),
            'id' => new NoPersonalDatum(Reason::DRAWN_AT_RANDOM),
            'tenant' => new NoPersonalDatum(Reason::THE_TENANT),
        ];
    }
}
