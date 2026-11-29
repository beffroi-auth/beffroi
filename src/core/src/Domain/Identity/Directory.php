<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use function array_key_exists;
use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Exception\InvalidArgumentException;
use function sprintf;

/**
 * Decision 0063, spec/scim.md P-10
 *
 * A directory the deployment declares, by its name and the domains it answers for.
 */
final readonly class Directory
{
    public const string EMAIL = 'email';

    public const string PHONE_NUMBER = 'phone_number';

    public const string ADDRESS = 'address';

    public ADirectory $author;

    public EmailDomains $domains;

    /**
     * @param list<EmailDomain> $domains
     *
     * @throws InvalidArgumentException when the name is one no author can hold: blank, not plain text, or longer than 255 characters
     */
    public function __construct(
        public string $name,
        array $domains,
    ) {
        $this->author = new ADirectory($name);
        $this->domains = new EmailDomains($domains);
    }

    /**
     * An address whose domain no reading of the DNS takes is outside every domain.
     */
    public function verifies(EmailAddress $email): bool
    {
        try {
            return $this->domains->answerFor(EmailDomain::ofAddress($email->value));
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    public function isTheSourceOf(User $user): bool
    {
        return $user->source->isCreatedBy(new CreatedByADirectory($this->name));
    }

    /**
     * It holds the address of every person it creates, and with it their username, as an upstream provider does, and
     * what it says of the profile.
     *
     * @param array<string, string> $said by OIDC Core §5.1 name
     *
     * @throws InvalidArgumentException when it says what is no claim of the profile
     */
    public function source(array $said, bool $saidAPhoneNumber = false, bool $saidAnAddress = false): UserSource
    {
        $profile = Profile::empty()->claims();
        $held = [self::EMAIL];
        foreach ($said as $claim => $value) {
            if (! array_key_exists($claim, $profile)) {
                throw new InvalidArgumentException(sprintf('The directory "%s" says "%s", which is no claim of the profile.', $this->name, $claim));
            }
            $held[] = $claim;
        }
        if ($saidAPhoneNumber) {
            $held[] = self::PHONE_NUMBER;
        }
        if ($saidAnAddress) {
            $held[] = self::ADDRESS;
        }

        return UserSource::directory($this->name, $held);
    }
}
