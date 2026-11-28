<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use function array_any;
use function array_keys;
use function array_values;
use Beffroi\Core\Domain\Author\ADirectory;
use Beffroi\Core\Exception\InvalidArgumentException;

/**
 * Decision 0063, spec/scim.md P-10
 *
 * A directory the deployment declares, by its name and the domains it answers for, compared whole: a subdomain is not
 * its parent.
 */
final readonly class Directory
{
    public const string EMAIL = 'email';

    public const string PHONE_NUMBER = 'phone_number';

    public const string ADDRESS = 'address';

    public ADirectory $author;

    /**
     * @var list<EmailDomain>
     */
    public array $domains;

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
        $folded = [];
        foreach ($domains as $domain) {
            $folded[$domain->value] ??= $domain;
        }
        $this->domains = array_values($folded);
    }

    public function answersFor(EmailDomain $domain): bool
    {
        return array_any($this->domains, static fn (EmailDomain $declared): bool => $declared->equals($domain));
    }

    /**
     * An address whose domain no reading of the DNS takes is outside every domain.
     */
    public function verifies(EmailAddress $email): bool
    {
        try {
            return $this->answersFor(EmailDomain::ofAddress($email->value));
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    public function isTheSourceOf(User $user): bool
    {
        return $user->source->isCreatedBy(new CreatedByADirectory($this->name));
    }

    /**
     * It holds the address of every person it creates, and with it their username, as an upstream provider does.
     *
     * @param array<string, string> $said by OIDC Core §5.1 name
     */
    public function source(array $said, bool $saidAPhoneNumber = false, bool $saidAnAddress = false): UserSource
    {
        $held = [self::EMAIL, ...array_keys($said)];
        if ($saidAPhoneNumber) {
            $held[] = self::PHONE_NUMBER;
        }
        if ($saidAnAddress) {
            $held[] = self::ADDRESS;
        }

        return UserSource::directory($this->name, $held);
    }
}
