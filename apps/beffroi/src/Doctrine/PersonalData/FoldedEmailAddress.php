<?php

declare(strict_types=1);

namespace App\Doctrine\PersonalData;

use Beffroi\Core\Domain\Identity\EmailAddressFold;
use SensitiveParameter;
use Symfony\Component\KeyManagement\BlindIndex\ProjectionInterface;

/**
 * Folds the local part too, which RFC 5321 §2.4 leaves to the receiving server, read unquoted (RFC 5322 §3.2.4): told
 * apart by case, by composition or by quotes, a second person could hold the mailbox of a first, verified by an
 * upstream provider or a directory. The fold is the one a filter of SCIM compares an address by, so that the index and
 * the memory agree.
 */
final class FoldedEmailAddress implements ProjectionInterface
{
    public function project(#[SensitiveParameter] string $value): string
    {
        return new EmailAddressFold($value)->value;
    }
}
