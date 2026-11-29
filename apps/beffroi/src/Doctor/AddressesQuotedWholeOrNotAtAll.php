<?php

declare(strict_types=1);

namespace App\Doctor;

use App\Doctrine\PersonalData\BlindIndexDerivations;
use Beffroi\Core\Exception\ExceptionTrail;
use Beffroi\Core\Port\AmbientTenantInterface;
use const DATE_ATOM;
use function sprintf;
use Throwable;

/**
 * Whether a person of the tenant holds an address whose local part is quoted in part (RFC 5322 §3.4.1), written before
 * such an address was refused, from what the last beffroi:user:reindex of this build found.
 */
final readonly class AddressesQuotedWholeOrNotAtAll implements CheckInterface
{
    public const string ABOUT = 'Addresses: quoted whole or not at all';

    public function __construct(
        private AmbientTenantInterface $tenants,
        private BlindIndexDerivations $derivations,
    ) {
    }

    public function finding(): Finding
    {
        try {
            $tenant = $this->tenants->provide();
            $recorded = $this->derivations->recorded($tenant);
        } catch (Throwable $exception) {
            return Finding::red(self::ABOUT, [sprintf('What the last reindex of the tenant found cannot be read: %s', ExceptionTrail::of($exception))]);
        }
        if ($recorded?->isCurrent() !== true) {
            return Finding::red(self::ABOUT, [
                sprintf(
                    'No reindex of this build walked the persons of the tenant "%s", and the reindex names those whose address is quoted in part.',
                    $tenant->slug,
                ),
                'What makes it green: "bin/console beffroi:user:reindex", which the image runs at its start.',
            ]);
        }
        if ($recorded->quotedInPart > 0) {
            return Finding::red(self::ABOUT, [
                sprintf(
                    'The reindex of %s found %d person(s) whose address quotes a part of its local part, which no door writes any more: it is read and folded as written until an administrator writes another.',
                    $recorded->derivedAt->format(DATE_ATOM),
                    $recorded->quotedInPart,
                ),
                'What makes it green: another address for each person "bin/console beffroi:user:reindex" names, through "PATCH /users/<identifier>" of the administration API, then "bin/console beffroi:user:reindex".',
            ]);
        }

        return Finding::green(self::ABOUT, sprintf('No person of the tenant "%s" holds an address quoted in part.', $tenant->slug));
    }
}
