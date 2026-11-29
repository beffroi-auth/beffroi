<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Event;

/**
 * @deprecated the core's Beffroi\Core\Domain\Event\MayConcernAClientInterface, which this one extends, is the
 *             interface the journal reads; 0.2.0 removes this one
 */
interface MayConcernAClientInterface extends \Beffroi\Core\Domain\Event\MayConcernAClientInterface
{
}
