<?php

declare(strict_types=1);

namespace App\Doctrine\Listener;

use App\Doctrine\RowVersions;
use Beffroi\Core\Exception\LogicException;
use DateTimeImmutable;
use Doctrine\ORM\Event\PostUpdateEventArgs;
use function is_array;
use function is_int;
use function spl_object_id;
use function sprintf;

/**
 * What an entity counted, raised in its row by RowVersions and given back to the entity, in the transaction of the
 * flush: the mapping leaves the version and the last change out of every UPDATE Doctrine writes.
 */
final readonly class VersionRaisedInTheRow
{
    public function __construct(
        private RowVersions $versions,
    ) {
    }

    /**
     * @throws LogicException when the version did not rise, or the row written is gone
     */
    public function postUpdate(object $entity, PostUpdateEventArgs $event): void
    {
        $manager = $event->getObjectManager();
        $unitOfWork = $manager->getUnitOfWork();
        $change = $unitOfWork->getEntityChangeSet($entity)[RowVersions::VERSION] ?? null;
        if (! is_array($change)) {
            return;
        }
        [$was, $is] = $change;
        if (! is_int($was) || ! is_int($is) || $is <= $was) {
            throw new LogicException(sprintf('The version of a %s only rises.', $entity::class));
        }
        $metadata = $manager->getClassMetadata($entity::class);
        $at = $metadata->getFieldValue($entity, RowVersions::UPDATED_AT);
        if (! $at instanceof DateTimeImmutable) {
            throw new LogicException(sprintf('A %s carries no last change.', $entity::class));
        }
        $read = $this->versions->raiseIn(
            $manager,
            $entity::class,
            $metadata->getFieldValue($entity, $metadata->getSingleIdentifierFieldName()),
            $is - $was,
            $at,
        ) ?? throw new LogicException(sprintf('The row of a %s was written and is gone.', $entity::class));
        foreach ([RowVersions::VERSION => $read[0], RowVersions::UPDATED_AT => $read[1]] as $field => $value) {
            $metadata->setFieldValue($entity, $field, $value);
            $unitOfWork->setOriginalEntityProperty(spl_object_id($entity), $field, $value);
        }
    }
}
