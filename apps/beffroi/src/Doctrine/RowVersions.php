<?php

declare(strict_types=1);

namespace App\Doctrine;

use Beffroi\Core\Exception\LogicException;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use function is_int;
use function sprintf;

/**
 * The version of a row raised from what the row holds, never from what an entity was loaded with, and its last change
 * moved forward only: one statement, under the lock of the row, that opens no column (RFC 7644 §3.14, RFC 9110 §8.8.1
 * and §13.1.1).
 */
final readonly class RowVersions
{
    public const string VERSION = 'version';

    public const string UPDATED_AT = 'updatedAt';

    public function __construct(
        private EntityManagers $managers,
    ) {
    }

    /**
     * Through the manager that maps the class.
     *
     * @param class-string $class an entity mapped with a version and a last change
     *
     * @throws LogicException when the row holds no version or no last change it can read back
     *
     * @return array{int, DateTimeImmutable}|null what the row holds once raised, null when no row has that identifier
     */
    public function raise(string $class, mixed $id, int $by, DateTimeImmutable $at): ?array
    {
        return $this->raiseIn($this->managers->forClass($class), $class, $id, $by, $at);
    }

    /**
     * Through the manager given, on its connection: the one that flushes the row, whose transaction holds its lock.
     *
     * @param class-string $class an entity mapped with a version and a last change
     *
     * @throws LogicException when the row holds no version or no last change it can read back
     *
     * @return array{int, DateTimeImmutable}|null what the row holds once raised, null when no row has that identifier
     */
    public function raiseIn(EntityManagerInterface $manager, string $class, mixed $id, int $by, DateTimeImmutable $at): ?array
    {
        $metadata = $manager->getClassMetadata($class);
        $connection = $manager->getConnection();
        $identifier = $metadata->getSingleIdentifierFieldName();
        $idType = $metadata->getTypeOfField($identifier) ?? Types::STRING;
        $versionType = $metadata->getTypeOfField(self::VERSION) ?? Types::INTEGER;
        $atType = $metadata->getTypeOfField(self::UPDATED_AT) ?? Types::DATETIME_IMMUTABLE;
        $table = $metadata->getTableName();
        $version = $metadata->getColumnName(self::VERSION);
        $updatedAt = $metadata->getColumnName(self::UPDATED_AT);
        $idColumn = $metadata->getColumnName($identifier);

        $raised = $connection->executeStatement(
            sprintf('UPDATE %1$s SET %2$s = %2$s + ?, %3$s = CASE WHEN %3$s < ? THEN ? ELSE %3$s END WHERE %4$s = ?', $table, $version, $updatedAt, $idColumn),
            [$by, $at, $at, $id],
            [$versionType, $atType, $atType, $idType],
        );
        if ($raised === 0) {
            return null;
        }
        $row = $connection->fetchNumeric(sprintf('SELECT %s, %s FROM %s WHERE %s = ?', $version, $updatedAt, $table, $idColumn), [$id], [$idType]);
        $platform = $connection->getDatabasePlatform();
        $types = $connection->getConfiguration()->getTypeProvider();
        $read = $row === false
            ? [null, null]
            : [
                $types->get($versionType)->convertToPHPValue($row[0], $platform),
                $types->get($atType)->convertToPHPValue($row[1], $platform),
            ];
        if (! is_int($read[0]) || ! $read[1] instanceof DateTimeImmutable) {
            throw new LogicException(sprintf('The row of a %s holds no version or no last change.', $class));
        }

        return [$read[0], $read[1]];
    }
}
