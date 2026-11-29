<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter\Attribute;

use Beffroi\Scim\Domain\Filter\ComparisonOperator;
use Beffroi\Scim\Domain\Filter\Value\ValueKindInterface;
use Beffroi\Scim\Exception\LogicException;
use function array_find;
use function in_array;
use function strtolower;

/**
 * An attribute of RFC 7643 §3.1, §4 and §8.7.1 as a filter reads it: its name, how its values compare, its
 * sub-attributes, what the database answers of it (spec/scim.md section 6.8), whether it identifies a resource or is
 * a value of a person no bound is counted on (P-11), how many values a resource holds of it (section 7), or whether it
 * is no filter attribute at all (P-8, sections 6.4, 6.5).
 */
final readonly class AttributeDefinition
{
    /**
     * Section 7: the values of a multi-valued attribute of a User, after a write as before it.
     */
    public const int VALUES_OF_A_LIST = 100;

    /**
     * @param list<AttributeDefinition> $subAttributes
     * @param list<ComparisonOperator>  $databaseOperators the comparisons the database answers on it
     * @param int|null                  $mostValues        the values a resource holds of it at most, null when the
     *                                                      database counts them, which section 7 does not bound
     * @param bool                      $personal          a value of a person, sealed or a membership, which no bound is
     *                                                      counted on (P-11)
     */
    private function __construct(
        public string $name,
        private ?ValueKindInterface $kind,
        private array $subAttributes,
        public bool $multiValued,
        public ?int $mostValues,
        public bool $identifier = false,
        private array $databaseOperators = [],
        public bool $presenceInTheDatabase = false,
        public bool $personal = false,
        public ?string $refusal = null,
    ) {
    }

    public static function singular(string $name, ValueKindInterface $kind): self
    {
        return new self($name, $kind, [], false, 1);
    }

    /**
     * RFC 7643 §2.4, a multi-valued attribute of primitive values.
     */
    public static function multiValued(string $name, ValueKindInterface $kind): self
    {
        return new self($name, $kind, [], true, self::VALUES_OF_A_LIST);
    }

    /**
     * RFC 7643 §2.3.8
     *
     * @param list<AttributeDefinition> $subAttributes
     */
    public static function complex(string $name, array $subAttributes, bool $multiValued): self
    {
        return new self($name, null, $subAttributes, $multiValued, $multiValued ? self::VALUES_OF_A_LIST : 1);
    }

    /**
     * An attribute a filter never names, whatever its spelling resolves from.
     *
     * @param string $rule the detail of the refusal
     */
    public static function refused(string $name, string $rule): self
    {
        return new self($name, null, [], false, 1, refusal: $rule);
    }

    /**
     * P-11: an attribute a connector finds what it pushed by, with eq or pr.
     */
    public function identifying(): self
    {
        return $this->with($this->mostValues, true, $this->databaseOperators, $this->presenceInTheDatabase);
    }

    /**
     * Section 6.8: the comparisons and the presence the database answers on it, through an index or on a column kept
     * in clear.
     *
     * @param list<ComparisonOperator> $operators
     */
    public function answeredByTheDatabase(array $operators, bool $presence): self
    {
        return $this->with($this->mostValues, $this->identifier, $operators, $presence);
    }

    /**
     * P-11: a value of a person the database answers an equality on, an address sealed under a blind index or a
     * membership of a group: an equality on it never decides which candidates are counted or opened. A membership is
     * kept in clear, and counted in number for the values a filter compares (section 7).
     */
    public function personal(): self
    {
        return new self(
            $this->name,
            $this->kind,
            $this->subAttributes,
            $this->multiValued,
            $this->mostValues,
            $this->identifier,
            $this->databaseOperators,
            $this->presenceInTheDatabase,
            true,
            $this->refusal,
        );
    }

    /**
     * Section 7: a multi-valued attribute no bound holds, the memberships, whose values the database counts before a
     * candidate is opened.
     */
    public function countedByTheDatabase(): self
    {
        return $this->with(null, $this->identifier, $this->databaseOperators, $this->presenceInTheDatabase);
    }

    /**
     * @param list<ComparisonOperator> $databaseOperators
     */
    private function with(?int $mostValues, bool $identifier, array $databaseOperators, bool $presenceInTheDatabase): self
    {
        return new self(
            $this->name,
            $this->kind,
            $this->subAttributes,
            $this->multiValued,
            $mostValues,
            $identifier,
            $databaseOperators,
            $presenceInTheDatabase,
            $this->personal,
            $this->refusal,
        );
    }

    public function isComplex(): bool
    {
        return $this->kind === null && $this->refusal === null;
    }

    /**
     * @throws LogicException for a complex attribute, whose sub-attributes hold the values
     */
    public function kind(): ValueKindInterface
    {
        return $this->kind ?? throw new LogicException('A complex attribute compares by its sub-attributes.');
    }

    public function answersInTheDatabase(ComparisonOperator $operator): bool
    {
        return in_array($operator, $this->databaseOperators, true);
    }

    /**
     * @param string $folded the name folded by ASCII
     */
    public function subAttribute(string $folded): ?self
    {
        return array_find($this->subAttributes, static fn (self $subAttribute): bool => strtolower($subAttribute->name) === $folded);
    }

    /**
     * RFC 7644 §3.4.2.2, Figure 2: a complex multi-valued attribute named alone stands for its "value".
     */
    public function standsFor(): ?self
    {
        return $this->multiValued ? $this->subAttribute('value') : null;
    }
}
