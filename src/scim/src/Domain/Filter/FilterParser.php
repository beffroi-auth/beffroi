<?php

declare(strict_types=1);

namespace Beffroi\Scim\Domain\Filter;

use Beffroi\Scim\Domain\Filter\Attribute\AttributePath;
use Beffroi\Scim\Domain\Filter\Attribute\FilterNames;
use Beffroi\Scim\Domain\Resource\ResourceTypeInterface;
use Beffroi\Scim\Domain\Text\StreamSafeText;
use Beffroi\Scim\Exception\ScimRefusedException;
use function is_string;
use const JSON_THROW_ON_ERROR;
use function json_decode;
use JsonException;
use function preg_match;
use function strcasecmp;
use function strcspn;
use function strlen;
use function substr;

/**
 * RFC 7644 §3.4.2.2, Figure 1, read in the order of operations it gives: grouping, then not before and before or,
 * then the attribute operators. Its bounds are counted first (FilterBounds), so that the parser recurses at most as
 * deep as they let a filter nest.
 */
final class FilterParser
{
    public const string NOT_THE_GRAMMAR = 'A filter is written in the grammar of RFC 7644 §3.4.2.2, Figure 1.';

    public const string UNKNOWN_OPERATOR = 'A filter names an attribute operator RFC 7644 §3.4.2.2, Table 3, does not define.';

    public const string NOT_A_LITERAL = 'A filter compares an attribute to a JSON literal in lower case, a number or a string (RFC 7644 §3.4.2.2, Figure 1).';

    public const string OPERATOR_OF_ANOTHER_TYPE = 'The operator does not apply to the type of the attribute (RFC 7644 §3.4.2.2, Table 3).';

    public const string COMPLEX_COMPARED = 'A complex attribute is compared by one of its sub-attributes (RFC 7644 §3.4.2.2).';

    public const string VALUE_PATH_OF_A_SIMPLE_ATTRIBUTE = 'A value path filters the values of a complex attribute (RFC 7644 §3.4.2.2, Table 5).';

    public const string NESTED_VALUE_PATH = 'A value path holds no value path: a complex attribute has no complex sub-attribute (RFC 7643 §2.3.8).';

    public const string NOT_STREAM_SAFE = 'A string of a filter is in the Stream-Safe Text Format of UAX #15 §13, no run of more than 30 non-starters (spec/scim.md P-9, section 6.8).';

    public const string VALUE_PATH_FOLLOWED = 'A value path followed by a sub-attribute is the path of a PATCH, not a filter (RFC 7644 §3.4.2.2, spec/scim.md section 6.8).';

    /**
     * RFC 8259 §7, which json_decode() reads once the string has been delimited.
     */
    private const string STRING = '/\G"(?:[^"\\\\\x00-\x1F]++|\\\\(?:["\\\\\/bfnrt]|u[0-9A-Fa-f]{4}))*+"/';

    /**
     * RFC 8259 §6
     */
    private const string NUMBER = '/\G-?(?:0|[1-9][0-9]*+)(?:\.[0-9]++)?(?:[eE][+-]?[0-9]++)?/';

    private const string WORD_DELIMITERS = ' ()[]"';

    private int $at = 0;

    private function __construct(
        private readonly string $filter,
        private readonly ResourceTypeInterface $type,
    ) {
    }

    /**
     * @throws ScimRefusedException invalidFilter
     */
    public static function parse(string $filter, ResourceTypeInterface $type): FilterInterface
    {
        FilterBounds::assertWithin($filter);
        $parser = new self($filter, $type);
        $parsed = $parser->disjunction(null);
        if ($parser->at !== strlen($filter)) {
            throw FilterRefusal::invalid(self::NOT_THE_GRAMMAR);
        }

        return $parsed;
    }

    /**
     * @throws ScimRefusedException
     */
    private function disjunction(?AttributePath $parent): FilterInterface
    {
        $filter = $this->conjunction($parent);
        while ($this->logicalOperator('or')) {
            $filter = new Disjunction($filter, $this->conjunction($parent));
        }

        return $filter;
    }

    /**
     * @throws ScimRefusedException
     */
    private function conjunction(?AttributePath $parent): FilterInterface
    {
        $filter = $this->operand($parent);
        while ($this->logicalOperator('and')) {
            $filter = new Conjunction($filter, $this->operand($parent));
        }

        return $filter;
    }

    /**
     * @throws ScimRefusedException
     */
    private function operand(?AttributePath $parent): FilterInterface
    {
        if ($this->next() === '(') {
            return $this->group($parent);
        }
        if ($this->negationFollows()) {
            return new Negation($this->group($parent));
        }
        $name = $this->word();
        $path = $parent === null ? FilterNames::resolve($name, $this->type) : FilterNames::resolveWithin($name, $parent);
        if ($this->next() === '[') {
            return $this->valuePath($path, $parent);
        }
        $this->expect(' ');
        $operator = $this->word();
        if (strcasecmp($operator, 'pr') === 0) {
            return new Presence($path);
        }
        $comparison = ComparisonOperator::named($operator) ?? throw FilterRefusal::invalid(self::UNKNOWN_OPERATOR);
        $this->expect(' ');

        return $this->comparison(self::compared($path), $comparison, $this->literal());
    }

    /**
     * @throws ScimRefusedException
     */
    private function group(?AttributePath $parent): FilterInterface
    {
        $this->expect('(');
        $filter = $this->disjunction($parent);
        $this->expect(')');

        return $filter;
    }

    /**
     * Figure 1 writes "not" right before its parenthesis, Figure 2 with a space between them.
     */
    private function negationFollows(): bool
    {
        $word = strcspn($this->filter, self::WORD_DELIMITERS, $this->at);
        if ($word !== 3 || strcasecmp(substr($this->filter, $this->at, 3), 'not') !== 0) {
            return false;
        }
        $after = $this->at + 3;
        $after += ($this->filter[$after] ?? '') === ' ' ? 1 : 0;
        if (($this->filter[$after] ?? '') !== '(') {
            return false;
        }
        $this->at = $after;

        return true;
    }

    /**
     * @throws ScimRefusedException
     */
    private function valuePath(AttributePath $path, ?AttributePath $parent): ValuePath
    {
        if ($parent !== null) {
            throw FilterRefusal::invalid(self::NESTED_VALUE_PATH);
        }
        if (! $path->leaf()->isComplex()) {
            throw FilterRefusal::invalid(self::VALUE_PATH_OF_A_SIMPLE_ATTRIBUTE);
        }
        $this->expect('[');
        $filter = $this->disjunction($path);
        $this->expect(']');
        if ($this->next() === '.') {
            throw FilterRefusal::invalid(self::VALUE_PATH_FOLLOWED);
        }

        return new ValuePath($path, $filter);
    }

    /**
     * Section 6.8: a complex multi-valued attribute named alone stands for its "value" (Figure 2), and no other
     * complex attribute is compared.
     *
     * @throws ScimRefusedException
     */
    private static function compared(AttributePath $path): AttributePath
    {
        if (! $path->leaf()->isComplex()) {
            return $path;
        }
        $value = $path->attribute->standsFor() ?? throw FilterRefusal::invalid(self::COMPLEX_COMPARED);

        return new AttributePath($path->extension, $path->attribute, $value);
    }

    /**
     * @throws ScimRefusedException
     */
    private function comparison(AttributePath $path, ComparisonOperator $operator, Literal $literal): FilterInterface
    {
        if ($literal->isNull()) {
            return $operator->takesNull() ? new NullComparison($path, $operator) : throw FilterRefusal::invalid(self::OPERATOR_OF_ANOTHER_TYPE);
        }
        $kind = $path->leaf()->kind();
        if (! $operator->appliesTo($kind)) {
            throw FilterRefusal::invalid(self::OPERATOR_OF_ANOTHER_TYPE);
        }

        return new Comparison($path, $operator, $kind->operand($literal));
    }

    /**
     * RFC 7644 §3.4.2.2, Figure 1, compValue: false, null, true, a number or a string of RFC 8259.
     *
     * @throws ScimRefusedException
     */
    private function literal(): Literal
    {
        if ($this->next() === '"') {
            return Literal::string($this->string());
        }
        if (preg_match(self::NUMBER, $this->filter, $number, 0, $this->at) === 1) {
            $this->at += strlen($number[0]);
            $this->assertDelimited();

            return Literal::number($number[0]);
        }

        return match ($this->word()) {
            'true' => Literal::boolean(true),
            'false' => Literal::boolean(false),
            'null' => Literal::null(),
            default => throw FilterRefusal::invalid(self::NOT_A_LITERAL),
        };
    }

    /**
     * @throws ScimRefusedException
     */
    private function string(): string
    {
        if (preg_match(self::STRING, $this->filter, $string, 0, $this->at) !== 1) {
            throw FilterRefusal::invalid(self::NOT_A_LITERAL);
        }
        $this->at += strlen($string[0]);
        $this->assertDelimited();
        try {
            $decoded = json_decode($string[0], false, 1, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw FilterRefusal::invalid(self::NOT_A_LITERAL);
        }

        if (! is_string($decoded)) {
            throw FilterRefusal::invalid(self::NOT_A_LITERAL);
        }

        // Its normalization would cost the square of a run of non-starters, and no value of a resource holds one.
        return StreamSafeText::holds($decoded) ? $decoded : throw FilterRefusal::invalid(self::NOT_STREAM_SAFE);
    }

    /**
     * A literal ends the expression: what follows it is a space, a closing parenthesis or bracket, or the end.
     *
     * @throws ScimRefusedException
     */
    private function assertDelimited(): void
    {
        $next = $this->next();
        if ($next !== '' && $next !== ' ' && $next !== ')' && $next !== ']') {
            throw FilterRefusal::invalid(self::NOT_A_LITERAL);
        }
    }

    /**
     * Figure 1, logExp: one space, the operator read without case, one space.
     */
    private function logicalOperator(string $operator): bool
    {
        $length = strlen($operator);
        if (
            $this->next() !== ' '
            || strcspn($this->filter, self::WORD_DELIMITERS, $this->at + 1) !== $length
            || strcasecmp(substr($this->filter, $this->at + 1, $length), $operator) !== 0
            || ($this->filter[$this->at + 1 + $length] ?? '') !== ' '
        ) {
            return false;
        }
        $this->at += $length + 2;

        return true;
    }

    /**
     * @throws ScimRefusedException
     */
    private function word(): string
    {
        $length = strcspn($this->filter, self::WORD_DELIMITERS, $this->at);
        if ($length === 0) {
            throw FilterRefusal::invalid(self::NOT_THE_GRAMMAR);
        }
        $word = substr($this->filter, $this->at, $length);
        $this->at += $length;

        return $word;
    }

    /**
     * @throws ScimRefusedException
     */
    private function expect(string $byte): void
    {
        if ($this->next() !== $byte) {
            throw FilterRefusal::invalid(self::NOT_THE_GRAMMAR);
        }
        ++$this->at;
    }

    private function next(): string
    {
        return $this->filter[$this->at] ?? '';
    }
}
