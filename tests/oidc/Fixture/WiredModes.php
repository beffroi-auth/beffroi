<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Tests\Fixture;

use function in_array;
use Beffroi\Oidc\Domain\Authorization\ResponseModeNames;
use Beffroi\Oidc\Port\ServedResponseModesInterface;

final readonly class WiredModes implements ServedResponseModesInterface
{
    /**
     * @param non-empty-list<string> $modes
     * @param list<string> $signing
     * @param list<string> $posting
     */
    private function __construct(
        private array $modes,
        private array $signing,
        private ?string $alias,
        private array $posting,
    ) {
    }

    /**
     * @param non-empty-list<string> $modes
     * @param list<string> $signing
     * @param list<string> $posting the modes that post a form
     */
    public static function of(array $modes, array $signing = [], ?string $alias = null, array $posting = []): self
    {
        return new self($modes, $signing, $alias, $posting);
    }

    public function servedResponseModes(): array
    {
        return $this->modes;
    }

    public function responseModeNamed(string $requested): ?string
    {
        if ($requested === ResponseModeNames::ALIAS) {
            return $this->alias;
        }

        return in_array($requested, $this->modes, true) ? $requested : null;
    }

    public function signsAnyAnswer(): bool
    {
        return $this->signing !== [];
    }

    public function postsAForm(string $mode): bool
    {
        return in_array($mode, $this->posting, true);
    }
}
