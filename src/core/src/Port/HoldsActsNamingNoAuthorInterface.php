<?php

declare(strict_types=1);

namespace Beffroi\Core\Port;

use Beffroi\Core\Domain\Identity\User;
use Beffroi\Core\Domain\Journal\JournalQuestion;

interface HoldsActsNamingNoAuthorInterface
{
    /**
     * Whether, among the acts the question asks whoever their author, the journal of the person holds one written before
     * acts named their author, which no kind of author lists (decision 0066).
     */
    public function holdsActsNamingNoAuthor(User $user, JournalQuestion $question): bool;
}
