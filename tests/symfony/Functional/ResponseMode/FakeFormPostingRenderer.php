<?php

declare(strict_types=1);

namespace App\Tests\Symfony\Functional\ResponseMode;

use App\Http\ResponseMode\PostsAFormInterface;

/**
 * OAuth 2.0 Form Post Response Mode §2
 */
final class FakeFormPostingRenderer extends FakeResponseModeRenderer implements PostsAFormInterface
{
}
