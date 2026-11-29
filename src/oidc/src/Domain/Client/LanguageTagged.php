<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use function array_key_exists;
use function array_pop;
use function explode;
use function implode;
use Beffroi\Oidc\Exception\InvalidArgumentException;
use function sprintf;
use function str_replace;
use function strtolower;

/**
 * RFC 7591 §2.2
 *
 * A value a client registered without a language tag, and once for each language tag it named.
 *
 * @template-covariant T
 */
final readonly class LanguageTagged
{
    /**
     * @var array<string, T> keyed by the tag in lower case
     */
    public array $tagged;

    /**
     * @param T $untagged
     * @param array<string, T> $tagged keyed by language tag
     *
     * @throws InvalidArgumentException when a key is no language tag, or one tag is named twice
     */
    public function __construct(
        public mixed $untagged,
        array $tagged = [],
    ) {
        $lowered = [];
        foreach ($tagged as $tag => $value) {
            $key = new LanguageTag((string) $tag)->value;
            if (array_key_exists($key, $lowered)) {
                throw new InvalidArgumentException(sprintf(
                    'The language tag "%s" is named twice, and a tag is compared without case (RFC 7591 section 2.2).',
                    $key,
                ));
            }
            $lowered[$key] = $value;
        }
        $this->tagged = $lowered;
    }

    /**
     * RFC 4647 §3.4: the locale, then the locale shortened of its last subtag, down to its language; then the first
     * tag of that language, since a lookup never shortens a tag and a locale served bare would never reach
     * "fr-FR" (RFC 7591 §2.2 leaves the choice to the server); then the untagged value.
     *
     * @return T
     */
    public function in(string $locale): mixed
    {
        $subtags = explode('-', strtolower(str_replace('_', '-', $locale)));
        $language = $subtags[0];
        while ($subtags !== []) {
            $range = implode('-', $subtags);
            if (array_key_exists($range, $this->tagged)) {
                return $this->tagged[$range];
            }
            array_pop($subtags);
        }
        foreach ($this->tagged as $tag => $value) {
            if (explode('-', $tag)[0] === $language) {
                return $value;
            }
        }

        return $this->untagged;
    }
}
