<?php

declare(strict_types=1);

namespace Beffroi\Oidc\Domain\Client;

use function array_unique;
use function array_values;

/**
 * OIDC Registration §2, RFC 7591 §2.2
 */
final readonly class ClientPresentation
{
    /**
     * @var LanguageTagged<string>
     */
    public LanguageTagged $names;

    /**
     * @var LanguageTagged<ClientUri|null>
     */
    public LanguageTagged $uris;

    /**
     * @var LanguageTagged<ClientUri|null>
     */
    public LanguageTagged $logoUris;

    /**
     * @var LanguageTagged<ClientUri|null>
     */
    public LanguageTagged $policyUris;

    /**
     * @var LanguageTagged<ClientUri|null>
     */
    public LanguageTagged $tosUris;

    /**
     * "client_name" without a language tag, or the client identifier when none was registered
     */
    public string $name;

    public ?ClientUri $uri;

    public ?ClientUri $logoUri;

    public ?ClientUri $policyUri;

    public ?ClientUri $tosUri;

    /**
     * @var list<string>
     */
    public array $contacts;

    /**
     * @param string|LanguageTagged<string> $name
     * @param ClientUri|LanguageTagged<ClientUri|null>|null $uri
     * @param ClientUri|LanguageTagged<ClientUri|null>|null $logoUri
     * @param ClientUri|LanguageTagged<ClientUri|null>|null $policyUri
     * @param ClientUri|LanguageTagged<ClientUri|null>|null $tosUri
     * @param list<string> $contacts
     */
    public function __construct(
        string|LanguageTagged $name,
        ClientUri|LanguageTagged|null $uri = null,
        ClientUri|LanguageTagged|null $logoUri = null,
        ClientUri|LanguageTagged|null $policyUri = null,
        ClientUri|LanguageTagged|null $tosUri = null,
        array $contacts = [],
    ) {
        $this->names = $name instanceof LanguageTagged ? $name : new LanguageTagged($name);
        $this->uris = self::page($uri);
        $this->logoUris = self::page($logoUri);
        $this->policyUris = self::page($policyUri);
        $this->tosUris = self::page($tosUri);
        $this->name = $this->names->untagged;
        $this->uri = $this->uris->untagged;
        $this->logoUri = $this->logoUris->untagged;
        $this->policyUri = $this->policyUris->untagged;
        $this->tosUri = $this->tosUris->untagged;
        $this->contacts = array_values(array_unique($contacts));
    }

    /**
     * What a person whose interaction is in that locale is shown (RFC 4647 §3.4).
     */
    public function in(string $locale): self
    {
        return new self(
            $this->names->in($locale),
            $this->uris->in($locale),
            $this->logoUris->in($locale),
            $this->policyUris->in($locale),
            $this->tosUris->in($locale),
            $this->contacts,
        );
    }

    /**
     * @param ClientUri|LanguageTagged<ClientUri|null>|null $page
     *
     * @return LanguageTagged<ClientUri|null>
     */
    private static function page(ClientUri|LanguageTagged|null $page): LanguageTagged
    {
        return $page instanceof LanguageTagged ? $page : new LanguageTagged($page);
    }
}
