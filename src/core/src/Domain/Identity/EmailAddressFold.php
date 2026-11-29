<?php

declare(strict_types=1);

namespace Beffroi\Core\Domain\Identity;

use function idn_to_ascii;
use const IDNA_CHECK_BIDI;
use const IDNA_CHECK_CONTEXTJ;
use const IDNA_DEFAULT;
use const IDNA_NONTRANSITIONAL_TO_ASCII;
use const IDNA_USE_STD3_RULES;
use const INTL_IDNA_VARIANT_UTS46;
use function mb_strtolower;
use SensitiveParameter;
use function strrpos;
use function substr;
use function trim;

/**
 * The form two spellings of one address share, which the blind index of an address holds and a filter of SCIM
 * compares by (decision 0065): trimmed, the local part read unquoted when it is quoted whole (RFC 5322 §3.2.4), in NFC
 * and in lower case (EmailAddress::foldedLocalPart()), which RFC 5321 §2.4 leaves to the receiving server, and the
 * domain folded by the IDNA of UTS #46, in lower case when the IDNA refuses it.
 */
final readonly class EmailAddressFold
{
    private const int IDNA = IDNA_DEFAULT | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII;

    public string $value;

    public function __construct(#[SensitiveParameter] string $address)
    {
        $address = trim($address);
        $at = strrpos($address, '@');
        $this->value = $at === false
            ? EmailAddress::foldedLocalPart($address)
            : EmailAddress::foldedLocalPart(substr($address, 0, $at)) . '@' . self::domain(substr($address, $at + 1));
    }

    private static function domain(string $domain): string
    {
        $domain = trim($domain);
        if ($domain === '') {
            return '';
        }

        $ascii = idn_to_ascii($domain, self::IDNA, INTL_IDNA_VARIANT_UTS46);

        // What the short ternary of the projection of symfony/key-management fell back on, so that no tag it wrote changes.
        return $ascii === false || $ascii === '' || $ascii === '0' ? mb_strtolower($domain) : $ascii;
    }
}
