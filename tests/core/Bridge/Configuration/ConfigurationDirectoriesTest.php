<?php

declare(strict_types=1);

namespace Beffroi\Core\Tests\Bridge\Configuration;

use Beffroi\Core\Bridge\Configuration\ConfigurationDirectories;
use Beffroi\Core\Domain\Identity\Directory;
use Beffroi\Core\Domain\Identity\EmailDomain;
use Beffroi\Core\Exception\InvalidArgumentException;
use Beffroi\Core\Tests\Fixture\Fixtures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Decision 0063: the directories a deployment declares for the tenant it declares.
 */
final class ConfigurationDirectoriesTest extends TestCase
{
    #[Test]
    public function aDirectoryIsDeclaredWithItsNameAndItsDomains(): void
    {
        // Given
        $directories = new ConfigurationDirectories('acme', [
            'Entra ID' => [
                'domains' => ['acme.example', 'ACME.test'],
            ],
        ]);

        // When
        $directory = $directories->named(Fixtures::tenant('acme'), 'Entra ID');

        // Then
        static::assertEquals(new Directory('Entra ID', [new EmailDomain('acme.example'), new EmailDomain('acme.test')]), $directory);
    }

    #[Test]
    public function theDirectoriesAreTheOnesOfTheTenantTheDeploymentDeclares(): void
    {
        // Given
        $directories = new ConfigurationDirectories('acme', [
            'Entra ID' => [
                'domains' => ['acme.example'],
            ],
            'Okta' => [
                'domains' => ['acme.test'],
            ],
        ]);

        // When
        $declared = $directories->of(Fixtures::tenant('acme'));

        // Then
        static::assertSame(['Entra ID', 'Okta'], [$declared[0]->name ?? null, $declared[1]->name ?? null]);
    }

    #[Test]
    public function aDirectoryTheDeploymentDoesNotDeclareDoesNotExist(): void
    {
        // Given
        $directories = new ConfigurationDirectories('acme', [
            'Entra ID' => [
                'domains' => ['acme.example'],
            ],
        ]);

        // When / Then
        static::assertNull($directories->named(Fixtures::tenant('acme'), 'Okta'));
    }

    #[Test]
    public function anotherTenantHasNoDirectory(): void
    {
        // Given
        $directories = new ConfigurationDirectories('acme', [
            'Entra ID' => [
                'domains' => ['acme.example'],
            ],
        ]);

        // When / Then
        static::assertSame([null, []], [$directories->named(Fixtures::tenant('globex'), 'Entra ID'), $directories->of(Fixtures::tenant('globex'))]);
    }

    /**
     * Decision 0066
     *
     * @param array<array-key, mixed> $definitions
     */
    #[Test]
    #[DataProvider('provideDeclarationsThatDoNotHoldTogether')]
    public function aDeclarationThatDoesNotHoldTogetherRefusesTheConstruction(array $definitions, string $message): void
    {
        // Then
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains($message);

        // When
        new ConfigurationDirectories('acme', $definitions);
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>, string}>
     */
    public static function provideDeclarationsThatDoNotHoldTogether(): iterable
    {
        yield 'a directory without a name, in a list' => [
            [
                [
                    'domains' => ['acme.example'],
                ],
            ],
            'A directory of the tenant "acme" is declared under its name, the key of its entry, and not under the position 0 of a list.',
        ];
        yield 'a blank name' => [
            [
                ' ' => [
                    'domains' => ['acme.example'],
                ],
            ],
            'A directory of the tenant "acme" is declared under a name that is refused: A directory is named by the name the deployment declares it under',
        ];
        yield 'a name that reorders the page it is shown on' => [
            [
                "Entra\u{202E}DI" => [
                    'domains' => ['acme.example'],
                ],
            ],
            'A directory of the tenant "acme" is declared under a name that is refused: A directory is named by the name the deployment declares it under',
        ];
        yield 'a domain of one label' => [
            [
                'Entra ID' => [
                    'domains' => ['localhost'],
                ],
            ],
            'The directory "Entra ID" declares a domain that is refused: "localhost" is no e-mail domain: a name of the DNS of two labels at least, of letters, digits and hyphens, a name outside ASCII written as its A-label.',
        ];
        yield 'a domain outside ASCII written as its U-label' => [
            [
                'Entra ID' => [
                    'domains' => ['bücher.example'],
                ],
            ],
            'The directory "Entra ID" declares a domain that is refused: "bücher.example" is no e-mail domain: a name of the DNS of two labels at least, of letters, digits and hyphens, a name outside ASCII written as its A-label.',
        ];
        yield 'a domain that is not a string' => [
            [
                'Entra ID' => [
                    'domains' => [12],
                ],
            ],
            'The directory "Entra ID" declares each of its domains as a name of the DNS, written as a string.',
        ];
    }
}
