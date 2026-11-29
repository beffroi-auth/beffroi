# Changelog

All notable changes to this project are documented in this file, in reverse chronological order by release.

## 0.2.0 - TBD

### Added

- `beffroi/core`: a directory is the source of the persons it creates (decision 0063). `Directory` is declared with its
  name, held to the rule of `ADirectory`, and its domains, and `DirectoriesInterface` names the declared ones;
  `DirectoryProvisioning::create()` creates a person who names the directory as source, the act naming it as author,
  the address verified only inside its domains, the phone number never, the `sub` drawn opaque, and a username or an
  address another person holds refused (`DirectoryProvisioningRefusedException`). What writes an address waits for any
  other write of that address (`ExclusiveAddressesInterface`, `HeldAddresses`): the creation by a directory, a local
  creation, the description of an address by an administrator, and the first and later sign-ins through an upstream
  provider (`JustInTimeProvisioning`). The domains a provider or a directory answers for are one value
  (`EmailDomains`).
- `beffroi/beffroi`: `BEFFROI_DIRECTORIES` declares the directory of the tenant, `beffroi.directories`, one at most,
  keyed by its name, with the domains it answers for, as `{"Entra ID":{"domains":["acme.example"]}}`; a second
  directory, a name no author can hold or a domain that is no name of the DNS is refused when the service is built.
  The name is the identity of the directory: it never changes. The page of the account says, beside each field the
  source of the person holds, the directory or the identity provider that holds it.
- `beffroi/core`: a change of the address or of the phone number of a person, its value or its verification taken
  away, is told to every channel that reaches her and to the one it replaced while she held it verified, whoever wrote
  it (decision 0049). `SelfDescription`, `PersonDescription`, `UserProvisioner::setProfile()` and
  `JustInTimeProvisioning` take a `ChannelSnapshot` before the write and hand it to `ChannelChangeNotice` once written,
  which tells a `CredentialChange` of the act `channel.changed` naming the claim to the channels of the person
  (`CredentialChangeNotifierInterface`) and, carrying the `ReplacedChannel`, to the channel it replaced
  (`ReplacedChannelNotifierInterface::tellTheReplaced()`); the four take `ChannelChangeNotice` in their constructor.
  `ChannelChangeWindowInterface` counts the changes of a channel in windows, for the channels of the person and for each
  value replaced apart: the first told at once, the second of its window at the end of the window, the others with it;
  a window that cannot be counted tells at once. `CredentialChangeNotifierInterface::tell()` takes the moment a change
  is told at (`?DateTimeImmutable $at`), which an implementation declares too. The number a person says again keeps its
  verification (`PhoneNumber`).
- `beffroi/beffroi`: `RateLimitedChannelChangeWindow`, two changes of a channel an hour by person, and by value
  replaced under a HMAC of `kernel.secret`, built from its constants and reached by no configuration; the channels of a
  replaced address and number (`ReplacedChannelInterface`, `MailToTheReplacedAddressChannel`,
  `SmsToTheReplacedNumberChannel`), through `MailSender::sendToTheReplaced()` and `SmsSender::sendToTheReplaced()`, the
  mail encrypted to what the person gave for that address; the notice waits on the lane until the moment the window
  gives (`DelayStamp`), in the 31 catalogues (`credential_change.channel.changed`).
- `beffroi/core`: `SealedMessageBody::tenantOf()` reads the tenant a sealed message names, without opening it.
- `beffroi/core`: a person and a group count a version (`User::$version`, `Group::$version`), at 1 when created and
  raised once by each change, a call that changes nothing raising nothing, for the `meta.version` and the `ETag` of
  SCIM (RFC 7644 §3.14); a group dates its last change (`Group::$updatedAt`, RFC 7643 §3.1). A change of membership
  raises the group and the person: `MembershipWrites`, which `LocalMemberships` and `UpstreamMemberships` write
  through, raises the side it writes in its unit and hands the other to `VersionRaisesInterface`.
- `beffroi/beffroi`: a version rises in its row from what the row holds (`VersionRaisedInTheRow`), never lost nor
  rewound by two writers. The raises of the other side of a membership go to `version_raises`, a transport that is
  always a queue of the database, in thirty-one attempts over twenty-five hours, and `beffroi:doctor` names those
  that wait in the failure transport.

### Changed

- `beffroi/core`: `UserSource` names what created the person by a `CreatorInterface`, `CreatedByAnUpstreamProvider` or
  `CreatedByADirectory`, in place of `$provider`; the document of an upstream source is unchanged, and is read back by
  `StoredUserSource` from the kinds of creator the wiring holds (`CreatorKindInterface`) in place of
  `UserSource::fromDocument()`. A local part quoted whole is read unquoted when two addresses are compared
  (`EmailAddress::foldedLocalPart()`, RFC 5322 §3.2.4), in the core and in the blind index of an address, and one
  quoted in part, such as `"alice".x`, is no address said (RFC 5322 §3.4.1). `EmailAddress::asWritten()` reads a stored
  address as it was written, one quoted in part included, which is folded as written (`isQuotedInPart()`), and its
  refusal quotes no value: the type of the column and the stored keys of a person and of the mail read through it.
  `BlindIndexedColumns::DERIVATION` is 2, so that a deployment of an earlier build of 0.2 derives the tags of its
  persons again at start. A confirmation is offered
  for an address whose verification the source does not hold (`UserSource::holdsTheVerificationOf()`), which a
  directory never does.
- `beffroi/core`, **a change of behaviour**: an address a person of a directory or of an upstream provider holds is
  held by nobody else (decision 0063), and only two local persons share one. `PersonCreation::create()` and
  `EmailMember` refuse it (`AddressAlreadyHeldException`): an administrator or the console no longer creates a local
  person with the address of a person an upstream provider created, nor gives it to one.
- `beffroi/beffroi`: `beffroi:user:reindex` names, by their identifier, the persons whose address quotes a part of its
  local part, written before such an address was refused, ends with the status 3 and records how many they are
  (`quoted_in_part` of `beffroi_blind_index_derivation`, a migration); the doctor check « Addresses: quoted whole or
  not at all » is red while any is left, until an administrator writes another address for each.
- `beffroi/beffroi`: the administration API answers `409 conflict` to an address a person of a directory or of an
  upstream provider holds, and writes the source of a person as an object, `{"kind": "directory", "name": "Entra ID"}`,
  `"provider"` for an upstream provider and `"local"` with no name, where it wrote a string: the TUI 0.2.0 or later
  reads it, and an older TUI refuses the account of a person, as the TUI 0.2.0 refuses it from a server of 0.1, whose
  `source` is the string. `beffroi:user:show` says the source with its kind,
  `upstream provider "…"` or `directory "…"`, in place of the bare name.
- `beffroi/core`: every act of the journal and every change of a claim names its author, of one of seven kinds
  (decision 0066): the person, an administrator of the tenant by the subject of their account, a client by its
  identifier, a directory or an upstream provider by the name the deployment declares it under, an unauthenticated
  caller, or the host. `DomainEventInterface` extends `NamesItsAuthorInterface`, whose `author()` returns an
  `AuthorInterface`; `JournalEntry::$author` and `ClaimChange::$author` hold one in place of a `Subject`, `null` only for
  an act written before acts named their author. `PersonCreation::create()`, `PersonDescription::describe()`,
  `PersonDisabling::disable()` and `PersonEnabling::enable()` take the author in place of their `…ByAnAdministrator()`
  twin, and `SessionTerminator::end()`, `CredentialRevocation::revoke()`, `ConsentRevocation::revoke()`,
  `RegisteredClientRemoval::remove()` and `OtherSessionsTermination::endEvery()` take the author their callers name.
  `JournalQuestion` and `ClaimChangeQuestion` narrow by the name of a kind (`$by`) in place of a boolean, and the wired
  kinds are listed by `KindsOfAuthorInterface`. `SessionEnd` says how a session ended: a console ending one ends it as
  an act of administration, as every disabling does, and another person signing in from the same browser ends it by
  the rule of the host (`Security`).
- `beffroi/beffroi`: the person reads who did each act and each change: an administrator and the host by their role,
  without the user of the shell or the name of the host a command records, a directory and an upstream provider by
  their name, the others by where the act came from, and the page of the acts and the page of the history narrow by the
  kind of the author. The archive of a person and the journal of the administration API name the author by an object,
  `{"kind": "administrator"}` in the archive, the whole document in the API and in `beffroi:user:journal --format=json`,
  where both gave a string: the TUI 0.2.0 or later reads it, and an older TUI refuses the journal of a person.
- `beffroi/core`, `beffroi/oidc`: an act always names its author (decision 0066). An upstream provider is named by up
  to 1024 characters, the longest entity ID (SAML Metadata §2.2.1), and `UpstreamProvider` carries its author
  (`UpstreamProvider::$author`), refusing a name the author does not hold. A client registration, declared or
  registered, refuses an identifier longer than the 255 characters an act names its client by, by the rule of its
  author (`AClient::holds()`).
- `beffroi/beffroi`: the page of the acts of a person leaves out the user agent of a request without an address, the
  console's or the schedule's, which names the command and the shell of the operator, and the archive leaves out its
  user agent and its device (`null`): an act written before acts named their author says nothing of the operator
  either. Once a kind of author is chosen, the page tells a person whose journal holds acts naming no author that they
  are listed only under "All".
- `beffroi/beffroi`, **upgrading**: stop the processes that dispatch messages, the planes of the provider, of the
  protocol and of the administration, then let the worker drain the four lanes, `async_priority_high`,
  `async_priority_medium`, `async_priority_low` and `async_notifications`, the logout tokens whose issue it retries
  later included, and empty the failure transport (`messenger:failed:retry` or `messenger:failed:remove`); then deploy.
  A body the version before queued is read back nonetheless, naming the administrator it named, and one no class of
  this release can build goes to the failure transport instead of stopping the worker. The migration widens two
  columns and rewrites no row, the journal and the history being chains whose head the provider signed; it refuses a
  database where one of them names an administrator by a subject that begins with `{`, and says how to rewrite those
  rows. **The upgrade goes one way** once an act is written: the image of the version before reads the author of every
  act written since as the subject of an administrator, and only a backup of the database taken before the migration
  goes back.
- `beffroi/core`: a username is prepared, enforced and compared by the UsernameCaseMapped profile of PRECIS (RFC 8265
  §3.3), which RFC 7644 §5 requires of a `userName`: `Alice`, `ALICE` and `alice`, a name in fullwidth letters and an
  `é` written with a combining accent are each one person. Letters and digits of every script and printable ASCII
  pass; a space, a symbol or a punctuation mark outside ASCII, an emoji, a code point with a compatibility equivalent
  and a username written right to left that breaks the Bidi Rule (RFC 5893 §2) are refused, by `UsernameRefusedException`,
  at the console, at the administration API (`400 invalid_request`) and at the first sign-in through an upstream
  provider alike, a later sign-in under such an address keeping the username of the person. The username is kept as
  it was written. The local part of an address is brought to Normalization Form C (RFC 6532 §3.1) before it is
  lowercased.
- `beffroi/beffroi`: the blind index of a username is its enforced form, and a lookup tries the username as written
  first, so that a person written by 0.1 is found under their username as written until the tags are derived again.
  The image derives them at its first start, after the migrations (`beffroi:user:reindex --when-due`), and again
  whenever what a tag derives changes, the version of Unicode of its intl included; a deployment that does not run the
  entrypoint of the image runs `bin/console beffroi:user:reindex` once after the upgrade. Until then no person is
  created or renamed: the console says why, the administration API answers `503 temporarily_unavailable`, and a first
  sign-in through an upstream provider is refused. The command names each person whose username the profile refuses,
  who signs in under it as written until an administrator renames them and at the latest until 1.0.0 (beffroi#1464),
  and the persons whose usernames it compares as one, whom no lookup finds and whose shared username nobody takes until
  they are renamed; it then exits with the status 3.
  `beffroi:user:rename` renames a person, an act of the host with its line of history, and every console command that
  names a person takes their identifier as well as their username. `beffroi:doctor` says what the last reindex left.
- `beffroi/core`: `Group::rename()` takes the instant of the change; `UserProvisioner::create()` and `User::create()`
  take the instant, the profile and an unverified phone number, so that a person is created whole at one instant;
  `LocalMemberships` and `UpstreamMemberships` take a `MembershipWrites` in place of a `GroupMembershipRepositoryInterface`.
- `beffroi/beffroi`, **upgrading**: the worker consumes `version_raises` beside the lanes (`compose.yaml`,
  `compose.prod.yaml`); a deployment that names the transports of its worker adds it. The migration adds the versions
  at 1 and the last change of a group at its creation, waits five seconds at most for each lock, and gives a group a
  process of the version before writes its creation for its last change.
- `beffroi/core`: a password is prepared and enforced by the OpaqueString profile of PRECIS (RFC 8265 §4.2), which RFC
  7644 §5 requires of a `password`, before it is hashed and before it is verified, at the console, on the page of the
  account, through a password ticket and at the sign-in: a no-break space or an ideographic space is a space, and a
  letter written with a combining accent is the composed one; case and width are kept. A password holding a control
  character, an ignorable code point (the variation selector U+FE0F that follows many emoji, the zero width joiner
  inside an emoji made of several), a code point Unicode does not assign or one of private use is refused, with
  `password.error.disallowed_character`. The breach lookup receives the enforced form.
- `beffroi/core`, **who is locked out**: a person whose password holds what the profile refuses no longer signs in with
  it, and cannot ask for a password ticket herself. Each refused sign-in is an act `authentication.failed` of her
  journal with the reason `disallowed_character` (`bin/console beffroi:user:journal <username>`, `GET
  /users/{id}/journal` of the administration API); an administrator gives her a password ticket
  (`bin/console beffroi:user:password-ticket <username>`, `POST /users/{id}/password-ticket`).
- `beffroi/beffroi`: a migration adds `beffroi_password_credential.hashed_as_typed`, true for every hash written before
  the profile. While a tenant holds one, every sign-in of the tenant verifies the enforced form and the bytes as typed
  when they differ, whatever the account, and the sign-in of such a person replaces her hash by one of the enforced
  form, ASCII included; once none is left, one form is verified. Meanwhile the time of a refused sign-in says only that
  the tenant still holds such a hash.
- `beffroi/core`: what a password may hold is derived from the Unicode version of the intl extension the process runs
  (RFC 8264 §13.4). A password set under a newer version can be refused by a process under an older one, during a
  rolling deployment, after a rollback, or at the console of a host whose PHP is not the image's: every process of a
  deployment runs the same image. `beffroi:doctor` says so of a process whose Unicode is not the one the tenant was last
  indexed under, the version `beffroi:user:reindex` records.
- `beffroi/beffroi`, **upgrading**: no process of 0.1 serves beside this release, which the upgrading note on the
  author of an act asks by stopping the planes before deploying: a process of 0.1 that writes a person once the image
  has derived the blind indexes again writes the tag of the username as written, which that spelling alone finds. The
  first start of this release derives every tag before the server answers its first request or its healthcheck
  (`beffroi:user:reindex --when-due`), in a time that grows with the persons of the tenant; the healthcheck of the image
  allows a start of 60 seconds (`HEALTHCHECK --start-period=60s`), and an orchestrator that replaces an unhealthy
  container, Swarm for one, is given a longer start period for the first start of a large tenant.

### Deprecated

- Nothing.

### Removed

- Nothing.

### Fixed

- `beffroi/beffroi`: the stamps of a queued message that are not routing are sealed with it, to the message key of its
  tenant, instead of travelling in clear beside the sealed body. The error details Messenger adds when a handler fails,
  whose message can name a person, no longer reach a lane or the failure transport in clear. Four stamps stay in clear,
  each read before a body opens or when it never does: the tenant, the count of retries, the bus, and the transport a
  failure came from. Every other stamp, named or not, of Messenger or of the provider, is sealed into the header
  `X-Message-Sealed-Stamps`, bound to the body it was written with: a seal copied from another message, or from an
  earlier write of a message whose body was sealed again, does not open with it. A stamp header that does not read
  back, in clear or sealed, fails its message at every write, as a header in clear did. A stamp a message written
  before this version carries in clear still reads back, and is sealed the next time the message is written. The
  message key the sealed stamps of a failed message are sealed to is kept from retirement as the key of its body is.
- `beffroi/beffroi`, **upgrading**: the rows the failure transport already holds, and every backup of the database
  taken before this version, keep the error details they were written with in clear; draining the lanes does not
  rewrite them. A row is written again, sealed, when `messenger:failed:retry` replays it and it fails;
  `messenger:failed:remove` removes it.

## 0.1.1 - TBD

### Added

- Nothing.

### Changed

- Nothing.

### Deprecated

- Nothing.

### Removed

- Nothing.

### Fixed

- `beffroi/beffroi`: an asynchronous message retried after a handler failure reads back, and is no longer sent to the
  failure transport as unrecoverable at its first retry. The moment the retry listener of Messenger stamps on it, a
  `DatePoint` of the clock of the component, is now read back from the headers of the transport with the stamp.
- `beffroi/beffroi`: a message the scheduler sends to an asynchronous transport is read back with its
  `ScheduledStamp`: every scheduled task went to the failure transport.
- `beffroi/beffroi`: a stamp header of a queued message that PHP cannot read back into its stamp, such as a string in
  a property typed `int`, is a stamp that does not read back like any other: the message keeps its other stamps and
  goes through the retry strategy of its transport, instead of going to the failure transport at once without them.
  A header of the `RedeliveryStamp`, which counts the retries, that does not read back sends the message to the
  failure transport at once, with its other stamps: retried without its count, it would be retried forever.

## 0.1.0 - 2026-11-26

The first release. `beffroi/core`, and every package that requires it, requires `symfony/key-management` 8.2, published
only as pre-releases until Symfony 8.2.0 is out: until then, a project that requires them sets
`"minimum-stability": "beta"` and `"prefer-stable": true` in its `composer.json`.

### Added

- `beffroi/beffroi`, the provider: an OAuth 2.0 authorization server, an OpenID Provider and a SAML 2.0 identity
  provider in one Symfony application on FrankenPHP, configured through its environment. Each release publishes it as
  the image `ghcr.io/beffroi-auth/beffroi`, for linux/amd64 and linux/arm64. Its server runs 4 threads of the provider
  and 2 of the administration API whatever the cores of the host, each holding one connection to the database, and
  `FRANKENPHP_WORKER_NUM` and `FRANKENPHP_ADMINISTRATION_WORKER_NUM` set them.
- `beffroi/core`, the identity model the provider owns: tenants, people with a stable `sub`, credentials, linked
  identities, groups, authentication sessions and keys.
- Passwords under typed hashes, passkeys, TOTP and backup codes, each a credential of its own; `amr` and `acr` on the
  ID token, and a step-up when a client asks for `acr_values`.
- `beffroi/oidc`, OAuth 2.0 and OpenID Connect: the authorization code grant with PKCE `S256`, refresh tokens,
  `client_credentials`, the device authorization grant (RFC 8628), CIBA in poll and ping modes, token exchange
  (RFC 8693) and the JWT bearer grant (RFC 7523); `at+jwt` access tokens (RFC 9068), UserInfo, introspection,
  revocation, discovery and the JWK Set.
- Pushed authorization requests (RFC 9126), request objects by value and by reference (RFC 9101), signed authorization
  responses (JARM), `form_post`, resource indicators (RFC 8707) and rich authorization requests (RFC 9396).
- Client authentication by `private_key_jwt` and `client_secret_jwt`, and tokens bound to a key by DPoP (RFC 9449).
  Mutual TLS client authentication and certificate-bound tokens (RFC 8705) are announced and served only when
  `BEFFROI_MTLS_ORIGIN` names the host that asks for the certificate, and `tls_client_auth` only when
  `BEFFROI_MTLS_CERTIFICATE_AUTHORITIES` names the authorities whose certificates it accepts, which the provider
  validates the certificate against when it is presented.
- RP-Initiated, Back-Channel and Front-Channel Logout.
- Dynamic client registration (RFC 7591, RFC 7592), controlled by initial access tokens; pairwise subjects and a login
  the provider begins at the client.
- Signing keys sealed through `symfony/key-management`, by Vault Transit, AWS KMS or a key file, and rotated without an
  outage.
- Personal data encrypted at rest under data keys of the tenant, with blind indexes for the lookups.
- `beffroi/saml`, SAML 2.0: the identity provider of a tenant, and its service provider toward an upstream identity
  provider, on `beffroi/saml2-bindings` (HTTP-Redirect and HTTP-POST), `beffroi/saml2-model` (messages, assertions and
  metadata) and `beffroi/xml-security` (a safe DOM, XML Signature and XML Encryption).
- The pages of a tenant and the account of a person, in 31 languages of Europe, every member state of the European
  Union in its national language: their sessions, the applications that hold something of them, the information they
  may change, the history of their record, and an archive of everything the provider holds about them.
- The administration API of an instance, served apart from its endpoints and its pages, and `beffroi/tui`, its terminal
  client. Each release carries the client as `beffroi-tui.phar` and as executables for Linux x86_64, Linux arm64 and
  macOS on Apple silicon, with `SHA256SUMS` and its signature.
- Every secret the image reads, the secret of the kernel, the database and the role that owns its tables, the key
  management service, the lanes, mail, SMS and the licence of the address databases, may be given as a file, its path
  in the variable of the same name ending in `_FILE`, where Swarm and Compose mount a secret; naming both is refused.
  gpg, the one program the provider starts, gets none of its environment.

### Changed

- Nothing.

### Deprecated

- Nothing.

### Removed

- Nothing.

### Fixed

- Nothing.
