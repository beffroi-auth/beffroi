# Changelog

All notable changes to this project are documented in this file, in reverse chronological order by release.

## 0.1.1 - TBD

### Added

- `beffroi/oidc`: `ClientMetadataReader::unknownIn()` names the members of a registration the provider does not
  understand, and `SentMembersInterface`, which `RegisteredMembers` and `AttestedMembers` implement, leaves them out.
- `beffroi/beffroi`: the log channel `registration`, which production writes to the standard error as it comes, in
  JSON, from the level `notice`.
- `beffroi/oidc`: `RedirectUri::provesItsRecipient()`, true of an HTTPS redirect URI only, and
  `ClientRegistration::identityIsAssuredAt()` and `identityIsAssuredAtEveryRedirectUri()`, which say whether the
  redirect URI of a request assures the identity of the client (RFC 8252 section 8.6).
  `SharedIdentity::isSharedThrough()` reads it for an authorization request.
- `beffroi/oidc`: a registration reads `introspection_signed_response_alg`, `introspection_encrypted_response_alg` and
  `introspection_encrypted_response_enc` (RFC 9701 section 6). The JWT introspection responses of that client are
  signed with its algorithm, or, when it names none, with RS256 if the tenant holds a key for it and otherwise with the
  first algorithm the tenant holds one for. A client that registered an encryption is answered a JWT signed then
  encrypted to one of its keys, a nested JWT, whatever its `Accept` header asks; a client that registered only an
  algorithm is answered a JWT when it asks for one (section 4). The doctor checks the algorithm a confidential client
  names for them.
- `beffroi/oidc`, `beffroi/beffroi`: a client registers a redirect URI and a post-logout redirect URI of a private-use
  scheme, which RFC 8252 section 7 has the provider offer a native application, such as
  `com.example.app:/oauth2redirect/example-provider`: a scheme other than `http` and `https` whose name holds a period,
  a single slash after it, no fragment, compared byte for byte and on no other port. The configuration and dynamic
  registration (`invalid_redirect_uri`) refuse a scheme without a period, an authority and a fragment, each naming its
  section. A public client sent back there is asked consent at every request (RFC 8252 section 8.6), a pairwise one
  names its `sector_identifier_uri`, and a request in `form_post` or `form_post.jwt` to it is refused with
  `invalid_request`. Every other URI of a client keeps its rules.
- `beffroi/oidc`: `PrivateUseUri`, and `RedirectionEndpointInterface`, which it and `ClientUri` implement, what a
  `RedirectUri` sends the browser to. `RedirectUri::formActionSource()` names what a `form-action` directive lets a form
  end at, the origin or the scheme of a private-use URI, and `RedirectUri::receivesAFormPost()` whether a form post
  response may be sent there.
- `beffroi/oidc`: a registration, and the replacement of one, read `application_type` and
  `token_endpoint_auth_signing_alg` (OIDC Registration section 2), and answer them when the client sent them.
  - A client that names no application type is a web application, held to the rules of every redirect URI. A native
    one is sent back to a URI of a private-use scheme (RFC 8252 section 7.1), or in plain HTTP to the loopback
    interface: a confidential native client to `localhost`, `127.0.0.1` or `[::1]`, a public one to the two IP
    literals alone (RFC 8252 section 8.3). Any other redirect URI of a native client, one in HTTPS included, is refused
    with `invalid_redirect_uri`.
  - The algorithm is one that `token_endpoint_auth_signing_alg_values_supported` announces, never `none`. A client
    that authenticates with an assertion registers one its method verifies, `HS256` for `client_secret_jwt` and an
    asymmetric one for `private_key_jwt`, and an inline `jwks` holds a key that verifies under it; an assertion signed
    with another algorithm is refused wherever the client authenticates, before its `jti` is spent. A client that
    authenticates otherwise keeps the algorithm, without effect until it registers a method that signs.
- `beffroi/oidc`: the namespace `Beffroi\Oidc\Domain\Client\ApplicationType`, with `ApplicationTypeInterface`,
  `WebApplication`, `NativeApplication` and `ApplicationTypes`; `RedirectUri::isOfAPrivateUseScheme()` and
  `RedirectUri::isLoopbackOrLocalhost()`, `ClientJwks::verifiesUnder()`, and `AssertionAlgorithmNames`, which
  `AnnouncedAlgorithms::assertionSigning()` reads.
  `ClientRegistration` takes `$applicationType` and `$assertionSigningAlgorithm` as optional arguments, after the
  format of the introspection responses.
- `beffroi/oidc`, `beffroi/beffroi`: a registration reads `default_max_age`, `default_acr_values` and
  `require_auth_time`, and answers them as registered (OpenID Connect Registration 1.0 section 2). An authorization
  request that carries no `max_age` is held to the `default_max_age` of its client, and one that names no `acr` value,
  by the parameter or by an `acr` claim request, takes its `default_acr_values`. A backchannel authentication request
  (CIBA Core section 7.1) and a device authorization request (RFC 8628 section 3.1), which carry no `max_age`, are
  approved only by a session no older than the default of their client: an older one is sent to the login, whose page
  says the person signs in again, before the approval goes through. Both take the `default_acr_values` of their client
  when they name no class, the device flow, which carries none, always, and ask a step-up for them on the page that
  approves, as a backchannel request asks one for its `acr_values`. `require_auth_time` needs nothing more: every ID
  token carries `auth_time`.
- `beffroi/oidc`: a registration reads `request_object_encryption_alg` and `request_object_encryption_enc` (OpenID
  Connect Registration 1.0 section 2), the `alg` among the key encryption algorithms and the `enc` among the content
  encryption ones the provider announces for request objects, an `enc` refused without its `alg` and an `alg` alone
  read as the encryption of the other documents is, and answers them as registered. A request object is still read
  whatever it is encrypted with, or unencrypted, as section 2 allows.
- `beffroi/oidc`: a registration reads `backchannel_authentication_request_signing_alg` and
  `backchannel_user_code_parameter` (CIBA Core 1.0 section 4), and answers them as registered. The algorithm is one
  the provider announces, never `none`, is registered with a backchannel token delivery mode, needs published keys,
  and must be one the client's `request_object_signing_alg` reads objects signed with, a backchannel authentication
  request being read as a request object under both; each refusal names the member. A backchannel authentication
  request of that client that is not signed, or is signed with another algorithm, is refused with `invalid_request`,
  whatever `require_signed_request_object` says (decision 0006), and a request refused for its algorithm leaves its
  `jti` unused (`ClientRegistration::$backchannelAuthenticationRequestSigning`, its last, optional argument, after
  `$defaultAcrValues`). A client that registers none is read as before. `backchannel_user_code_parameter` is a
  boolean without effect while the provider announces `backchannel_user_code_parameter_supported` false.
- `beffroi/oidc`, `beffroi/beffroi`: a registration reads `client_name`, `client_uri`, `logo_uri`, `policy_uri` and
  `tos_uri` once more for each language tag after a `#` (RFC 7591 section 2.2): `client_name#fr`. A tag is a
  well-formed one of RFC 5646 section 2.1, compared without case. A value is held to the rule of its member without a
  tag: plain text of at most a hundred characters for a name, which is never empty, and the hosts of the redirect
  URIs for a page the client registers itself. A member carries a hundred languages at most, counted before any is
  read. Once a deployment declares or an authority signs one variant of a member, tagged or not, the variants the
  client sent itself are ignored, whatever their tag, as requested values the provider replaces (RFC 7591 sections 2
  and 3.2.1): what an attestation says is what the client is (decision 0009). This goes beyond the precedence RFC 7591
  gives a statement over the same member name (sections 2 and 3.1.1), each tagged member being a name of its own. A
  registration leaves them out of what it keeps and answers, and the channel `registration` names them. A tag on any other member, or one that is not well
  formed, is a member the provider does not understand. Every page that shows a client to a person, and the texts of
  a backchannel request, show it in the language of the person, looked up as RFC 4647 section 3.4 says, then in the
  first tag of that language, since the provider serves languages without a region and a lookup never shortens a
  tag, then without a tag; the search of the consents of the account matches that name as well as the one without a
  tag.
  `ClientPresentation` carries each of its values per language (`LanguageTagged`, `LanguageTag`) and is read in a
  locale with `in()`; `ClientMetadataReader::overriddenIn()` names the variants a registration leaves out;
  `ConsentQuestion` takes that locale as its last, optional argument; the filter `client_name`
  of the templates names a client in the language of the page, and `trans_with_client` takes a `ClientPresentation`
  as well as a name. `PendingApproval` takes the names of the client
  in each language as its last, optional argument: an approval queued by 0.1.0 reads back naming the client without a
  tag, and one queued by 0.1.1 does not read back under 0.1.0, so a rollback drains the lane `async_notifications`
  first. A declared client takes no tagged member.
- `beffroi/beffroi`: a client declared in the configuration sets every member a registration reads, under the same
  name and of the same type: `application_type`, `token_endpoint_auth_signing_alg`, `default_max_age`,
  `default_acr_values`, `require_auth_time`, `request_object_encryption_alg`, `request_object_encryption_enc`,
  `introspection_signed_response_alg`, `introspection_encrypted_response_alg`, `introspection_encrypted_response_enc`,
  `backchannel_authentication_request_signing_alg` and `backchannel_user_code_parameter`. Each is read by the reader
  of a registration, so a value it refuses stops the start; an `introspection_signed_response_alg` the provider is
  wired with but the tenant holds no key for starts all the same, and `beffroi:doctor` reports it for a client that
  authenticates, the one that may introspect. `default_max_age` written as null is none, and below zero it stops the
  start. A name tagged with a language (`client_name#fr`) is no node.

### Changed

- `beffroi/beffroi`: the route of the metadata of the SAML service provider for one upstream identity provider is
  named `beffroi_protocol_saml_sp_metadata_for_identity_provider`, which an act of the journal can name in its
  64 characters. Its URL, `/saml/sp/metadata/{identityProvider}`, does not change.
- `beffroi/oidc`: `PushedRequestRefused::$presentedBy` names the client the request named only when the tenant holds it,
  and `$pushedBy` the client that pushed the reference only when the reference is one of the tenant's; each is `null`
  otherwise, where they carried the `client_id` as the request sent it and the client of another tenant. A refusal
  queued by 0.1.0 reads back naming neither. One queued by 0.1.1 does not read back under 0.1.0: a rollback drains the
  lane of events, `async_priority_low`, first. `PushedAuthorizationRequestResolver` takes the clients of the tenant as
  its last, optional argument, and names no client without them.
- `beffroi/oidc`: `RegistrationUnderThePolicy` takes a PSR-3 logger as its last, optional argument, which the
  application gives the channel `registration`.
- `beffroi/oidc`, `beffroi/beffroi`: a declared public client that registers a redirect URI other than HTTPS, the
  loopback interface, can no longer carry `requires_consent: false`: the start fails, with a message naming RFC 8252
  section 8.6.
- `beffroi/tui`: `register` registers `http://127.0.0.1/callback/<path>` and `http://[::1]/callback/<path>`, the path
  drawn for the registration so that no two profiles share a redirect URI (RFC 8252 §8.10), and no port. A profile
  keeps them under `redirect_uris`; one written by 0.1.0, which names a single `redirect_uri` with a port, is read as
  it is and needs no new registration. A profile registered by this client against a provider of 0.1.0 does not sign
  in there: that provider holds a confidential client to the port it registered, and the profile names none.
- `beffroi/oidc`: the discovery document announces under `introspection_signing_alg_values_supported` every algorithm
  the tenant holds a key for, where it announced the default one alone, and announces
  `introspection_encryption_alg_values_supported` and `introspection_encryption_enc_values_supported` (RFC 9701
  section 7).
- `beffroi/oidc`: an `id_token_encrypted_response_alg`, `userinfo_encrypted_response_alg`,
  `authorization_encrypted_response_alg`, `introspection_encrypted_response_alg` or `request_object_encryption_alg`
  registered without its `enc` takes A128CBC-HS256, the default OpenID Connect Registration section 2, JARM section 3
  and RFC 9701 section 6 name, when the provider is wired with it, and is refused otherwise, as it always was by the
  application, which does not wire it.
- `beffroi/oidc`: `IntrospectionHandler` takes an `IntrospectionResponseIssuer` as its last, optional argument, which
  the application wires. Without it, a response is signed as 0.1.0 signed it, and a client that registered how its
  responses are signed or encrypted, which no client of 0.1.0 could, is refused with a `LogicException` rather than
  answered less than it registered. `ClientRegistration` takes the format of the introspection responses as an
  optional argument after `$requiresDpopBoundTokens`.
- `beffroi/oidc`: `RedirectUri::$origin` and `RedirectUri::$host` are `null` for a private-use scheme, which has
  neither. `ServedResponseModesInterface` has `postsAForm()`, which an implementation answers for every mode it serves,
  and `RequestedResponseMode::of()` and `assertItIsTheOneDelivered()` take the redirect URI of the request as their last
  argument.
- `beffroi/oidc`: a public client that registers a redirect URI, or a post-logout redirect URI, in plain HTTP on a
  name such as `localhost` is refused with `invalid_redirect_uri` naming that member (RFC 7591 section 3.2.2), where
  it was refused with `invalid_client_metadata` and no member. The rule, RFC 8252 section 8.3, does not change.
- `beffroi/oidc`, `beffroi/beffroi`: a client registered under 0.1.1 with a member 0.1.0 does not read, such as
  `application_type` or `token_endpoint_auth_signing_alg`, is served as no client after a rollback to 0.1.0, whose
  reader refuses a stored member it does not know. A configuration that declares one of those members for a client
  does not boot under 0.1.0, whose tree refuses a key it does not know.
- `beffroi/oidc`: `ClientRegistration` takes `$defaultMaxAge` and `$defaultAcrValues` as optional arguments, after
  `$assertionSigningAlgorithm`.
  `DeviceApproval` takes an `ApprovalAuthenticationRequirement` as its last, optional argument, which the application
  wires; without it, a session of any age that proves anything approves, as under 0.1.0.
  `ApprovalAuthenticationRequirement` takes any `ApprovableRequestInterface`, which `BackchannelAuthenticationRecord`
  and `DeviceAuthorizationRecord` implement. `approve()` of `BackchannelApproval` and of `DeviceApproval` takes, as
  its last, optional argument, the moment the person was sent to sign in again for that approval: a proof given since
  then meets the default of the client, whatever it is.
- `beffroi/oidc`: `ClientRegistration` takes `$defaultMaxAge` and `$defaultAcrValues` as its last, optional arguments.
  `DeviceApproval` takes an `ApprovalAuthenticationRequirement` as its last, optional argument, which the application
  wires; without it, a session of any age that proves anything approves, as under 0.1.0.
  `ApprovalAuthenticationRequirement` takes any `ApprovableRequestInterface`, which `BackchannelAuthenticationRecord`
  and `DeviceAuthorizationRecord` implement. `approve()` of `BackchannelApproval` and of `DeviceApproval` takes, as
  its last, optional argument, the moment the person was sent to sign in again for that approval: a proof given since
  then meets the default of the client, whatever it is.
- `beffroi/oidc`: an authorization request that carries `acr_values` beside an `acr` claim request naming no value
  (`{"acr": null}`, `{"acr": {}}`, `{"acr": {"essential": true}}`) is read with those `acr_values`, voluntary, for every
  client: 0.1.0 read such a request as naming no class.
- `beffroi/beffroi`: `LoginTarget::sendToLogin()` takes the `LoginRequirement` the login page names as its last,
  optional argument, and keeps it with the page it waits for. `LoginTarget::sendToSignInAgain()` sends a person whose
  session is too old for an approval to the login and keeps the moment for that approval alone, which
  `askedToSignInAgainAt()` reads back and `forgetAskedToSignInAgain()` clears once that approval is answered.
- `beffroi/oidc`: `RequestObjectSigningInterface` declares `readsObjectsSignedWith()`, whether an object signed with
  a wired algorithm is read, which an implementation of another package adds.
- `beffroi/oidc`: `ClientConfigurationReader` and `ClientConfigurationReplacement` take a
  `RegistrationAccessTokenRenewal` as their last, optional argument, and answer no registration access token without
  it. `ClientRecord::$registrationAccessTokenDigest` is no longer read only: `renewRegistrationAccessToken()` replaces
  it. `RenewedRegistrationStoreInterface` extends `ClientStoreInterface` with the renewal, and `DoctrineClientRepository`
  and `InMemoryClientStore` implement it; the application aliases it to the store of `ClientStoreInterface`, so a
  deployment that replaces that store replaces it with one that renews. `ClientConfigurationAccess::grantedConfiguration()`
  answers the client with the digest of the token presented. `InMemoryClientStore` keeps a copy of each record it is
  handed and hands out copies, as a database keeps rows: a record changed and never saved changes nothing it stores.
- `beffroi/oidc`: `AuthorizedRegistration` takes the statement the mode read as its last, optional argument
  (`$statement`), and `RegistrationUnderThePolicy::read()` the statement the registration was read with as its last,
  optional argument. A mode of another package that answers none has no statement kept.
- `beffroi/core`, `beffroi/oidc`, `beffroi/beffroi`, `beffroi/tui`: the packages require `web-token/jwt-library`
  `^4.3.0` and call its API that is not deprecated; what they sign, encrypt, verify and decrypt does not change. The
  algorithms `Rs256`, `Ps256`, `Es256`, `EdDsa`, `RsaOaep256`, `EcdhEsA256Kw`, `Vapid`, `SamlSigning` and
  `SamlEncryption`, `MetadataBlobVerifier` and `PgpSigningKeys` take a `JWKFactoryInterface` as their last, optional
  argument, which the application wires. `EdDSA` stays the identifier the provider announces and its keys carry,
  though the library deprecates it for `Ed25519` (RFC 9864): a signature under it raises that deprecation.

### Deprecated

- `beffroi/oidc`: the `$signer` and `$algorithms` arguments of `IntrospectionHandler`, read only without an
  `IntrospectionResponseIssuer`. 0.2.0 removes them.
- `beffroi/oidc`: `Beffroi\Oidc\Domain\Event\MayConcernAClientInterface`, for
  `Beffroi\Core\Domain\Event\MayConcernAClientInterface`, which it extends and which the journal reads, so that an
  event of the core names its client too. The events of the module still implement the former, which 0.2.0 removes.

### Removed

- `beffroi/tui`: the `--port` option of `register`. Each sign-in listens on a port the system hands it.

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
- `beffroi/beffroi`: an act the worker writes keeps the reason and the method of its refusal (decision 0062). Read
  from a lane, `authentication.failed` and `client_authentication.failed` were written without either.
- `beffroi/core`, `beffroi/beffroi`: the act of a spent load budget, `load.budget_spent`, names the budget as its
  reason, the route it refused as its method and the client that authenticated, as the audit trail of decision 0014
  says; it was written with its name and its provenance alone. A route named past the 64 characters of a word of the
  journal names none.
- `beffroi/oidc`, `beffroi/beffroi`: a refused pushed authorization request, `pushed_request.refused`, is written with
  its reason, and names the client that presented the reference only when the tenant holds it (decision 0062). A
  reference of another tenant is refused as `unknown_request_uri`, so that the journal of one tenant says nothing of
  another.
- `beffroi/oidc`, `beffroi/beffroi`: a registration, and the replacement of one, ignore the client metadata the
  provider does not understand, as RFC 7591 section 2 asks, in the request as in a software statement: it is left out
  of what is kept and answered, where it was refused with `invalid_client_metadata`, and the channel `registration`
  names it, never its value. This includes a `client_id` or a `client_secret` sent to create a client. A client learns
  what was left out from the response, which does not return it. A declared client with an unknown key still stops the
  start, a member of the provider is still refused from a client (decision 0043), and a mode of registration of
  another package that puts its own source in front of the request still has what it carries read strictly.
- `beffroi/beffroi`: a registration or a replacement whose body is a JSON array is refused as a body that is no JSON
  object (RFC 7591 section 3.1), where it was read as an object whose members are named by numbers.
- `beffroi/oidc`: a client registered on a software statement is read back with what the statement signed in front
  of what it sent, as it was read at its registration: a `client_uri`, `logo_uri`, `policy_uri` or `tos_uri` an
  authority attests counts wherever it is (RFC 7591 sections 2.3 and 5), where it was read back as self-asserted and
  shown as absent off the hosts of the redirect URIs.
- `beffroi/oidc`: a request of a public client sent back to the loopback interface is processed as if no consent had
  been given, as RFC 8252 section 8.6 asks: the consent page is shown at each request, `prompt=none` is answered
  `consent_required`, and a `login_hint` or a third-party initiated login names nobody to that client. Any program of
  the machine could take its `client_id`, listen on a loopback port and receive a code without a page for a person
  who had consented once. The consent given on such a request is recorded as any other. A request on an HTTPS
  redirect URI, and any request of a confidential client, keep the consent in force.
- `beffroi/oidc`: the port of a redirect URI registered in plain HTTP on `127.0.0.1` or `[::1]` may differ from the
  registered one for a confidential client as for a public one, at the authorization endpoint and at the end-session
  endpoint (RFC 8252 §7.3): a confidential native client was held to the port it registered. The scheme, the host,
  the path and the query are compared byte for byte, a name is held to the exact URI, and the token endpoint compares
  the URI the code holds, port included (RFC 6749 §4.1.3).
- `beffroi/tui`: a sign-in no longer fails when another program listens on the port the profile registered. A profile
  written by 0.1.0 listens on its registered port while nothing else holds it, which a provider of 0.1.0 still
  answers, and on a port the system hands the sign-in otherwise, which a provider of 0.1.1 or later accepts. A profile
  written by 0.1.1 names no port and always listens on one the system hands it, on `127.0.0.1`, or on `[::1]` on a
  machine without the IPv4 loopback (RFC 8252 §7.3). The pushed request and the token request carry the address and
  the port listened on.
- `beffroi/oidc`: an authorization request whose `max_age` has 14 digits or more is held to it. The age of the session
  was added to its moment by `DateTimeImmutable::modify()`, which misreads such a number without an error: a
  `max_age` of 10^13 seconds asked a sign-in every time, and `prompt=none` answered `login_required`.
- `beffroi/oidc`, `beffroi/beffroi`: a read and a replacement of a client that registered itself answer a
  `registration_access_token`, as RFC 7592 section 3 requires; they answered none. It is drawn anew each time, the
  provider keeping only the digest of the one it answered, and the token presented is refused afterwards: a client
  carries the one it was last answered. Two reads, two replacements, or a read and a replacement, presenting the same
  token never both renew it: one does, and the other is answered the `401` of any invalid token and writes nothing. A
  deletion is not held to that: one that presents a token a concurrent read or replacement has just renewed still
  deletes the client. A client that does not receive the answer of a read or a replacement, a response lost on the
  way, a client that stops before reading it, or an HTTP client that retries the request, has lost its registration
  access token: its configuration endpoint refuses it from then on. `HEAD` on that endpoint is answered `405`, since it
  would renew the token and answer no body to carry it.
- `beffroi/oidc`: a `software_statement` is kept and answered only as the one the registration was read with (RFC 7591
  sections 3.1.1 and 3.2.1). A tenant whose mode reads no statement ignores the one a client sends, where it kept and
  answered it unverified, and the channel `registration` names it, never its value. A statement never attests a
  `software_statement` of its own: what is answered is the statement verified. A replacement keeps the statement the
  registration was read with, whatever the request carries in its place. A client registered under 0.1.0 keeps what
  0.1.0 stored until its next replacement: registered by a mode that reads no statement, it is still answered the
  statement it sent on a read, and loses it at that replacement; registered on a statement that a replacement under
  0.1.0 overwrote or dropped, it keeps what that replacement left; registered on a statement that itself carried a
  `software_statement`, it keeps the one carried, which 0.1.0 stored in place of the statement verified, when that
  value is a string. A carried value that is no string, such as a number, is still answered on a read, and is dropped
  at the next replacement, which the log mentions only when that replacement sends it back.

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
