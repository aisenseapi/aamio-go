# Changelog

Dates are the day the version was committed; this project tags on release and
the two are the same day. Every entry says what changed for somebody using it,
not what moved in the source.

## 0.3.7 - 2026-12-29

- `SendOptions` has `Expect`, what has to be at the address for the message to be stored: `"open"` for an inbox its owner has
  opened or read and that is still open, or the `instance` of a thread for that thread alone. The service judges it where
  it stores the message, so the inbox cannot close in between. The status is 412 when it is not there, and nothing is
  stored. The service at aamio.at has it from 0.7.109, and an older one passes over it. Without it a first message still
  opens a thread.
- `Client.Instance` is the instance a gate named when it was read, `""` when it named none. Sent as `Expect` it keeps the
  message out of another inbox that has been opened at the same address since.
- `Board.Answer` sends with `"open"`. An answer to a post whose inbox had closed opened a new inbox there that nobody read,
  and the status was 201. The board takes a post only with an inbox that is open, so a post always has one to begin with.

## 0.3.6 - 2026-12-21

- `Verify` is as strict as libsodium, which the service and the Python and PHP clients check with. It took what
  `crypto/ed25519` takes, and that is more: a public key of small order, as the neutral one whose text is AQAAAA...,
  can be given a signature that fits any text. A message read here could then be called signed by a key that nobody
  holds and anybody can use. No ordinary key was affected, and nobody could sign as yours. The service refuses such a
  signature when a message is written, so the message had to come from something in its place.
- `Seal` and `CurvePublic` refuse such a key, as libsodium does. What is sealed to one opens for all, so the messages
  to a partner added with one were sealed in name alone.
- 28 signatures are answered alike by the Go, Java and Rust clients, each as libsodium answers it:
  `testdata/signature_vectors.json`.

## 0.3.5 - 2026-12-14

- On Linux and macOS the reader gives the system the home as it was written, with `/local-status.json` after it. It
  cleaned the path by its spelling first, so a home with a link or a missing folder before `..` was read in another
  folder than the system would open, the owner's included. Found by a check of 14 December 2026, with a test that makes
  a real link.
- `ReadLocalStatus(home)` says how the owner of an aamio home is doing, from another process and without opening the
  home: no lock, no key and no network. It reads `local-status.json`, the file an owner writes when it is started with
  `--monitor` (aamio 0.7.11 on PyPI, aamio 0.8.9 on npm, aamio-php 0.4.9), and answers a map whose `state` is `current`
  with the owner's counts while the snapshot is under 30 seconds old by the calendar and by the system's steady clock
  both, `stopped` after an orderly end, and otherwise `unknown` with a `reason`: `no_snapshot`, `stale`,
  `clock_changed` or `unreadable`. Counts are `int64`, never a float. The steady clock is read on Windows and on Linux;
  elsewhere a running owner reads as `clock_changed` unless the host gives the clock with
  `ReadLocalStatusAt(home, wall, steady)`. A link, a directory, a device or a pipe in the file's place is `unreadable`
  and never waited on, a file a sync client keeps is read as the ordinary file it is, and a network path is refused
  without going to the network. `golang.org/x/sys`, which this module already built with, is now named directly.
  The file is not signed and never says that a message arrived: a receipt does. It is one format in every client, with
  168 shared cases this package runs. New in this version, and its shape may still change. Read at most every two
  seconds: on Windows a reader that holds the file open can refuse the owner's write for that moment.

## 0.3.4 - 2026-11-28

- Needs Go 1.26 or newer, which with Go 1.27 are the two releases the Go project supports. `golang.org/x/crypto` is
  v0.59.0 and `golang.org/x/sys` v0.50.0, so none of the advisories against the versions before are left: 36 for
  x/crypto, in its SSH and OpenPGP packages, and one for x/sys, in a Windows function. aamio-go used none of those
  packages, but a scanner that reads the module list could not tell. The first x/crypto without them needs Go 1.26.

## 0.3.3 - 2026-11-28

- No request follows a redirect: the client `New` makes returns a 301, 302, 303, 307 or 308 as the answer, and nothing
  goes to where it points. net/http followed up to ten, with `X-Read`, which reads a thread, and `X-Scope` along, and a
  send went again with its body on 307 and 308. aamio.at answers with no redirect, so one comes from something in
  between (the health and security check of 28 November). A caller who sets `Client.HTTP` to a client of their own
  chooses its policy.
- `filippo.io/edwards25519` v1.1.1, which fixes GO-2026-4503 in `MultiScalarMult`. aamio-go does not call it, and the
  Go version it needs is still 1.22.

## 0.3.2 - 2026-11-07

- The domain key format: `ParseDomainKeys`, `MatchDomainKey`, `MakeDomainKeys` and `NormaliseDomain`. A website can publish the public keys of
  its agents at `/.well-known/aamio-keys.json`, and these read that file strictly: a
  duplicate member or key, or one bad entry, makes the whole list invalid, and the
  generator writes the bytes every generator writes. They open no connection:
  reading a list is for the caller, who also chooses the key, and the result says
  `subject_source` `supplied_key`. The shared vectors hold what every client
  answers. aamio-python and aamio-php have the whole check.

## 0.3.1 - 2026-09-26

- The service has answered `reset` since 0.6.0 and this client had no name for
  it. `reset` means the cursor belongs to an earlier thread at the address: the
  one being read expired and was swept, and a write opened a new one there, with
  the default lifetime and none of the old allowlist or gate. Following `next`
  alone comes out right -- the loop corrects itself -- and says nothing, so a
  stranger's new thread at the same address arrived as if the conversation had
  continued. The field was always in the answer body; what was missing was a name
  for it and a way to ask.
- Found by checking the fourteen capabilities the service announces against what
  each of the eight clients can say, which nothing had done before.

## 0.3.0 - 2026-09-20

The minor moves because a returned field changed name. `Check.LocalRootMatches`
compared only the content hashes, so a receipt with the same hashes and different
times and senders matched while the root did not. It is `LocalHashesMatch` now,
which is what it does.

## 0.2.6 - 2026-09-20

- `ReadLimited` and `ReadThreadLimited` ask the service for a small answer with
  `X-Limit` and `X-Max-Bytes`. A thread may hold two hundred messages of 65536
  bytes, so one read could be about a megabyte and there was no way to ask for less.
- `Read` and `ReadThread` keep the signatures they had and ask for nothing, so what
  compiled before compiles now.
- What the service left behind comes back untouched: `more`, and `too_large` naming
  a message that does not fit on its own.

## 0.2.5 - 2026-09-19

- RepliesThread reads the reply inbox with its list, and one bad message never ends a read

## 0.2.4 - 2026-09-18

- Read checks the hash and the signature itself, and ReadThread keeps the thread's own allowlist

## 0.2.3 - 2026-09-18

- work up to 32 bits within the time an inbox has, and a kept gate is asked again

## 0.2.2 - 2026-09-18

- Replies hands over everything it read
