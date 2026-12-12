# The attestation trust set

Two data files decide what `strict` posture enrolls. Both are read at boot, once,
from this directory and from the operator directory named by
`VENYA_FIDO2__ATTESTATION_TRUST_DIR`; the operator directory ADDS to this one and
never replaces it.

| file | what it is |
|---|---|
| `aaguids.txt` | one allowlisted AAGUID per line. Bare hex, hyphenated, or either case — all read as the same entry. `#` starts a comment. |
| `roots/*.pem` | pinned trust roots, one PEM certificate per file. The directory is created by whoever pins the first root. |

`open` posture — the shipped default — reads neither file. Only a deployment that
sets `VENYA_FIDO2__ATTESTATION_POSTURE=strict` opens them, and an unreadable file
stops the boot naming the file rather than enforcing less than was asked for.

## How a root gets in here

The FIDO Metadata Service is the vendor's own pointer for attestation roots, and it
is barred as a runtime dependency by the offline mandate: nothing in this package
dials it. A root enters the set the same way any pinned artifact does — downloaded
once by an operator, verified, checksummed, and committed:

1. Obtain the root PEM from a public, citable source (an operator-downloaded MDS3
   authenticator entry, or a root file the customer supplies), and record at intake
   the source URL or custody, the fetch date, and the `sha256` of the file as it
   landed. That record lives in the commit that adds the file.
2. Add the certificate to `roots/` and the AAGUIDs it vouches for to `aaguids.txt`.
3. Widen the set only on evidence. A vendor's marketing page is not evidence of an
   AAGUID; a recorded registration from this fleet's own store is.

## What ships today

# shortcut: the bundled set is empty, upgrade when the first root PEM and its AAGUIDs
are intaken by the rule above — until then a deployment that turns on `strict`
refuses every enrollment with the channel named, which is the ruled loud refusal and
not a silent pass.

An empty set is the honest starting state: the AAGUIDs this fleet can vouch for come
from its own measured registrations (the store has carried `aaguid`, `attestation_fmt`
and the verbatim object on every enrollment since leg 1), and no public per-model list
was found to cite — the vendor's CA page answers 404 at two addresses and its product
pages carry no AAGUID data. Seeding a list nobody verified would put an unvetted
trust decision into the product, which is the one thing the list exists to avoid.
