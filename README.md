# rule2sor

Convert [OpenSCHC](https://github.com/ltn22/openschc) JSON rule files into
`.sor3` files (the Set of Rules serialized in CORECONF/CBOR, following the
ietf-schc@2026-12-09 YANG data model).

The extension gives the format of the file:

| Extension | Data model | Compression entries | Fragmentation parameters |
|-----------|------------|---------------------|--------------------------|
| `.sor`  | ietf-schc@2026-05-07 | `entry` | leaves of the rule |
| `.sor2` | ietf-schc@2026-11-14, 2026-11-16 | `entry-universal` | `fragmentation` container |
| `.sor3` | ietf-schc@2026-12-09 | `entry-universal` | leaves of the rule, as in RFC 9363 |

## Usage with uvx

    uvx --from git+https://github.com/ltn22/rule2sor rule2sor <rule-file.json>

Or after installation (`pip install git+https://github.com/ltn22/rule2sor`):

    rule2sor <rule-file.json> [-s <sid-file>]... [-o <output.sor3>] [-q]

By default the output file has the same name as the input with the `.sor3`
extension, and the SID file is the bundled `ietf-schc@2026-12-09.sid`. With
`-s ietf-schc@2026-11-16.sid` a `.sor2` file is generated.
`-s` can be repeated to load several SID files (the bundled one is then not
loaded unless given explicitly).
The rules are displayed as tables; `--full` also prints the CORECONF (CBOR hex and
diagnostic notation) and the RESTCONF JSON, and with `-q` only the final message is printed.

If you pass a `.sor3` (or `.sor2`, `.sor`) file instead of a JSON file, `rule2sor` displays its rules
as the same compact ASCII tables as when the rules are read from a JSON file
(RuleID, action with its arguments, one line per field, fragmentation parameters).
With `--full` the CORECONF (CBOR hex and diagnostic notation) and the decoded RESTCONF
JSON are printed after the tables, with `-q` only the detected data model is printed:

    rule2sor <file.sor3> [-s <sid-file>] [--full] [-q]

The file only stores the fragmentation parameters needed by the rules (mode,
direction, sizes, RCS algorithm): the tile size, the ACK behavior, the maximum
number of retries and the timeout are displayed as absent (`-`) when they are not
in the file.

The data model of the file is detected: the file is checked against each bundled
SID file (`ietf-schc@2026-05-07.sid`, `ietf-schc@2026-11-14.sid`, `ietf-schc@2026-11-16.sid`,
`ietf-schc@2026-12-09.sid`), and the model is
the one for which every key is a child of its parent node and every value matches
the type of its leaf (the newest one when several match, e.g. a file without
fragmentation rules is the same in 2026-11-16 and 2026-12-09). The file is
displayed with the SID file of this model.

Old `.sor` and `.sor2` files can be converted to the ietf-schc@2026-12-09
model. `rule2sor` asks before converting, or converts directly with `-c` (`-o`
gives the output file, by default the same name with the `.sor3` extension):

    rule2sor meteo.sor -c
    # -> meteo.sor3

The conversion renames `entry` to `entry-universal`, moves the fragmentation
parameters out of the `fragmentation` container, and replaces the removed identities
(`fid-icmpv6-payload` by `fid-payload`, `fid-coap-option-oscore-flags-flags` by
`fid-coap-option-oscore-flags-flagbits`). The nodes without equivalent in the new
model (`bitmap-format`, `last-bitmap-compression`) are dropped with a warning.

Example:

    rule2sor atmos41.json
    # -> atmos41.sor3

    rule2sor atmos41.sor3
    # displays the content of atmos41.sor3

## What it does

This is an extraction of the minimal code from OpenSCHC:

- `gen_rulemanager.py` — trimmed `RuleManager` keeping:
  - `Add()`: loads a JSON rule file, checks rule integrity (RuleID overlaps,
    valid FID/MO/CDA, one of compression/fragmentation/no-compression per
    rule, FP consistent with the order of repeated fields) and fills in
    missing defaults (FL, FP, DI);
  - `Print()`: displays the rules as ASCII tables;
  - `add_sid_file()` / `to_coreconf()`: serializes the Set of Rules in
    CORECONF/CBOR using the SID values.
- `gen_parameters.py` — constants, `YANG_ID` mapping (simplified to a direct
  name-to-YANG-identifier mapping) and `adapt_value()`.
- `ietf-schc@2026-12-09.sid` — default SID file (fragmentation parameters back in the rule,
  same SIDs as 2026-11-16 without the `fragmentation` container).

## JSON rule format

See the long docstring at the top of `rule2sor/gen_rulemanager.py`, which
documents the OpenSCHC JSON rule data model (compression and fragmentation).

FID, FL, DI, MO and CDA can be written with the names of the YANG identities
without their prefix (`ipv6-version`, `length-bytes(16)`, `down`, `equal`,
`compute`...), looked up in the SID files, or with the old OpenSCHC names
(`IPV6.VER`, `length-byte(16)`, `DW`, `compute-length`...). Universal options
are written `coap.option(11)` or `UO(coap, 11)`. See `meteo.json` for an example.

A rule is described with one of the keys `Compression`, `Management`, `Fragmentation` or
`NoCompression`. `Management` has the same list of Field Descriptions as `Compression`, for
the rules of the management stack (ietf-schc-mgmt): the rule is written with the nature
`nature-management` instead of `nature-compression` in the `.sor3` file, and the tables show
`Nature: management`. `Action` can be given on the rules which have a list of Field
Descriptions.

    {"RuleIDValue": 0, "RuleIDLength": 5, "Management": [ {"FID": "ipv6-version", ...}, ... ]}

After the `SoR` list, the `ccm2m-mgmt:template` entry gives the templates of groups of rules, defined by
the module `ietf-schc-ccm2m-mgmt` which augments `ietf-schc` (`/schc/template`): the RuleIDs
`[RuleID value, RuleID length]` of the rules to duplicate when a group of rules is created
(RPC `create-rule-group`). The rules must be in the `SoR`. A list is the template 0, a dictionary
gives several templates by their identifier (`{"0": [[240, 8]], "1": [[241, 8]]}`). The SID file of
the module (`ietf-schc-ccm2m-mgmt@*.sid`) is bundled and loaded with the default SID file.

    {"DeviceID": "stm32-mgmt", "SoR": [ ... ], "ccm2m-mgmt:template": [[240, 8], [241, 8], [242, 8]]}

The tables show `Template 0: 240/8, 241/8, 242/8` after the rules, and `Template 0 (ccm2m-mgmt)` at the
right of the title of each rule of a template.

The `context` entry gives the parameters of the whole context, the container `/ietf-schc:context` of
`ietf-schc`: `"context": {"guard": 300}` is the guard period in seconds, the time during which the
RuleID of a deleted rule cannot be used again. It is stored as `guard-period/ticks-numbers`, a whole
number of ticks of 1.048576 s (the default `ticks-duration` of 20), rounded up: 300 s is 287 ticks, which
is 300.9 s. The rules are displayed with the guard period in a window `Context`.

`"context": {"ccm2m-mgmt:device": "constrained"}` tells that the device is constrained: the groups of rules (module
`ietf-schc-ccm2m-mgmt`) are created with the number of the group and the template only: the device does
not know the application, so it neither sends nor reads its fields (address, port, Flow Label, Traffic
Class); only the Core has their values. `"full-stack"` (the default) creates a group for
each application, with its values (leaf `/ietf-schc:context/ietf-schc-ccm2m-mgmt:device`, an enumeration).
The key is prefixed by the module, as `ccm2m-mgmt:template`, because the leaf is an augment of the
container `context` by `ietf-schc-ccm2m-mgmt`. Both entries can be given:
`"context": {"guard": 300, "ccm2m-mgmt:device": "constrained"}`.
