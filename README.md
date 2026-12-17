# Solovey Zapret Component

This repository owns the independent Solovey Zapret component foundation. It
keeps the user-facing binding small and typed:

```text
Routing -> Egress Outbound -> ZapretBinding -> Strategy -> Network Planner
```

Runtime's Planner owns queue and mark admission. Platform supplies generic
nftables execution and host observations. Zapret's `binding/nftables` applies
an admitted Zapret plan using the installed broker's scoped authority. Panel
owns the broker entrypoint and its installation and recovery contracts. An active binding cannot be attached to a logical group
or an intermediate hop that delegates its socket to a detour. `Enabled=false`
projects no packet-path intent. An enabled binding with a missing Strategy or
an unavailable packet path fails closed.

The current source slice contains one ordered native profile model and a
deterministic `nfqws2` command-line compiler. ComponentHost lifecycle start is
intentionally non-activating: an admitted Network Planner configuration must
be passed to a qualified activation adapter before any runtime handle can exist.
No scheduler,
process, queue, listener or packet capture is created by construction or by a
disabled/absent component.

The upstream engine is an external, checksum-verified build input recorded in
`upstream/zapret2.json`. It is not a fork and is not downloaded at runtime.

Static profiles support explicit TCP or UDP ports and optional IP-family
filters. The bounded QUIC Initial action defaults to the upstream built-in
blob. A consumer still needs installed broker
and Network Planner admission for the requested packet scope. For TCP HTTP
requests, a profile can run the pinned `http_hostcase` and `http_domcase`
actions in the stored order. The optional `spell` on `http_hostcase` changes
only the casing of the four letters in `Host`. Native Circular
uses ordered variants of the pinned `zapret-auto.lua` action. The compiler
requires an already-admitted return path before producing Circular arguments;
the installed outgoing-only profile still rejects activation. Native options
and the visual editor both preserve variant order and the reply observation
window. Host filesystem references remain unsupported.
Static split, QUIC and ordered HTTP actions support native `--out-range`.
Use `a` (always), `x` (never), or a range such as `-d3`, `n2<n8`, or `b100-`.
Counters are packets (`n`), data packets (`d`), bytes (`b`), and, on TCP,
relative sequence start (`s`) or end (`p`). `-` includes the upper bound;
`<` excludes it. In native text a range affects subsequent actions until
overridden or a new profile starts. Visual editing stores it per action.
Ranges do not alter admitted ports or add return capture. Restricted ranges
do not count toward unconditional built-in QUIC DNS coverage.
The native editor accepts the pinned outgoing TCP `wssize` action. It keeps
its payload selector, outgoing range and position among the other actions.
An early window adjustment may need `--payload=all` or `--payload=empty`
and a profile that matches before the first payload. A small advertised window
can reduce throughput or stall the connection. With managed Lua selected, a
user-defined `wssize` keeps its established callback resolution.

Selected bindings with distinct Planner marks share one native argument list.
Its byte budget includes argument overhead and leaves room for the installed
broker's fixed launcher arguments and environment.

Native host and IP include/exclude fields accept inline values or one named
list of the same kind per field. The Strategy catalog stores the shared lists;
bound definitions are re-sealed with the resolved values on list change. A
referenced list cannot be deleted or silently replaced by an import. Transfer
includes only referenced lists and identifies the pinned QUIC blob when used.
The editor contribution uses the same catalog revision for list edits, preview
and export; it requires the matching Product catalog API. Visual and native
text edits preserve the references separately from the sealed list values.

Use DNS names, IP addresses or CIDR prefixes for lists. The catalog stores
named QUIC decoys as hexadecimal bytes within the catalog byte budget. Select one in a QUIC
Initial profile or reference it in native editor text as
`--lua-desync=fake:blob=asset_<id>:repeats=1`. Each custom QUIC Initial blob is
limited to 16 KiB by the pinned engine. The selected path MTU still applies. Referenced blobs share the sealed definition and
engine argument budgets with the rest of the applied strategy. References are
revision-bound and transfer with their data; raw options never read a file or
name a runtime Lua variable.
Treat blobs as public wire data, not secrets. Custom blobs need explicit
installed Host approval and do not satisfy protected QUIC DNS coverage. An unconditional built-in QUIC
profile still has to cover unmatched traffic; a passive or custom profile
cannot shadow it.

## Managed Lua

Administrators can author or import Lua source, select exact revisions in load
order on a Strategy, and call their global functions in native `--lua-desync`
actions. Imported source requires a provenance note and explicit consent for
the selected revision. Saving or importing source alone does not execute it.
The installed Host must separately delegate managed Lua. Exported Strategy
packages retain dependencies and order but do not transfer execution consent.

The original nfqws2 interpreter loads managed code into a separate environment
per Strategy. Callbacks receive a copy of the selected packet data and their
own per-flow Lua state; the shared built-in flow state is not exposed.
`VERDICT_MODIFY` returns the edited `desync.dis` to nfqws2 for native
reconstruction. The edit must retain the selected address family, endpoints,
transport and fragment offset: an in-place verdict cannot select a new
admitted flow. A malformed edit or verdict drops that packet and logs a
diagnostic; edits without `VERDICT_MODIFY` remain private to the callback. The
pinned engine provides packet reconstruction, checksum, address, bit,
compression, crypto and action-plan helpers. Managed raw sends require a
current TCP or UDP action and preserve its flow, mark and output device.
Managed timers use native scheduling with names and callbacks scoped to the
selected binding. For managed callbacks, `asset_<id>` in a `blob`, `fake_blob`,
`pattern` or `seqovl_pattern` argument can resolve a matching catalog asset in
the selected Lua environment when saving new or edited native source. Other
arguments are passed unchanged. Saved and imported strategies retain the
assets in their sealed definitions without adopting same-name catalog assets.
Only active profiles stage referenced bytes. A skipped profile retains the
source reference without staging the asset. The `stat`
helper reads metadata at arbitrary host paths and `conntrack_feed` reaches
shared engine flow state. Those helpers stay in the trusted engine environment.

Host loaders, `io`, unrestricted `os`, `package`, `debug`, arbitrary host paths,
shell execution and unselected modules remain unavailable. `require` resolves
only the explicitly selected managed dependencies. Imported or third-party
source still needs provenance and exact-revision approval, and the installed
Host must delegate execution through the broker-owned sealed bundle. Pinned
built-ins retain their existing execution and packet behavior. New or changed
active selections are initialized before the live plan is retired.

See [Preset and strategy compatibility](PRESET_COMPATIBILITY.md) for the frozen
reference, preview and package formats, and authoring versus runtime limits.

## Checks

`binding/tunprofile` validates the optional installed TUN candidate without
opening a device, importing a Core provider, or accessing product storage.
The selected Core supplies its gVisor build capability, and the composing
broker still verifies the authorized device and route before admission.

Run with Go 1.26.10 or newer and `GOWORK=off`:

```text
go test -race -count=1 ./...
go vet ./...
```

The Linux source build runs with `bash scripts/build-nfqws2.sh <new-directory>`.
It requires GCC, Make, pkg-config, Lua 5.4, zlib, libcap, libnetfilter-queue,
libnfnetlink and libmnl development libraries. Producer CI compares two builds on its Linux
amd64 toolchain and checks compiler output against the real engine. Product
owns the separate namespace proof; no component code downloads or starts an
engine at runtime. Neither Windows nor a production Node role is enabled here.

