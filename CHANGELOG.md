# Presence Plugin — Changelog

## [1.4.2] - 2026-12-28

A patch release. There is no migration, `plugin_api` stays 3 and `requires_jen` is 7.4.0.

### Fixed: switching IPv6 off could leave a held device "home" for good

1.4.1 remembers an IPv4 lease that ended while kea-dhcp6 still held a lease for the device, and looks again on every pass. That look ran only while IPv6 was on in Jen, so switching IPv6 off while a device was held left it online until its next IPv4 lease event, which for a device that has left may never come. With IPv6 off the pass now judges each held device once on IPv4 alone: an IPv4 lease, or a sighting in the neighbor table, keeps it online; otherwise it is published offline; either way the hold is removed. If the IPv4 leases cannot be read the hold waits for a pass that can. With IPv6 on nothing changes, and no IPv6 command is run while it is off. (The 1.4.1 entry's "With IPv6 off in Jen nothing changes: the new table is not read and not written" no longer holds: the table is read on each pass, and emptied.)

## [1.4.1] - 2026-12-26

A patch release. It adds one table, `pr_held` (migration 5); `requires_jen` (7.4.0) and `plugin_api` (3) are unchanged.

### Fixed: a device could stay "home" for good

With IPv6 on, a device whose IPv4 lease ended while kea-dhcp6 still held a lease for it was rightly not published offline. Nothing looked again: Jen sends lease events for IPv4 alone, so no event came when the IPv6 lease ended, and a device this host cannot see as a neighbor (on another VLAN, the usual case) stayed online in Home Assistant or MQTT until the next IPv4 lease of the device ended. Presence now remembers that expiry, in the database so that a restart keeps it, and looks again on every five-minute pass. An IPv4 lease that is back ends it, and so does the device being seen in a neighbor table. While the IPv6 lease runs, or the leases cannot be read, it waits. When neither family holds a lease the device is published offline.

With IPv6 off in Jen nothing changes: the new table is not read and not written. A device that was already stuck online before this release is put right by its next lease event.

## [1.4.0] - 2026-12-25

Presence follows a tracked device by IPv6 as well as by IPv4. It needs Jen 7.4.0 (`requires_jen`), where a plugin can read kea-dhcp6's leases; `plugin_api` (3) is unchanged. One migration (4) adds a column, `pr_state.seen_family`. With IPv6 off in Jen nothing changes: the page is byte for byte the page of 1.3.1, no IPv6 command is run and kea-dhcp6 is never asked.

### Added: a device present by IPv6 alone is online

A phone that prefers IPv6 can sit on the network for hours with no IPv4 traffic the Jen host would notice. With IPv6 on in Jen, the five-minute pass now also reads the IPv6 neighbor table of the Jen host (`ip -6 neigh show`, as the same unprivileged user that reads the IPv4 one) and the leases kea-dhcp6 recorded a hardware address with. A tracked device whose hardware address has a live IPv6 neighbor entry is present. One the table does not show, or shows as stale, is asked first, as by IPv4: Jen sends one small UDP datagram to an address it already holds for that device (a neighbor entry, or its kea-dhcp6 lease when that lies in a prefix the Jen host is on) and counts it as there when the device answers the host's neighbor solicitation. Nothing is sent to a multicast address and no prefix is walked.

The two families are judged together. Seen by either is present. A miss is counted only when every family that could judge the device asked and heard nothing, so a device is not marked offline on the word of one family while the datagram of the other was not sent. A device with a current IPv6 lease is not published offline because its IPv4 lease ended.

### Added: what a device was last seen by

The tracked list shows "seen by IPv4", "seen by IPv6" or "seen by IPv4 and IPv6" beside a device, and its current IPv6 lease addresses where the account may see their subnet. The audit row of a transition to online carries the same words. Migration 4 adds `pr_state.seen_family` for it; a row written before 1.4.0, or with IPv6 off, holds NULL and is shown as it always was.

### What the page says, and why

A device that uses privacy addresses holds no lease for them, so it is seen by its neighbor entry and not by a lease. A DUID is not a MAC: a client kea-dhcp6 knows only by DUID cannot be matched to a tracked device, and Presence never reads a hardware address out of a DUID. Both sentences are on the page while IPv6 is on.

### Changed: tracking a device only kea-dhcp6 knows

The Track Device picker also offers the hardware addresses of kea-dhcp6's leases, scoped by their IPv6 subnet. A device Jen knows only from an IPv6 lease is tracked under the IPv4 subnet its IPv6 subnet is paired with; with no pair it is for accounts that see every subnet.

### Fixed: the order of the passes' questions raised on an IPv6 address

`probe_batch` ordered addresses by their four dotted numbers, which raised on anything else. It orders by the address's own number, IPv4 first, and the order of IPv4 addresses is the one it was.

## [1.3.1] - 2026-12-06

Three fixes from an outside review of 1.3.0. `requires_jen` (7.3.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: one lease read for all tracked clients

1.3.0 asked Jen for the current leases of each tracked client one at a time, so a list of a thousand clients meant a thousand reads on every page render and every neighbor pass. Presence now asks once for all of them and reads each client's newest lease from the answer. This uses a read that Jen adds in 7.3.0-beta.8; on Jen 7.3.0-beta.7 Presence falls back to the one-by-one read and gives the same answers. When the single read cannot be made, a pass still counts no device as missed, as before.

### Fixed: a redirect is never followed

A destination (the Home Assistant webhook or a generic HTTP endpoint) that answered with a redirect used to be followed, and the request, including the bearer token you saved with the destination, was sent again to the address in the redirect. Presence now treats a redirect as a failed publish: nothing is sent to the new address, and the destination shows "The endpoint answered with a redirect (HTTP 301). Jen does not follow a redirect: check the sink's address." (with the code it received). If a destination of yours has moved, change its address.

### Fixed: an unreadable lease store marks nobody away

When a lease expired and Presence could not read Kea's leases to check whether the device still holds another one, it took that as "no lease" and marked the device away. A stopped Kea could therefore mark a device away on an expiry event. Presence now leaves the recorded state alone when the leases cannot be read, and the next neighbor pass or lease event decides.

## [1.3.0] - 2026-12-05

Presence reads Kea's leases through Jen now (Jen 7.3.0) and no longer from Kea's MySQL tables. `requires_jen` is now 7.3.0 and the manifest says `kea_stores`: `sql` and `api`. `plugin_api` (3) is unchanged. No migration.

### Changed: leases come from Jen, so Presence works wherever Kea keeps them

The plugin used to open Kea's database itself and run its own query on the `lease4` table, so it only worked where Kea keeps its leases in MySQL. It now asks Jen for the current leases (all of them, or those of one MAC), and Jen answers the same whether Kea keeps them in MySQL, in PostgreSQL or in a lease file. What a "current" lease is stays Jen's one definition; the plugin no longer spells it. This covers the lookup of a tracked device's address and name, the check that a device still holds another lease when one expires, and the list of devices offered in the Track picker.

Nothing else changes: the same log lines are written when the lease lookup fails, a lookup that cannot be read still counts no device as missed on that pass, and the periodic pass, the sinks and the page behave as in 1.2.10. The lookup of a tracked list now asks Jen once per MAC instead of once for all of them.

You need Jen 7.3.0 or later for this version.

## [1.2.10] - 2026-11-23

One fix, and three small corrections to the words and the page, from the executing pass on Jen 7.2.0-beta.6 (BI8, its reader's B4) and the reading of that release's notes against its pages (C5, C7, C17). `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: a device whose own probe could not be sent was counted as not answering (BI8)

A tracked device the neighbor table does not show is asked: Jen sends one datagram to the address of its lease, waits, and reads the table again. Since 1.2.9 a pass on which no datagram at all could be sent counts no miss. But the sender only said how many datagrams had left, not which. When the send was refused for some addresses of a batch and worked for the others, every device of the batch was treated as asked, and a device whose datagram never left was counted as "asked, did not answer". After three such passes, fifteen minutes, it was published offline although it was at home. In the executing pass that was 5 of 40 present devices, on 1.2.9 and on 1.2.8.

The sender now answers with the addresses it sent to. A device whose datagram could not be sent was not asked: it takes no miss on that pass and its state stays as it is, exactly like every device on a pass that could send nothing. Jen logs one warning that says how many addresses of the batch could not be sent to. A device whose datagram left and who did not answer takes its miss, and is called offline at its third, as before. A pass on which nothing could be sent, and a pass on which everything was sent, behave as they did in 1.2.9. The addresses of a batch are still all marked as asked when at least one datagram of it left, so a device that could not be sent to waits for its turn like the rest and does not hold a place in every batch.

### One spelling of neighbor (C17)

The lines added in 1.2.9 say "neighbor" and the older ones around them said "neighbour", in five log lines of the periodic pass, in the comments and in three sentences of the README. They all say "neighbor" now. No name the code or Jen uses was spelled that way, so nothing but words changed. Earlier entries of this file are left as they were written.

### The page: the dialog's button says Remove, and the MAC field leaves what is typed alone (C5, C7)

The dialog that asks "Remove <destination>?" had a button that said "Confirm". It says "Remove" (on Jen 7.2.0-beta.6 or later, which reads the label; an older Jen shows "Confirm" as before).

The MAC address field of the Track Device dialog now tells a phone's keyboard not to capitalize, complete or spell-check what is typed, the same three attributes Jen's own MAC fields carry.

### The harness

`tools/test_plugin.py` runs the real pass with the real sender over 40 present devices with a lease, with only the socket, `ip`, the databases and the wait stood in: with `sendto` raising for 5 of the 40 on three passes none of the 5 takes a miss or is called offline and the other 35 are marked seen (1.2.9: the 5 offline); a device among the 35 that has left is still offline at its third miss; with `sendto` raising for all 40, and for none, the result is what it was. It checks that the real sender answers the set of addresses it sent to, that the marking of a batch is as it was, that the warning says how many, and reads the page and the source for the label, the field's attributes and the spelling. Every stand-in for the sender in the older checks now answers a set.

## [1.2.9] - 2026-11-22

One fix, one correction to the notes and the page, from the executing pass on Jen 7.2.0-beta.5 (BH3, BH6) and the look over its pages (V52 and addition 11 of that review). `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: when the probe could not be sent, or its answer could not be read, every device on the Jen host's network was called offline (BH3)

A tracked device the neighbor table does not show is asked: Jen sends one datagram to the address of its lease, waits, and reads the table again. When no datagram could be sent (the socket could not be opened, or every send was refused), or when that second read of the table failed, the pass answered "nobody confirmed". Every unseen device took a miss, the devices past the 64 of the batch included, which had not been asked at all, and after three such passes, fifteen minutes, every one of them was published offline. In the executing pass that was 100 of 100 present devices with a lease, in each of the two failures, on 1.2.8 and on 1.2.7.

A question that could not be put, or whose answer could not be read, is now told apart from a question nobody answered. On such a pass Jen logs one warning and counts no miss for any unseen device: their state and their miss counts stay as they are, as they do since 1.2.8 when the lease lookup fails. A device the first read of the table already shows is still marked seen on that pass. Once the probe works again a device that has left is asked, and is called offline at its third miss, as before. When the probe was sent and its answer was read, a device that holds no lease is a miss, as before.

### Correction to the notes of 1.2.8 (BH6)

The notes of 1.2.8 say "An address is marked as asked only when the datagrams could be sent". That is not what the code does, in 1.2.8 or now: the addresses of a batch are marked as asked when at least one datagram of that batch was sent. A batch of which nothing could be sent marks nobody, so that pass uses up nobody's turn; a batch of which one datagram went out marks all of its addresses. The marking is not changed in 1.2.9.

### The page: Track Device, Publish To, and first steps in place of an empty table (V52, addition 11)

The header button "Track a device" is now "Track Device", and so are the dialog and its button: every button on the page is title case, verb then noun ("Send test" is "Send Test").

The section "Sinks" never said what a sink is, and its button sat under its table at the left. It is now a card headed "Publish To" with "Add Destination" in the card's header at the right and one sentence under the heading: each tracked device's online or offline state is sent to every destination that is not paused (Home Assistant, an MQTT broker or an HTTP address), and with no destination the state is still recorded and shown on the page, and nothing is sent. The messages say destination too: "Destination enabled.", "Destination paused.", "Destination removed.", "Destination not found.", "Pick a supported destination type.", "Could not add the destination; the details are in Jen's log." and its two siblings for update and remove, "Destinations are global integration settings: only a superadmin can change them.", and the Investigation card's "no enabled destination". Only the words a person reads changed: the routes (`/management/presence/sinks/...`), the `pr_sinks` table, the audit actions (`PRESENCE_DELETE_SINK`) and the log lines keep the word sink.

With nothing tracked the page showed an empty table with one line of text, which on a phone sat high in its row. It now shows a "Getting started" card in its place, with two steps. The first is to add a destination and then track a device, in that order: a destination is sent only the changes that happen after it was added, so a device tracked first has its first state recorded and sent nowhere. Each has its button in the step; an admin who is not a superadmin gets the device step and is told who adds destinations, and a viewer is told that tracking needs an admin. The second step says what Jen then does by itself: it watches each tracked device's DHCP lease and, on the networks the Jen host is attached to, checks every five minutes whether the device still answers, and sends each change to every destination that is not paused. Presence registers no alert type, so there is no third step. An empty Publish To card says "No destination yet." in one centered line and draws no table.

### The harness

`tools/test_plugin.py` runs the real pass with the real lease lookup over 100 present devices with a lease, with the sender answering 0, with the read after the probe raising and with it exiting non-zero, three passes each: no device is called offline, none takes a miss and nothing is written (1.2.8: 100 offline, 200 writes). It checks that a device the first read shows is still marked seen, that a device with no lease waits with the rest on such a pass and is a miss on a pass that worked, that a device that left is called offline three passes after the answer can be read again, and that the marking of a batch is as it was. The 1.2.6 check "when nothing could be sent the miss counts" now asserts the opposite. The page checks read the template: the labels, the Publish To header with its button before the table, the two steps for each role, and that no empty table row is left.

## [1.2.8] - 2026-11-21

Two fixes, from the executing pass on Jen 7.2.0-beta.4 (BG2, BG4). `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: with Kea's lease database away, every device on the Jen host's network was called offline (BG2)

A tracked device the neighbor table does not show is asked on the address of its lease, so the pass reads the leases first. When that read failed (Kea's database away or unreachable), the answer was an empty list, which reads the same as "no device holds a lease". No device was asked, every one took a miss, and after three passes, fifteen minutes, every unseen device was published offline, the ones that were at home and would have answered included. In the executing pass that was 10 of 10.

A lease lookup that failed is now told apart from one that found nothing. When it fails, the pass logs one warning and counts no miss for any unseen device: their state and their miss counts stay as they are until the leases can be read again. A device the first read of the neighbor table already shows is still marked seen on that pass. When the lookup answered and a device holds no lease, that device is a miss, as before.

### Fixed: with the number of unseen devices changing from pass to pass, a device could go unasked for hours (BG4)

Since 1.2.7, with more than 64 unseen devices each pass asked the next 64 in address order. "Next" was a position in the ordered list, and the list is a different length on every pass, so the position pointed at a different device each time. With the unseen set alternating between 187 and 126 devices, one device was asked twice in 200 passes, about 17 hours. A device that is not asked is neither seen nor missed, so one that had left stayed online all that time. No device that answers was called offline by this.

The pass now remembers when each address was last asked and asks the ones asked longest ago first; an address never asked goes before all of them, and addresses asked on the same pass go in numeric order. Whether a device gets its turn no longer depends on what the other devices do: a device that stays unseen is asked again within the number of passes it takes to ask everyone once, plus one. In the same alternating case the longest wait is now 3 passes, and with 300 devices of which 0 to 200 are seen on any pass it is 5. An address is marked as asked only when the datagrams could be sent, so a pass that could send nothing uses up nobody's turn. The memory is kept in the running process, is limited to 4096 addresses, and starts again after a restart. The limit of 64 datagrams a pass is unchanged, and up to 64 unseen devices nothing changes.

### The harness

`tools/test_plugin.py` runs the real pass with the real lease lookup against a Kea database that raises: ten unseen devices take no miss in three passes and nothing is written for them, while a device the first read shows is still marked seen; and with the lookup answering, the one device with no lease is offline at its third miss. It checks the order `probe_batch` gives (never asked, then longest ago, ties numeric, its argument unchanged), and runs the real `_confirmed_by_probe` over 200 passes of the alternating case and 400 passes of seeded churn on 300 devices, holding the longest wait to 4 and 6 passes. It checks that nothing is marked when nothing could be sent, and that the memory stops at 4096 addresses. The 1.2.7 checks of the position rule are replaced.

## [1.2.7] - 2026-11-20

One fix, from the executing pass on Jen 7.2.0-beta.3 (BF1). `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: with more than 64 unseen devices, every device is asked in turn

Since 1.2.6 a tracked device the neighbor table does not show is asked before it counts as a miss, at most 64 devices a pass. The 64 were chosen by sorting the addresses as text and taking the first 64, which is the same 64 on every pass (`10.0.0.100` sorts before `10.0.0.11`). With more unseen devices than that, the ones past the cut were never asked, took a miss on every pass and were published offline after three, although they would have answered. This needs more than 64 tracked devices on the Jen host's own networks that the host is not talking to at the same time.

The addresses are now ordered as numbers, and each pass asks the next 64, wrapping round. A device that was not asked on a pass is neither seen nor missed on it: its state and its miss count wait for its turn. A miss is counted only for a device that was asked, or that has no lease to ask it on. The limit of 64 datagrams a pass is unchanged.

One consequence to know: with many unseen devices a device that has left is called offline later than fifteen minutes. With 200 unseen devices each one is asked every fourth pass, so three misses take about an hour. Up to 64 unseen devices nothing changes.

## [1.2.6] - 2026-11-20

One fix, from the plugin audit for Jen 7.2.0 (PR-1). `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged. No migration.

### Fixed: a device on the Jen host's own network was called offline while it was at home (PR-1)

For a tracked device on a network the Jen host has an interface on, the pass every five minutes reads the host's neighbor table and counts the device as seen when its entry is `REACHABLE`, `DELAY` or `PROBE`. Linux keeps an entry in those states only for some tens of seconds after the host itself exchanged traffic with the device. A phone that Jen never talks to is `STALE` or not in the table at all, so it missed every pass: fifteen minutes after it joined it was published offline, and it stayed offline while it was at home, because a lease renewal is not an event and nothing else brought it back. Version 1.0.1 fixed this for devices behind a router; this is the same defect for the local network.

The pass now asks. A tracked device the table does not show as seen, and that holds a lease, is sent one empty UDP datagram to its address (port 9, discard). Nothing is read back and nothing needs to listen: sending makes the kernel resolve the address, which asks the device by ARP. Nine seconds later the table is read again, and a device whose entry is then `REACHABLE` counts as seen. The three-misses rule is unchanged, so a device that is gone is still published offline after three passes, and one that sleeps through one question is not.

Measured on Ubuntu 24.04 (kernel defaults) before this release: a `STALE` entry of a host that is there is `REACHABLE` six seconds after the datagram; an address nothing answers on is `FAILED` within eight.

What this changes on the wire: at most 64 datagrams per pass, each to the leased address of a device you chose to track, only on a network the Jen host is on, and only for a device the first read did not show. The pass takes nine seconds longer when it asks. A device with no current lease is not asked.

### The harness

`tools/test_plugin.py` runs the pass with a table that shows the device `STALE` first and `REACHABLE` after the probe (no miss, no transition), with one that never confirms it (offline at the third miss, as before), with a device that has no lease (not asked), and with a probe that cannot be sent; it checks that `DELAY` and `PROBE` after a probe do not count; and it sends one real datagram to the loopback address through the real `_send_probes`.

## [1.2.5] - 2026-10-12

Cleanup; no change to what is tracked, published or stored. `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged: the helpers this release imports (`require_write`, `is_admin_or_above`, `is_superadmin`) are all exported by `jen.plugin_api` in 5.68.0 (the oldest Jen this plugin runs on).

### Changed: the admin check, the superadmin check and the viewer gate are Jen's, not copies

Each plugin carried its own `_is_admin`, `_is_superadmin` and `_require_write`, with a fallback to reading `current_user.role` for a Jen that did not export the helper; copies of that shape had drifted between plugins. The four write routes (track, move, untrack and the Track row action) now use `jen.plugin_api.require_write` with this plugin's sentence and the Presence page as the place to land, and the page and the Investigation card ask `is_admin_or_above()` and `is_superadmin()` directly. For a form post nothing a person sees changes: the same sentence, the same redirect, decided before the route reads the request. A request that is JSON or under `/api/` would now get a 403 body instead of a flash that surfaces on the next page; none of this plugin's routes is one, so this is a guard, not a change. The sink routes keep `_require_superadmin`: Jen's own `superadmin_required` flashes a different sentence and lands on the dashboard, where this one says why only a superadmin may touch a sink and lands back here.

### Added: Investigate on every tracked row

A tracked row names a device, so it carries Jen's Investigate action (the shared `investigate_link` macro), given the row's MAC.

### Documented, not changed

`pr_tracked.added_by` and `added_at` are written when a device is tracked and read by nothing here; the README now says they are recorded for the audit trail and not displayed. `in_scope`, `_when` and `subnet_label` stay: they are pure functions of this plugin's own card, and `plugin_api` has no equivalent. `_normalize_mac` stays as a thin wrapper because this plugin treats a bad MAC as "none given" (`""`), where `plugin_api.normalize_mac` answers `None`.

## [1.2.4] - 2026-10-11

Fix. No change to what Jen needs: `requires_jen` stays 5.68.0.

### Fixed: tracking a device the caller may not see gets one refusal, and it says nothing about the MAC

Tracking a MAC that already has a tracked entry in a subnet the caller cannot see answered *That device is not on a subnet you can access*,
and tracking a MAC the caller cannot place in any subnet they can see answered *That MAC is not on a subnet you can access*. Neither
sentence was true of a MAC the caller can see (the client may be sitting in the caller's own subnet and merely be tracked by someone else),
and the two together told a scoped admin which MACs are tracked somewhere they may not look: try a MAC, and a different sentence meant that a
hidden entry exists. Both refusals are now the same text, *That tracked entry is not yours to change.*, for a hidden entry and for a
MAC with none, from the one function that judges a save (`_save_tracked`), so the Track form, the row action and a lost insert race
all say it, and none of them claims anything about where the MAC is.

The harness runs the real `track` and `track_from_row` against its fake database for all four cases (hidden entry with the client visible
to the caller, hidden entry with the client elsewhere, no entry with the client in a subnet the caller cannot see, no entry and no known
subnet) and requires the same sentence, nothing written and nothing audited each time.

## [1.2.3] - 2026-10-07

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it); the constant this release uses is exported by Jen 5.68.0-beta.18 and later.

### Fixed: which leases count as current

Three queries - a tracked device's current address and hostname, the neighbour pass's lease list, and the other-lease check - asked for `state=0` (two of them without any expiry test), so a lease that had already ended still gave a device an address and kept it looking local. All four lease queries in the plugin now use Jen's one definition of a current lease, `ACTIVE_LEASE4` (state 0 AND not past its expiry), exported through `jen.plugin_api` instead of each spelling it; the harness proves each asks for it and that the plugin never spells the predicate itself.

## [1.2.2] - 2026-10-07

Fix. No change to what Jen needs: `requires_jen` stays 5.68.0.

### Fixed: judging a tracked device and writing it are one transaction

*Track*, *relabel*, *move* and *untrack* each read the row on one connection, judged its owner subnet, and wrote on another. A device
another admin tracked, moved or removed in the moment between the two was relabelled by the `INSERT ... ON DUPLICATE KEY UPDATE`, moved by
an `UPDATE ... WHERE mac=...` or deleted by a `DELETE ... WHERE mac=...` that carried no owner condition at all. Each now runs on one
connection: the row is read `FOR UPDATE` (nobody else can change or create it until the request ends), judged, and written with the judged
owner as a predicate (`subnet_id <=> owner`) and the count checked. A row that is no longer the one that was judged refuses with *That device
changed while you were saving it — nothing was changed* and audits nothing. A new device is a plain `INSERT`: if another request created it
first (duplicate key, or a deadlock between two inserts of one MAC) the row that won is locked and judged again, and a row in a subnet the
caller cannot see is refused, never relabelled. Not being able to reach the database at all counts as a failed lookup, as 1.2.1 had it.

### Fixed: the online/offline event carried no subnet

`plugin.presence.transition` was written with no subnet, so it appeared only to unrestricted viewers: the account that owns a tracked device
never saw it go online or offline in Timeline. It now carries the device's owner subnet (a device with no owner subnet stays
unrestricted-only).

## [1.2.1] - 2026-10-07

Fix. No change to what Jen needs: `requires_jen` stays 5.68.0.

### Fixed: a failed existence lookup is no longer read as "no such device"

Tracking, untracking and moving a device start by looking up whether it is already tracked, and the answer decides who may touch
it. That lookup returned `None` both when there was no such row and when the SELECT itself failed, so with the database failing for
that one statement `track` carried on as if the device were new, judged it on the client's current subnet, and its upsert relabelled a
row owned by a subnet the caller cannot see. The lookup now has three outcomes (found, not found, failed): on a failure the route
flashes *Could not check the existing record — nothing was changed*, logs, writes nothing and audits nothing. The same applies to
untrack and move.

### Changed: the module's design notes state the stored-object contract

The "who may do what" paragraph at the top of the file still said a tracked device belongs to the subnet its MAC is in now. It now
says what 1.2.0 made true (the owner subnet, a Move, the current subnet derived and shown only in scope) and points at the plugins
documentation as the source.

## [1.2.0] - 2026-10-06

A changed contract, so a minor release; no schema change and `requires_jen` stays 5.68.0. The `subnet_id` column of `pr_tracked`
keeps its name and now means one thing: the **owner subnet** of the tracking.

### Changed: a tracked device's subnet no longer follows the client

Presence had two contradictory ideas about `pr_tracked.subnet_id`. 1.1.1 judged the Investigation card on it as a stored subnet
(who may see this tracking), while every lease event rewrote it to the client's current subnet, so a device tracked in subnet B
was handed to subnet A by its next lease and its label and state became visible to a caller scoped to A: the "stored" subnet
*was* the current one. The two are now separate. The column is the owner subnet: written when the device is tracked, changed
only by an explicit move, never by a lease event (`_refresh_subnet` is gone; a lease event updates state only). The page, relabel,
untrack, the stored state and the Investigation card all judge on it. Where the device is now is derived when the page is read and
shown as *now in …* only to a caller who may see that subnet.

### Added: Move, the one way to change the owner subnet

An admin who can see both the subnet a device is filed under and the subnet it is going to can move it from the tracked-device
list; the move is audited with both subnet ids. A device filed under a subnet the caller cannot see is *not found* for them, a
target the caller cannot see (or Jen does not know) is refused, and relabelling a tracked device never changes its subnet.
Devices that had followed a client before this release keep the subnet they have; one that should belong somewhere else is moved
by hand.

### Fixed: the neighbour pass asks where the device is now

Whether a tracked device is on a segment the Jen host is attached to (and so can be seen in its neighbour table) is judged on its
current address, then its current subnet, and only last on the owner subnet, which no longer follows it.

## [1.1.1] - 2026-10-06

Fix to the investigation provider added in 1.1.0. No change to what Jen needs: `requires_jen` stays 5.68.0.

### Fixed: a tracked device is judged by the subnet it was tracked in, not by where the client is now

1.1.0 judged the Investigation card by the subnet the MAC is in now, falling back to the tracked row's own. A tracked
device is stored data, and the question for stored data is where it was stored: a device tracked in subnet B (its label,
its state, and, to an admin, the sinks it is published to) was shown to a caller scoped to subnet A as soon as the
client's lease moved to A. A tracked row is now judged by its own stored subnet, and a row with no subnet is for an
unrestricted caller only. Where the client is now is shown on the card as **Now in** when the caller may see that subnet —
only ever as a fact, and never named when it is a subnet the caller cannot see.

## [1.1.0] - 2026-10-04

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it): this release registers an **investigation provider**.

### Added: state, last seen and where it is published, on Jen's Investigation page

Jen's Investigation page (`/client`) now has a "What else Jen knows" section on its Overview, and this plugin
contributes one card to it for a tracked client: whether it is online or offline, since when or last seen when, and —
to an admin only, since sinks are an admin's — the names of the enabled sinks its state is published to (names only,
never an address or a credential). A client that is not tracked adds no card.

The card is judged on the subnet the MAC is in now (Jen's one precedence), falling back to the subnet stored on its
tracked row, so a client that moved out of a restricted caller's subnets stops showing; a client outside the caller's
scope — or in no subnet, for a restricted caller — gets nothing. `requires_jen` moves to 5.68.0 because the hook does
not exist before it.

## [1.0.4] - 2026-09-27

Jen's new system scenario 13 (Q101 c) runs Presence against a real eclipse-mosquitto broker over
plain and TLS listeners for the first time — every prior check of the MQTT client was structural
(byte-range assertions against the OASIS spec), never against a real broker's actual behaviour
end to end. Found reading the send path while building that scenario, ahead of the dispatch
itself:

### Fixed: a sink's last_error never cleared once set

A failed send recorded the failure on the sink (`last_error`), but nothing ever cleared it on a
later successful one — a broker that had gone down and come back kept showing its old failure on
the Presence page indefinitely, with no way to tell "still down" from "recovered five minutes
ago" from "recovered a week ago". Every send that does not raise now clears the sink's
`last_error`.

### Changed

- `tools/test_plugin.py` checks a failed send records the error and does NOT clear it, and a
  following successful send does.

## [1.0.3] - 2026-09-27

Jen's Q100 sweep: onto Jen 5.65.10's shared helpers, and the sink-publish path moved off Jen's
own shared event-dispatcher thread.

### Fixed: an unreachable sink stalled every other plugin's event handling

`_apply_transition` — called from `_on_lease_event`, which runs directly on Jen's shared
event-dispatcher thread — sent to every enabled sink synchronously: up to 10 seconds per HTTP
sink, or 10 seconds plus a TLS handshake and a CONNACK round trip per MQTT sink, once per
transition. One unreachable broker stalled DNS Sync's own subscriber and every later event behind
it, and a lease storm risked overflowing the dispatcher's 1000-event queue — exactly what
`plugins/README.md` warns a subscriber must never do. Publishing now goes to the plugin's own
single worker thread, started lazily on the first transition (never at `register()`, which stays
pure) with a bounded queue; a burst that outruns it drops the newest update and logs, rather than
blocking the dispatcher.

### Fixed: the Send-test button could report a real bug as "Test failed"

`test_sink` caught any `Exception` from `_send_to_sink` and flashed it as a connectivity failure —
indistinguishable from an actual bug elsewhere in the plugin (a malformed sink row, say), which
would then look like a broker problem to a superadmin and never get reported. The except is
narrowed to `_PresenceError`, the type every sink transport actually raises for a real send
failure; anything else is a bug and now surfaces as one. `_mqtt_publish`'s own connect call had
been outside its `try` — a refused or unreachable broker raised a bare `OSError` past that except
entirely — so it is inside now, same as every other MQTT failure.

### Fixed: two smaller findings from the same audit

- `_current_ip_hostname` selected a lease with no expiry check and no ordering — the same
  omission `_has_active_lease` already guards against. It now applies the same rule (`state=0 AND
  expire > NOW()`), newest lease first.
- `add_sink` stored `topic_prefix` unvalidated: `#` and `+` are MQTT wildcard characters illegal
  in a PUBLISH topic, and some brokers disconnect a client that sends one; a value containing
  either, or a space, is refused now.
- `_existing_tracked` had no exception handling around its database read at all; a failure now
  degrades to "no existing row" (never more permissive — `_track` re-derives the subnet from the
  MAC's current lease/reservation) instead of propagating uncaught.

### Changed

- The MAC check delegates to Jen's shared `normalize_mac()`.
- `_local_macs` (behind the neighbour pass and every page render of the tracked list) reads every
  tracked MAC's current lease in ONE query instead of one per MAC.
- `tools/test_plugin.py` drives the publish worker end to end (a real thread, drained with
  `Queue.join()`), a full queue, the narrowed `test_sink` except in both directions, and the
  `_mqtt_publish` connect-failure wrapping directly.

## [1.0.2] - 2026-09-25

Requires Jen 5.65.6 or later (`client_subnet_for_mac` in the plugin API).

### Fixed: a tracked client that changed subnet stayed filed under the old one

`pr_tracked.subnet_id` was written when a device was tracked and never updated. The page and untrack authorise on that stored value, so a user scoped to subnet A kept seeing and removing a client that now lived in subnet B. Every lease event the plugin handles now refreshes the stored subnet from Jen's `client_subnet_for_mac` (the one precedence: current lease, then reservation, then the device's last known subnet), so the device follows the client. A MAC with no known subnet keeps its last one. The same helper replaces the plugin's private lookup, which ordered the sources differently from Wake and Switch Port.

### Fixed: a device was declared offline while another lease was still active

Every `lease.expired` was treated as "the device left". A client that moved subnet, or holds a second lease, expires one lease and is still there. Offline now needs `lease.expired` **and** no remaining active lease for the MAC (state 0 and not past its expiry, Jen's own definition of active). The plugin also subscribes to `lease.ip_changed` now, which Jen reports when a client's address changes, and treats it as the client being present.

### Fixed: raw exception text on the page

A failed track, untrack, or sink change put the database's own error message into the page. The details go to Jen's log and the page shows a generic message. A sink's connection failure on **Send test** is still shown: it is the diagnostic about the integration the superadmin just configured, not an internal error.

### Changed

- `tools/test_plugin.py` covers the move A to B, the two-leases case, `lease.ip_changed`, the subnet refresh on every handled event, and the real `_has_active_lease` against a fake lease table.

## [1.0.1] - 2026-09-25

Requires Jen 5.65.2 or later (the `can_access_subnet` helper in the plugin API).

### Fixed: any admin could send every tracked device's state to a server they control

A sink receives every tracked client's MAC, label, IP, hostname and online state, for every device on every subnet, and the sink routes only checked "admin". An admin scoped to one subnet could add an HTTP or MQTT sink they control and from then on receive presence events for subnets they cannot see, and gained a general outbound HTTP and MQTT capability from the Jen host. A sink is a global integration with a credential, like an Alerts channel: adding, pausing or enabling, testing and removing one is now **superadmin-only**. Other admins see the list read-only.

### Fixed: routes authorised one thing and acted on another

The pattern this release names in every plugin: a route authorises on one thing (a subnet id the caller typed, or nothing for a by-id POST) and acts on another, or reads "no subnet" as "allow".

- **Tracking upserted over a hidden row.** The upsert overwrote `subnet_id`, so a scoped admin who knew the MAC of a device tracked in a subnet they cannot see could re-track it into their own and then see its state. The subnet is now the MAC's own (device, active lease, reservation), worked out here; an already-tracked MAC is authorised on its existing row first, and only its label can change, never its subnet.
- **"Track presence" from a row** authorised the `subnet_id` in the query string. It is ignored; the subnet comes from the MAC. The row action link no longer carries it, and the Track form no longer asks for an IP.
- **Untrack** by MAC checked nothing about the row; it now reads as not found unless the row's subnet is the caller's. A device with no subnet is for unrestricted callers only.

### Fixed: devices off the Jen host's own segment flapped offline

The neighbour pass reads `ip -4 neigh`, which only holds hosts on a segment the Jen host has an interface on. A tracked phone on any other subnet was never in it, so it "missed" three passes and went offline fifteen minutes after joining, and stayed there, because a renewal emits nothing. A pass now reads the host's own interface subnets (`ip -4 -o addr show`) and counts a miss only for a device on one of them. For every other device the state follows lease events alone, and the page says "lease-based" beside it. If the host's own subnets cannot be read, the pass counts nothing rather than guess. The README now states the limitation: a device that is not on a segment the Jen host is attached to is online from its lease and offline when the lease expires, not from a probe.

### Fixed: smaller things

- A bad MQTT port (`mqtt://host:abc`, `:99999`, `:0`) made the Add Sink form answer with a 500; the port is now read inside the validation, and the form shows its message.
- A `lease.new` for a device already recorded online (a renewal is reported the same way) re-published, re-audited and re-emitted an unchanged state. The lease path now acts only on a change, like the neighbour path.
- **Send test** published a retained Home Assistant discovery message for a made-up MAC, leaving a phantom entity behind. It now sends one non-retained message to `<prefix>/test` (an HTTP sink's body carries `"test": true`) and touches nothing else.
- An MQTT password with no user name broke MQTT-3.1.2-22 (the password flag must not be set without the user name flag); both the form and the packet builder refuse it.
- A `user:password@` password typed into an MQTT URL was stored in the URL column in clear. It is moved to the encrypted credential and the stored URL keeps only the user name.
- A webhook sink's bearer token was stored and then ignored; it is now sent, as it always was for a generic HTTP sink.
- Webhook and HTTP sinks accepted any URL scheme, including `file://`; they must be `http://` or `https://`.
- The MQTT client id was 25 characters (`jen-presence-` and 12 hex digits); MQTT 3.1.1 only guarantees 23. It is now `jen-pr-` and the 12 digits.
- The Home Assistant discovery message gains `json_attributes_topic`, so the attributes Presence already publishes show up on the entity.

### Changed

- The page's static styling moved out of inline `style=` attributes into its own `<style>` block; `tools/verify.py` now fails a template that carries one.
- The one dynamic `IN (...)` builder carries a one-line `# nosec B608` saying why it is safe.
- `tools/test_plugin.py` now runs the real routes, the neighbour pass, the lease path and the sink sender against fakes.

## [1.0.0] - 2026-09-24

### First release

Publishes tracked devices' online/offline state to Home Assistant, MQTT,
or any HTTP endpoint, so the house can react to a phone joining or
leaving the network. Only devices you explicitly track publish
anything, and each has two signals feeding its state: a Kea lease
event flips it immediately, and a periodic pass over the neighbour
table catches everything else — a single missed ARP probe cycle never
flips a device offline early, only three consecutive misses does.

MQTT is handled by this plugin's own minimal publish-only client, with
no external dependency: a fresh connection per transition, TLS
optional, an optional retained Home Assistant discovery message per
sink so a tracked device shows up as a `device_tracker` entity
automatically. Home Assistant webhooks and generic HTTP endpoints get
the same JSON body. Every sink can be sent a test message on demand,
and a failure records its own error without blocking any other sink
or queuing a retry.

A "Track presence" action is available straight from Jen's Lease and
Device rows. Everything respects Jen's subnet access control.

Built on Jen 5.57.0's plugin API v3 from the first commit: sprite
icons, a phone-ready rowlist, and no inline styles.
