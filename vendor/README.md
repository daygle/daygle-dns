# Vendored crates

Patched copies of two [hickory-dns](https://github.com/hickory-dns/hickory-dns)
crates, wired in through `[patch.crates-io]` in the workspace `Cargo.toml`.
Each started as the unmodified crates.io release (`hickory-resolver` 0.26.4,
`hickory-net` 0.26.4, MIT OR Apache-2.0); the commit that added this directory
holds them exactly as published, so `git diff` against it shows every change.

The changes are in hickory's recursor and DNSSEC validator, which Daygle DNS
cannot reach from its own code. Each is covered by a test against a fake DNS
hierarchy in `crates/daygle-dns-recursive/src/recursor/hierarchy_tests.rs`.
All are worth offering upstream.

## Changes

1. **The validator's zone cut probes do not follow CNAMEs**
   (`hickory-net` `xfer/dns_handle.rs`, `dnssec/mod.rs`; `hickory-resolver`
   `recursor/handle.rs`). To prove an unsigned answer insecure, the validator
   asks for the NS records at each name above it to find the zone cut, and
   the recursor followed a CNAME at one of those names to its target: a name
   with a CNAME cannot hold NS records (RFC 1034 section 3.6.2, RFC 2181
   section 10.1), so it is not a cut, and the target is no help in finding
   one. `DnsHandle::lookup_zone_cut` (a plain lookup by default) is what the
   validator now asks with; the recursor's handle answers it without
   following the alias. `h-adashx4ae.ut.taobao.com` spent 4.3s resolving
   `shop.taobao.com`, the target of `ut.taobao.com`, this way.

2. **A zone's glueless name servers are looked up when only one has glue**
   (`hickory-resolver` `recursor/handle.rs`). Glueless name servers (named
   in another zone, so the parent sends no address) were looked up only when
   none had glue. With glue for just one, that one server was the whole
   pool, and a single query it did not answer failed. Now, below two name
   servers with addresses, up to two glueless ones are looked up as well.
   `ntp.org` (glue only for `ns1.everett.org` in `.org`) failed the DS query
   for `pool.ntp.org` that way, turning `0.datadog.pool.ntp.org` bogus.

3. **QNAME minimisation follows RFC 9156's limits, and referrals to names it
   passed over** (`hickory-resolver` `recursor/handle.rs`). The walk added
   one label per probe all the way down, and in relaxed mode kept doing so
   after a server wrongly answered NXDOMAIN for an empty non-terminal. Now:
   - the first four probes add one label each, then labels are added so a
     walk sends at most ten probes (section 2.3);
   - after an NXDOMAIN in relaxed mode the next probe is the full name
     (section 3), instead of one probe per name down to it;
   - a referral to a zone cut between the current zone and the name probed
     (one of the names passed over) is followed. It arrives as a
     `ForwardNS` error, since only NS records owned by the name asked count
     as an answer; its glue is kept only inside the current zone.
   Strict mode still stops at an NXDOMAIN (RFC 8020).

4. **A zone cut probe that cannot be read lets the parent's DS answer
   decide** (`hickory-net` `dnssec/mod.rs`, `find_ds_records`). The probe
   asks the servers of the zone below a possible cut for their NS records,
   and any error other than NXDOMAIN or NODATA ended the search as bogus.
   A zone whose servers send nothing this resolver can read (both of
   `ptsecurity.com`'s answer FORMERR to every query carrying EDNS) was
   therefore never proved insecure, and every answer from it, positive or
   negative, was bogus. Now the DS at that name is asked for, as it would be
   after a successful probe: a signed proof of no DS at a delegation makes
   the answer insecure, a DS keeps it secure, and anything else moves the
   search one label up. The DS answer is validated exactly as before, so
   nothing becomes provable that a forged probe reply could not already
   reach. Covered by the tests in
   `crates/daygle-dns-recursive/src/recursor/validator_tests.rs`, against a
   signed fake root.

5. **A glueless name server's addresses are cached** (`hickory-resolver`
   `recursor/handle.rs`, `append_ips_from_lookup`). The A and AAAA lookups
   for a zone's glueless name servers went straight to the name server
   pool and their answers were not kept, though the delegation code reads
   the cache for exactly those addresses. A provider's name servers serve
   many zones, so each zone along a CNAME chain looked them up again:
   `email-static.useinsider.com` crosses two Huawei Cloud CDN zones served
   by `ns3`/`ns33.cdnhwc10.cn` and looked both up twice. The answers, only
   the records asked for and their signatures, now go into the response
   cache (and a "no records" answer too). Covered by
   `a_shared_glueless_name_server_is_looked_up_once`.

6. **A negative-cache floor on NS questions applies to a plain NODATA only** (`hickory-resolver`
   `cache.rs`). Daygle gives NS questions a five-minute floor on "no records"
   answers (`ttl_config` in `crates/daygle-dns-recursive/src/recursor.rs`),
   since zones such as Huawei Cloud's CDN ones keep them for 10 s and the walk
   and the validator ask them over and over. The cache applied a floor to
   every no-records error alike, which would also have kept an NXDOMAIN (some
   servers wrongly send one for an empty non-terminal) and a referral (only
   valid in the zone that sent it) for five minutes and stalled the next walk
   through them. For NS questions those now keep their own TTL; other
   questions keep any configured floor as before. Covered by
   `an_ns_nodata_with_a_short_soa_minimum_is_not_asked_again` and the
   `recursive_lame_servers` tests.

7. **DS validation asks each cut once per lookup** (`hickory-net`
   `dnssec/mod.rs`). An unsigned SOA in a DS denial can cause the validator to
   ask for the same DS while checking that SOA. 0.26.4 asks the same cut a
   second time when it verifies the denial's own response, so each lookup now
   records the answer each settled cut gave (by the cut and by the name asked
   about) and answers a repeat from that record. The zone-cut search skips
   only a cut whose DS lookup is still in progress, and looks for independent
   proof at a higher cut. It once skipped every cut the lookup had already
   asked about, so the second RRset in an unsigned zone (a CNAME's target in
   the same zone) found the signed parent's DS instead and came out bogus. A
   positive DS or an unproven denial still cannot establish an insecure
   delegation. Covered by `a_ds_denial_does_not_reenter_its_own_validation`
   and `two_rrsets_in_one_unsigned_zone_with_a_readable_cut_are_both_insecure`.

8. **Validate independent record sets in a top-level response concurrently**
   (`hickory-net` `dnssec/mod.rs`). A long CNAME chain can cross several
   zones. Validate up to three record sets from the response at once, with
   no change to the proof required for each. Nested DS and DNSKEY validation
   keeps its serial order. This reduces cold lookup latency for chains like
   `global.cainiao.com`. Covered by
   `alias_rrsets_are_validated_concurrently_with_separate_proofs`.

9. **An unparseable UDP reply ends the query after a short grace period**
    (`hickory-net` `udp/udp_client_stream.rs`). 0.26.4 ignores a reply that
    cannot be parsed and keeps waiting for a valid one, so a forged datagram
    cannot end the query. A server that only ever sends broken replies (the
    load balancer for `wip.accv.es` cuts short every reply to an NS
    question) then turned into a timeout instead of a decode error, and a
    timed-out NS probe ends the recursor's walk down to the name: the lookup
    was SERVFAIL, and `BrokenNsReplies` in
    `crates/daygle-dns-recursive/src/recursor.rs` never saw an error to
    remember. A valid reply is now waited for 500 ms after the first broken
    one, and the parse error is returned when none comes, as 0.26.3 did at
    once. Covered by
    `an_ns_question_only_answered_with_broken_replies_is_not_asked_again` and
    `a_valid_ns_reply_after_a_malformed_one_is_cached` in
    `crates/daygle-dns/tests/integration/recursive_lame_servers.rs`.

10. **The HTTP/3 connection state is built only with `__h3`**
    (`hickory-resolver` `name_server.rs`). 0.26.4 creates the `h3`
    connection metadata under `__tls` while every use of it is under `__h3`,
    so a build with TLS but not HTTP/3 has an unused variable, which the
    workspace's `-D warnings` gate rejects. Drop this once upstream matches the
    two.

11. **The ring provider's deprecation is allowed** (`hickory-net` `tls.rs`).
    rustls 0.23.48 deprecates `crypto::ring::default_provider` for lacking
    post-quantum key exchange, and every build warned about it. Daygle builds
    with ring, as `daygle-dns-dot` `cert.rs` does, until it moves to aws-lc-rs.
    Drop this once upstream handles the deprecation.

12. **One query's cached response can be dropped from the recursor**
    (`hickory-resolver` `recursor/mod.rs`, `recursor/handle.rs`).
    `Recursor::clear_query_cache` removes the response for one query from
    the validated and raw response caches, as `Resolver::clear_lookup_cache`
    does for a forwarding resolver. A prefetch refresh calls it first:
    `resolve` otherwise returns the still-valid cached entry and the refresh
    changes nothing. Checked by `prefetch_refreshes_reach_the_upstream` in
    `crates/daygle-dns/tests/integration/recursive_outcomes.rs` (forwarding) and
    `clearing_a_query_makes_the_recursor_ask_again` in
    `crates/daygle-dns-recursive/src/recursor/hierarchy_tests.rs`.

## Upgrading hickory

Bump the version in the workspace `Cargo.toml`, replace each directory here
with the new release's sources (from `~/.cargo/registry/src/`), and re-apply
the changes listed above (or drop the ones upstream has adopted). The tests
named above check that each still holds.
