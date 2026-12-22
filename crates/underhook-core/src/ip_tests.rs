use super::*;

#[test]
fn asn_table_handles_nested_overlapping_v4_cidrs() {
    let mut table = AsnRangeTable::new();
    // /16 parent (AS100) containing a /24 child (AS200) and a /32 grandchild (AS300)
    assert!(table.insert_cidr("10.20.0.0/16", 100, Some("Parent".into())));
    assert!(table.insert_cidr("10.20.5.0/24", 200, Some("Child".into())));
    assert!(table.insert_cidr("10.20.5.42/32", 300, Some("Leaf".into())));
    // Child sharing start boundary with parent (/16 starts at 10.20.0.0)
    assert!(table.insert_cidr("10.20.0.0/24", 201, Some("StartChild".into())));
    // Child sharing end boundary with parent (/16 ends at 10.20.255.255)
    assert!(table.insert_cidr("10.20.255.0/24", 202, Some("EndChild".into())));
    table.finalize();

    // Start boundary child
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 0, 1)),
        Some((201, Some("StartChild")))
    );
    // Parent between start child and middle child
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 1, 1)),
        Some((100, Some("Parent")))
    );
    // Middle /24 child before /32 leaf
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 5, 41)),
        Some((200, Some("Child")))
    );
    // /32 leaf wins over /24 and /16
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 5, 42)),
        Some((300, Some("Leaf")))
    );
    // /24 child resumes immediately after /32 leaf
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 5, 43)),
        Some((200, Some("Child")))
    );
    // Parent /16 resumes immediately after /24 child (regression for naive partition_point bug!)
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 6, 0)),
        Some((100, Some("Parent")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 254, 255)),
        Some((100, Some("Parent")))
    );
    // End boundary child
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 20, 255, 255)),
        Some((202, Some("EndChild")))
    );
    // Outside parent returns None
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 21, 0, 0)),
        None
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(10, 19, 255, 255)),
        None
    );
}

#[test]
fn asn_table_handles_nested_overlapping_v6_cidrs_and_max_boundary() {
    let mut table = AsnRangeTable::new();
    assert!(table.insert_cidr("2001:db8::/32", 64500, Some("V6Parent".into())));
    assert!(table.insert_cidr("2001:db8:1::/48", 64501, Some("V6Child".into())));
    assert!(table.insert_cidr("2001:db8:1:2::5/128", 64502, Some("V6Host".into())));
    // Boundary range ending at u128::MAX
    assert!(table.insert_cidr("ffff:ffff:ffff:ffff::/64", 64599, Some("V6Max".into())));
    assert!(table.insert_cidr(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        64600,
        Some("V6MaxLeaf".into()),
    ));
    table.finalize();

    // Before child
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        ])),
        Some((64500, Some("V6Parent")))
    );
    // Inside child before /128 host
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0x2001, 0x0db8, 1, 2, 0, 0, 0, 4
        ])),
        Some((64501, Some("V6Child")))
    );
    // Exact /128 host
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0x2001, 0x0db8, 1, 2, 0, 0, 0, 5
        ])),
        Some((64502, Some("V6Host")))
    );
    // Child resumes after /128 host
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0x2001, 0x0db8, 1, 2, 0, 0, 0, 6
        ])),
        Some((64501, Some("V6Child")))
    );
    // Parent /32 resumes after /48 child
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0x2001, 0x0db8, 2, 0, 0, 0, 0, 1
        ])),
        Some((64500, Some("V6Parent")))
    );
    // Near and at u128::MAX (zero overflow!)
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xfffe
        ])),
        Some((64599, Some("V6Max")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v6_test([
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
        ])),
        Some((64600, Some("V6MaxLeaf")))
    );
}

#[test]
fn asn_table_handles_partial_overlaps_and_v4_zero_max_boundaries() {
    let mut table = AsnRangeTable::new();
    table.insert_range(
        AsnRangeTable::parse_v4_test(0, 0, 0, 0),
        AsnRangeTable::parse_v4_test(255, 255, 255, 255),
        1,
        Some("Default".into()),
    );
    table.insert_range(
        AsnRangeTable::parse_v4_test(192, 0, 2, 10),
        AsnRangeTable::parse_v4_test(192, 0, 2, 30),
        2,
        Some("Wide".into()),
    );
    table.insert_range(
        AsnRangeTable::parse_v4_test(192, 0, 2, 20),
        AsnRangeTable::parse_v4_test(192, 0, 2, 25),
        3,
        Some("Narrow".into()),
    );
    table.insert_range(
        AsnRangeTable::parse_v4_test(255, 255, 255, 255),
        AsnRangeTable::parse_v4_test(255, 255, 255, 255),
        4,
        Some("Max".into()),
    );
    table.finalize();

    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(0, 0, 0, 0)),
        Some((1, Some("Default")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(192, 0, 2, 15)),
        Some((2, Some("Wide")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(192, 0, 2, 22)),
        Some((3, Some("Narrow")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(192, 0, 2, 28)),
        Some((2, Some("Wide")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(192, 0, 2, 31)),
        Some((1, Some("Default")))
    );
    assert_eq!(
        table.lookup(AsnRangeTable::parse_v4_test(255, 255, 255, 255)),
        Some((4, Some("Max")))
    );
}

#[test]
fn bot_cidr_index_binary_search_handles_nested_v4_and_v6_and_has_bot() {
    let mut idx = BotCidrIndex::new();
    assert!(idx.insert(
        "66.249.64.0/19",
        "Googlebot".into(),
        "Search Engine Crawler".into()
    ));
    // More specific /24 inside /19
    assert!(idx.insert(
        "66.249.70.0/24",
        "AdsBot-Google".into(),
        "Advertising Crawler".into()
    ));
    assert!(idx.insert(
        "2001:4860:4801::/48",
        "Googlebot".into(),
        "Search Engine Crawler".into()
    ));
    assert!(idx.insert(
        "2001:4860:4801:10::/64",
        "GoogleOther".into(),
        "Search Engine Crawler".into()
    ));
    assert_eq!(idx.len(), 4);
    assert!(idx.has_bot("googlebot"));
    assert!(idx.has_bot("AdsBot-Google"));
    assert!(!idx.has_bot("GPTBot"));

    // Verify both before and after finalize() return identical most-specific results.
    for finalized in [false, true] {
        if finalized {
            idx.finalize();
        }
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 66, 4)),
            Some(("Googlebot", "Search Engine Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 70, 99)),
            Some(("AdsBot-Google", "Advertising Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 71, 1)),
            Some(("Googlebot", "Search Engine Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(203, 0, 113, 1)),
            None
        );

        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v6_test([
                0x2001, 0x4860, 0x4801, 0x0001, 0, 0, 0, 1
            ])),
            Some(("Googlebot", "Search Engine Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v6_test([
                0x2001, 0x4860, 0x4801, 0x0010, 0, 0, 0, 5
            ])),
            Some(("GoogleOther", "Search Engine Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v6_test([
                0x2001, 0x4860, 0x4801, 0x0011, 0, 0, 0, 1
            ])),
            Some(("Googlebot", "Search Engine Crawler"))
        );
    }
}

#[test]
fn incremental_re_finalization_preserves_original_prefix_precedence() {
    // Without retaining raw prefixes, splitting 10.20.0.0/16 around 10.20.1.0/24
    // would shrink the leading fragment 10.20.0.0/24 to width 255 and let the /16
    // falsely outrank a newly inserted /23 (width 511) on 10.20.0.x!
    let mut table = AsnRangeTable::new();
    assert!(table.insert_cidr("10.20.0.0/16", 100, Some("Parent16".into())));
    assert!(table.insert_cidr("10.20.1.0/24", 200, Some("Child24".into())));
    table.finalize();

    assert!(table.insert_cidr("10.20.0.0/23", 300, Some("Mid23".into())));
    for finalized in [false, true] {
        if finalized {
            table.finalize();
        }
        assert_eq!(
            table.lookup(AsnRangeTable::parse_v4_test(10, 20, 0, 5)),
            Some((300, Some("Mid23")))
        );
        assert_eq!(
            table.lookup(AsnRangeTable::parse_v4_test(10, 20, 1, 5)),
            Some((200, Some("Child24")))
        );
        assert_eq!(
            table.lookup(AsnRangeTable::parse_v4_test(10, 20, 2, 5)),
            Some((100, Some("Parent16")))
        );
    }

    // Same invariant for BotCidrIndex (IPv4 and IPv6).
    let mut idx = BotCidrIndex::new();
    assert!(idx.insert("66.249.0.0/16", "Googlebot".into(), "Search".into()));
    assert!(idx.insert("66.249.1.0/24", "AdsBot-Google".into(), "Ads".into()));
    idx.finalize();

    assert!(idx.insert("66.249.0.0/23", "GoogleOther".into(), "Crawler".into()));
    for finalized in [false, true] {
        if finalized {
            idx.finalize();
        }
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 0, 10)),
            Some(("GoogleOther", "Crawler"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 1, 10)),
            Some(("AdsBot-Google", "Ads"))
        );
        assert_eq!(
            idx.lookup(AsnRangeTable::parse_v4_test(66, 249, 2, 10)),
            Some(("Googlebot", "Search"))
        );
    }
}

#[test]
fn ipv4_mapped_ipv6_addresses_unwrap_for_bot_cidr_and_asn_lookups() {
    let mut table = AsnRangeTable::new();
    assert!(table.insert_cidr("1.2.3.0/24", 13335, Some("Cloudflare".into())));

    let mut idx = BotCidrIndex::new();
    assert!(idx.insert(
        "1.2.3.0/24",
        "Googlebot".into(),
        "Search Engine Crawler".into()
    ));

    let mapped: IpAddr = "::ffff:1.2.3.4".parse().expect("valid IPv4-mapped IPv6");
    assert!(mapped.is_ipv6());

    let prefix = CidrPrefix::parse("1.2.3.0/24").expect("valid v4 cidr");
    assert!(prefix.contains(mapped));

    for finalized in [false, true] {
        if finalized {
            table.finalize();
            idx.finalize();
        }
        assert_eq!(table.lookup(mapped), Some((13335, Some("Cloudflare"))));
        assert_eq!(
            idx.lookup(mapped),
            Some(("Googlebot", "Search Engine Crawler"))
        );
    }
}

#[test]
fn cidr_set_coalesces_overlapping_and_adjacent_prefixes_for_fast_lookup() {
    let cidrs = vec![
        "104.248.0.0/24".to_string(),
        "104.248.1.0/24".to_string(),
        "104.248.0.128/25".to_string(),
        "2604:a880:400::/48".to_string(),
        "2604:a880:401::/48".to_string(),
        "not-a-cidr".to_string(),
    ];
    let set = CidrSet::from_cidrs(&cidrs);
    assert_eq!(set.len(), 5);
    // Two adjacent /24s (and inner /25) collapse into 1 v4 interval; two adjacent /48s collapse into 1 v6 interval.
    assert_eq!(set.range_count(), 2);

    assert!(set.contains("104.248.0.1".parse().unwrap()));
    assert!(set.contains("104.248.1.255".parse().unwrap()));
    assert!(set.contains("::ffff:104.248.1.42".parse().unwrap()));
    assert!(!set.contains("104.248.2.0".parse().unwrap()));
    assert!(set.contains("2604:a880:400::1".parse().unwrap()));
    assert!(set.contains("2604:a880:401:ffff::1".parse().unwrap()));
    assert!(!set.contains("2604:a880:402::1".parse().unwrap()));
}

#[test]
fn subtract_and_decompose_ranges_are_exact_and_overflow_safe() {
    // Subtract a single /32 and a /25 out of a /24 and verify exact membership round-trip.
    let mut inc_v4 = vec![(
        u32::from(Ipv4Addr::new(104, 248, 10, 0)),
        u32::from(Ipv4Addr::new(104, 248, 10, 255)),
    )];
    coalesce_ranges_v4(&mut inc_v4);
    let mut exc_v4 = vec![
        (
            u32::from(Ipv4Addr::new(104, 248, 10, 0)),
            u32::from(Ipv4Addr::new(104, 248, 10, 0)),
        ),
        (
            u32::from(Ipv4Addr::new(104, 248, 10, 128)),
            u32::from(Ipv4Addr::new(104, 248, 10, 255)),
        ),
    ];
    coalesce_ranges_v4(&mut exc_v4);

    let diff = subtract_ranges_v4(&inc_v4, &exc_v4);
    assert_eq!(
        diff,
        vec![(
            u32::from(Ipv4Addr::new(104, 248, 10, 1)),
            u32::from(Ipv4Addr::new(104, 248, 10, 127)),
        )]
    );
    let mut parts = Vec::new();
    for (s, e) in diff {
        range_to_cidr_parts_v4(s, e, &mut parts);
    }
    let cidrs: Vec<String> = parts
        .into_iter()
        .map(|(net, len)| format!("{}/{len}", Ipv4Addr::from(net)))
        .collect();
    let rebuilt = CidrSet::from_cidrs(&cidrs);
    assert!(!rebuilt.contains("104.248.10.0".parse().unwrap()));
    assert!(rebuilt.contains("104.248.10.1".parse().unwrap()));
    assert!(rebuilt.contains("104.248.10.127".parse().unwrap()));
    assert!(!rebuilt.contains("104.248.10.128".parse().unwrap()));
    assert!(!rebuilt.contains("104.248.10.255".parse().unwrap()));

    // Boundary overflow check at 0 and MAX for both IPv4 and IPv6.
    let mut max_v4 = Vec::new();
    range_to_cidr_parts_v4(u32::MAX, u32::MAX, &mut max_v4);
    assert_eq!(max_v4, vec![(u32::MAX, 32)]);

    let mut all_v4 = Vec::new();
    range_to_cidr_parts_v4(0, u32::MAX, &mut all_v4);
    assert_eq!(all_v4, vec![(0, 0)]);

    let diff_v6 = subtract_ranges_v6(&[(0, u128::MAX)], &[(u128::MAX, u128::MAX)]);
    assert_eq!(diff_v6, vec![(0, u128::MAX - 1)]);
    let mut v6_parts = Vec::new();
    range_to_cidr_parts_v6(u128::MAX, u128::MAX, &mut v6_parts);
    assert_eq!(v6_parts, vec![(u128::MAX, 128)]);
}

#[test]
fn asn_range_table_exports_coalesced_ranges_for_target_asns() {
    let mut table = AsnRangeTable::new();
    assert!(table.insert_cidr("172.224.224.0/24", 36183, Some("Akamai Relay".into())));
    assert!(table.insert_cidr("172.224.225.0/24", 36183, Some("Akamai Relay".into())));
    assert!(table.insert_cidr("104.248.0.0/16", 14061, Some("DigitalOcean".into())));
    assert!(table.insert_cidr("2a09:bac0::/32", 13335, Some("Cloudflare WARP".into())));
    table.finalize();

    let relays: HashSet<u32> = [36183, 13335, 54113].into_iter().collect();
    let (v4, v6) = table.ranges_for_asns(&relays);
    assert_eq!(v4.len(), 1);
    assert_eq!(
        v4[0],
        (
            u32::from(Ipv4Addr::new(172, 224, 224, 0)),
            u32::from(Ipv4Addr::new(172, 224, 225, 255)),
        )
    );
    assert_eq!(v6.len(), 1);
}

#[test]
fn cidr_prefix_normalizes_ipv4_mapped_ipv6_cidrs() {
    let cidr = CidrPrefix::parse("::ffff:10.0.0.0/104").expect("valid IPv4-mapped CIDR");
    assert!(cidr.contains(parse_ip("10.1.2.3").unwrap()));
    assert!(cidr.contains(parse_ip("::ffff:10.1.2.3").unwrap()));
    assert!(cidr.contains(parse_ip("0:0:0:0:0:ffff:10.1.2.3").unwrap()));
    assert!(!cidr.contains(parse_ip("11.0.0.1").unwrap()));
    assert!(CidrPrefix::parse("::ffff:10.0.0.0/95").is_none());
    assert!(CidrPrefix::parse("::ffff:10.0.0.0/129").is_none());
}
