//! Integration-style unit tests for building and querying PtrHash with
//! random, regular, integer, and string keys, as well as streaming, sharding,
//! cloning, and optional serialization behavior. Some very large tests are
//! ignored by default.

use std::hint::black_box;

use super::*;
use crate::util::generate_keys32;

/// Construct the MPHF and test all keys are mapped to unique indices.
#[test]
fn construct_random() {
    #[allow(unused_mut)]
    let mut ns = vec![
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 30, 100, 300, 1000, 3000, 10_000, 30_000, 100_000,
    ];
    #[cfg(not(debug_assertions))]
    ns.extend_from_slice(&[1_000_000, 3_000_000, 10_000_000, 20_000_000, 30_000_000]);

    for n in (0..10).chain(ns) {
        eprintln!("RANDOM Testing n = {}", n);
        let keys = generate_keys32(n);
        let ptr_hash = DefaultPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_fast());
        let mut done = bitvec![0; n];
        for key in &keys {
            let idx = ptr_hash.index(&key);
            assert!(!done[idx]);
            done.set(idx, true);
        }
        let ptr_hash = FastPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_fast());
        let mut done = bitvec![0; ptr_hash.max_index()];
        for key in &keys {
            let idx = ptr_hash.index(key);
            assert!(!done[idx]);
            done.set(idx, true);
        }
        let ptr_hash =
            CompactPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_compact());
        let mut done = bitvec![0; n];
        for key in &keys {
            let idx = ptr_hash.index(key);
            assert!(!done[idx]);
            done.set(idx, true);
        }

        let ptr_hash = DefaultPtrHash::<MurmurHashInt,_>::new(&keys, PtrHashParams::default());
        let mut done = bitvec![0;n];
        for key in &keys {
            let idx = ptr_hash.index(key);
            assert!(!done[idx]);
            done.set(idx, true);
        }

        let ptr_hash = DefaultPtrHash::<XxHash32,_>::new(&keys, PtrHashParams::default());
        let mut done = bitvec![0;n];
        for key in &keys {
            let idx = ptr_hash.index(key);
            assert!(!done[idx]);
            done.set(idx, true);
        }
    }
}

/// Construct the MPHF and test all keys are mapped to unique indices.
#[test]
#[ignore = "large"]
fn test_1e9() {
    env_logger::init();
    let n = 1_000_000_000;
    eprintln!("RANDOM Testing n = {}", n);
    let keys = generate_keys32(n);

    let ptr_hash = DefaultPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_fast());
    let mut done = bitvec![0; n];
    for key in &keys {
        let idx = ptr_hash.index(key);
        assert!(!done[idx]);
        done.set(idx, true);
    }

    let ptr_hash = FastPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_fast());
    let mut done = bitvec![0; ptr_hash.max_index()];
    for key in &keys {
        let idx = ptr_hash.index(key);
        assert!(!done[idx]);
        done.set(idx, true);
    }

    let ptr_hash = CompactPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_compact());
    let mut done = bitvec![0; n];
    for key in &keys {
        let idx = ptr_hash.index(key);
        assert!(!done[idx]);
        done.set(idx, true);
    }
}

#[test]
#[ignore = "for benchmarking only"]
fn int_hash_speed() {
    let n = 10000000;
    let keys = (0..n as u32).map(|i| hash::C * i).collect::<Vec<_>>();
    let seed = black_box(132);

    let start = std::time::Instant::now();
    for k in &keys {
        black_box(FastIntHash::hash(k, seed));
    }
    eprintln!("Time {:?}", start.elapsed());

    let start = std::time::Instant::now();
    for k in &keys {
        black_box(StrongerIntHash::hash(k, seed));
    }
    eprintln!("Time {:?}", start.elapsed());

    let start = std::time::Instant::now();
    for k in &keys {
        black_box(Xxh3Int::hash(k, seed));
    }
    eprintln!("Time {:?}", start.elapsed());
}

/// Keys are multiples of 1, 2^26, and 10^9
#[test]
fn construct_multiples() {
    env_logger::init();
    for m in [1, 1 << 26, 1_000_000_000] {
        #[allow(unused_mut)]
        let mut ns = vec![
            0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 30, 100, 300, 1000, 3000, 10_000, 30_000,
            100_000,
        ];
        #[cfg(not(debug_assertions))]
        ns.extend_from_slice(&[1_000_000, 3_000_000, 10_000_000, 20_000_000, 30_000_000]);

        for n in ns {
            eprintln!("MULTIPLES OF {m} Testing n = {}", n);
            let mut keys = (0..n).map(|i| m * i).collect::<Vec<_>>();
            keys.sort();
            for i in 0..n.saturating_sub(1) as usize {
                if keys[i] >= keys[i + 1] {
                    keys[i + 1] = keys[i] + 1;
                }
            }
            let ptr_hash =
                DefaultPtrHash::<StrongerIntHash, _>::new(&keys, PtrHashParams::default_fast());
            let mut done = bitvec![0; n as usize];
            for key in keys {
                let idx = ptr_hash.index(&key);
                assert!(!done[idx]);
                done.set(idx, true);
            }
        }
    }
}

#[test]
fn index_stream() {
    for n in [2, 10, 100, 1000, 10_000, 100_000, 1_000_000] {
        let keys = generate_keys32(n);
        let ptr_hash = <DefaultPtrHash>::new(&keys, Default::default());
        let sum = ptr_hash.index_stream::<32, _>(&keys).sum::<usize>();
        assert_eq!(sum, (n * (n - 1)) / 2, "Failure for n = {n}");
    }
}

#[cfg(feature = "rayon")]
#[test]
fn new_par_iter() {
    let n = 100_000;
    let keys = generate_keys32(n);
    <PtrHash>::new_from_par_iter(n, keys.par_iter(), Default::default());
}

#[cfg(feature = "rayon")]
#[test]
#[cfg_attr(debug_assertions, ignore = "only run in release mode")]
fn in_memory_sharding() {
    let n = 1 << 25;
    let range = 0..n as u32;
    let keys = range.clone().into_par_iter();
    let ptr_hash = <CompactPtrHash<StrongerIntHash>>::new_from_par_iter(
        n,
        keys.clone(),
        PtrHashParams {
            keys_per_shard: 1 << 22,
            sharding: Sharding::Memory,
            ..PtrHashParams::default_compact()
        },
    );
    eprintln!("Checking duplicates...");
    let mut done = bitvec![0; n];
    for key in range {
        let idx = ptr_hash.index(&key);
        assert!(!done[idx]);
        done.set(idx, true);
    }
}

#[cfg(feature = "rayon")]
#[test]
#[cfg_attr(debug_assertions, ignore = "only run in release mode")]
fn on_disk_sharding() {
    let n = 1 << 25;
    let range = 0..n as u32;
    let keys = range.clone().into_par_iter();
    let ptr_hash = <CompactPtrHash<StrongerIntHash>>::new_from_par_iter(
        n,
        keys.clone(),
        PtrHashParams {
            keys_per_shard: 1 << 22,
            sharding: Sharding::Disk,
            ..PtrHashParams::default_compact()
        },
    );
    eprintln!("Checking duplicates...");
    let mut done = bitvec![0; n];
    for key in range {
        let idx = ptr_hash.index(&key);
        assert!(!done[idx]);
        done.set(idx, true);
    }
}

/// Test that sharded construction and queries work with more than 2^32 keys.
#[cfg(feature = "rayon")]
#[test]
#[ignore = "very slow"]
fn many_keys_memory() {
    let n = 1 << 24;
    let n_query = 1 << 20;
    let range = 0..n as u32;
    let keys = range.clone().into_par_iter();
    let ptr_hash = <CompactPtrHash<StrongerIntHash>>::new_from_par_iter(
        n,
        keys.clone(),
        PtrHashParams {
            keys_per_shard: 1 << 30,
            sharding: Sharding::Memory,
            ..PtrHashParams::default_compact()
        },
    );
    // Since running all queries is super slow, we only check a subset of them.
    // Although this doesn't completely check that there are no duplicate
    // mappings, by the birthday paradox we can be quite sure there are none
    // since we check way more than sqrt(n) of them.
    eprintln!("Checking duplicates...");
    let mut done = bitvec![0; n];
    for key in 0..n_query {
        let idx = ptr_hash.index(&key);
        assert!(!done[idx]);
        done.set(idx, true);
    }
}

/// Test that sharded construction and queries work with more than 2^32 keys.
#[cfg(feature = "rayon")]
#[test]
#[ignore = "very slow; writes 64GB to disk"]
fn many_keys_disk() {
    let n = 1 << 24;
    let n_query = 1 << 20;
    let range = 0..n as u32;
    let keys = range.clone().into_par_iter();
    let ptr_hash = <CompactPtrHash<StrongerIntHash>>::new_from_par_iter(
        n,
        keys.clone(),
        PtrHashParams {
            keys_per_shard: 1 << 30,
            sharding: Sharding::Disk,
            ..PtrHashParams::default_compact()
        },
    );
    // Since running all queries is super slow, we only check a subset of them.
    // Although this doesn't completely check that there are no duplicate
    // mappings, by the birthday paradox we can be quite sure there are none
    // since we check way more than sqrt(n) of them.
    eprintln!("Checking duplicates...");
    let mut done = bitvec![0; n];
    for key in 0..n_query {
        let idx = ptr_hash.index(&key);
        assert!(!done[idx]);
        done.set(idx, true);
    }
}

#[test]
fn ptr_hash_can_clone() {
    let ptr_hash = PtrHash::<_>::new(&[0, 1], PtrHashParams::default());

    // test succeeds if this compiles
    let _y = ptr_hash.clone();
}

#[test]
fn integer_key_types() {
    let h = PtrHash::<_>::new(&[0u8], PtrHashParams::default());
    h.index(&0u8);
    let h = PtrHash::<_>::new(&[0u16], PtrHashParams::default());
    h.index(&0u16);
    let h = PtrHash::<_>::new(&[0u32], PtrHashParams::default());
    h.index(&0u32);
    let h = PtrHash::<_>::new(&[0i8], PtrHashParams::default());
    h.index(&0i8);
    let h = PtrHash::<_>::new(&[0i16], PtrHashParams::default());
    h.index(&0i16);
    let h = PtrHash::<_>::new(&[0i32], PtrHashParams::default());
    h.index(&0i32);
}

#[test]
fn single_part() {
    let n = 1_000_000;
    let keys = util::generate_keys32(n);

    let params = PtrHashParams::default();

    let mphf = <PtrHash<u32, _, Vec<u32>, hash::FastIntHash, _, true, true>>::new(&keys, params);

    mphf.index(&0);
}

/// See https://github.com/RagnarGrootKoerkamp/PtrHash/issues/35
#[ignore = "Slow"]
#[test]
/*
fn remap_out_of_bounds() {
    let mut i: u64 = 0;
    let mut key = || {
        i += 1;
        let mut z = i.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let n: usize = 50_000;
    for _round in 0..500u64 {
        let keys: Vec<u64> = (0..n as u64).map(|_| key()).collect();
        let mph = <DefaultPtrHash>::new(&keys, PtrHashParams::default());

        for _i in 0..4_000_000 {
            mph.index(&key());
        }
    }
}
*/

#[cfg(all(feature = "epserde", feature = "cacheline-ef"))]
#[ignore = "eps-cost deserializing CachelineEfVec is broken due to alignment issues."]
#[test]
fn epserde_cacheline_ef_round_trip() {
    use std::io::{Read, Seek, SeekFrom};

    use cacheline_ef::CachelineEfVec;
    use epserde::prelude::*;

    // FxHash does not implement epserde's traits, so use XXH3 as in the
    // epserde example. CachelineEfVec is the remapping structure under test.
    type CachelineEfPtrHash =
        PtrHash<u32, bucket_fn::Linear, CachelineEfVec, hash::Xxh3Int, Vec<u8>>;

    let keys = generate_keys32(100);
    let mphf = CachelineEfPtrHash::new(&keys, PtrHashParams::default());
    let mut file = tempfile::tempfile().unwrap();

    unsafe { mphf.serialize(&mut file).unwrap() };
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut data = vec![];
    file.read_to_end(&mut data).unwrap();
    let deserialized = unsafe { CachelineEfPtrHash::deserialize_eps(&data).unwrap() };

    for key in keys {
        assert_eq!(deserialized.index(&key), mphf.index(&key));
    }
}
