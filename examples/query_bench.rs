//! Benchmarks query throughput for the fast, default, and compact PtrHash
//! configurations at several input sizes. It compares identity hashing on
//! random integer keys with the library's fast integer hasher.
// FIXME: Restrict this benchmark project to 32-bit u32 keys and Murmur32 only.

use ptr_hash::{
    CompactPtrHash, DefaultPtrHash, FastPtrHash, PtrHashParams,
    hash::{FastIntHash, NoHash, Murmur32, XxHash32},
    util::generate_keys64,
};
// FIXME: Remove 64-bit PtrHash variants and hash types; expose/use Murmur32 for u32 only.
use std::hint::black_box;
// TODO: Keep only u32 key generation when restricting the project to 32-bit keys.
use ptr_hash::util::generate_keys32;

fn time(n: usize, name: &str, f: impl FnOnce()) {
    let start = std::time::Instant::now();
    f();
    let time = start.elapsed().as_secs_f64() / n as f64 * 1e9;
    eprintln!("{name:<40}: {time:.1} ns/key");
}

fn main() {
    env_logger::init();
    for n in [100_000, 1_000_000/*, 10_000_000, 100_000_000*/] {
        eprintln!("Testing n = {}", n);
        // FIXME: Remove this 64-bit key benchmark path for a u32-only project.
        let keys = generate_keys64(n);

        // FIXME: Remove 64-bit-only NoHash/FastPtrHash benchmark variants.
        let ptr_hash = FastPtrHash::<NoHash, _>::new(&keys, PtrHashParams::default_fast());
        time(n, "FastPtrHash<NoHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // FIXME: Remove 64-bit-only NoHash/DefaultPtrHash benchmark variants.
        let ptr_hash = DefaultPtrHash::<NoHash, _>::new(&keys, PtrHashParams::default());
        time(n, "DefaultPtrHash<NoHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // FIXME: Remove 64-bit-only NoHash/CompactPtrHash benchmark variants.
        let ptr_hash = CompactPtrHash::<NoHash, _>::new(&keys, PtrHashParams::default_compact());
        time(n, "CompactPtrHash<NoHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // FIXME: Remove 64-bit-only FastIntHash/FastPtrHash benchmark variants.
        let ptr_hash = FastPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_fast());
        time(n, "FastPtrHash<FxHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // FIXME: Remove 64-bit-only FastIntHash/DefaultPtrHash benchmark variants.
        let ptr_hash = DefaultPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default());
        time(n, "DefaultPtrHash<FxHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // FIXME: Remove 64-bit-only FastIntHash/CompactPtrHash benchmark variants.
        let ptr_hash =
            CompactPtrHash::<FastIntHash, _>::new(&keys, PtrHashParams::default_compact());
        time(n, "CompactPtrHash<FxHash>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        // TODO: This is the retained u32-only key source.
        let keys = generate_keys32(n);

        // TODO: Retain Murmur32; make the PtrHash key and hasher types explicitly u32/Murmur32.
        let ptr_hash = DefaultPtrHash::<Murmur32, u32>::new(&keys, PtrHashParams::default());
        time(n, "DefaultPtrHash<Murmur32>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        let ptr_hash = DefaultPtrHash::<XxHash32, u32>::new(&keys, PtrHashParams::default());
        time(n, "DefaultPtrHash<XxHash32>", || {
            for key in &keys {
                black_box(ptr_hash.index(key));
            }
        });

        eprintln!();
    }
}
