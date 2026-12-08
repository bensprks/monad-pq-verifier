// Exhaustive check of the little-endian canonical test used by `checkCalldataFieldsLE`:
// for every 32-bit lane `y` (4 little-endian bytes read big-endian), `rot8(y) >= P` iff `bswap(y) >= P`,
// and the SWAR lane test `((v & 0xffffffff) + (2^32 - P)) & 2^32 != 0` iff `v >= P`.
const P: u64 = 0x7f000001;
fn main() {
    let mut bad = 0u64;
    for y in 0u64..(1u64 << 32) {
        let y32 = y as u32;
        let rot = y32.rotate_right(8) as u64;
        let val = y32.swap_bytes() as u64;
        let swar = ((rot & 0xffffffff) + 0x80ffffff) & 0x100000000 != 0;
        if (rot >= P) != (val >= P) || swar != (val >= P) {
            bad += 1;
        }
    }
    println!("checked 2^32 lanes, mismatches: {bad}");
    assert_eq!(bad, 0);
}
