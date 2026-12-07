// keccak-xN with N = 20; see ../keccak_xn/src/lib.nr.
global N: u32 = 20;
global M: u32 = N - 1;

fn main(msgs: [[u32; 32]; N], sel: [[bool; 4]; M], root: pub [u64; 4]) {
    keccak_xn::keccak_xn(msgs, sel, root);
}
