#!/usr/bin/env python3
"""QROM Fiat-Shamir loss tables for multi-round public-coin arguments.

DFM20 (Don, Fehr, Majenz; CRYPTO 2020) Cor. 13: eps_FS <= (2Q+mu+1)^(2mu)/mu! * (eps_Pi + mu!/|C|) for a
(2mu+1)-message protocol; DFM20 Thm 2: (2Q+1)^2 for Sigma-protocols; rewinding-extraction rate O(eps^3/Q^6)
(Don thesis, Table 1); GHHM21 Prop. 2 for QROM zero knowledge. Output: results/qrom_fs.txt.
"""
from math import log2, lgamma, log, sqrt
def l2fact(n): return lgamma(n+1)/log(2)
print("== DFM20 Cor.13 loss L(q,mu) = (2q+mu+1)^(2mu)/mu!  [bound: eps_FS <= L*(eps_Pi + mu!/|C|)]")
print("mu | log2 L @q=2^50 | log2 L @q=2^64 | (2q+1)^(2mu) @2^50 | @2^64")
for mu in (1,2,3,5,10,20):
    for q in (2**50, 2**64): pass
    a=2*mu*log2(2*2**50+mu+1)-l2fact(mu); b=2*mu*log2(2*2**64+mu+1)-l2fact(mu)
    c=2*mu*log2(2*2**50+1); d=2*mu*log2(2*2**64+1)
    print(f"{mu:3d} | {a:8.1f} | {b:8.1f} | {c:8.1f} | {d:8.1f}")
print()
print("== Required -log2(eps_Pi): (i) parity convention: bound <= 1 at Q (repo's '~50/~64 bits');")
print("   (ii) strict: bound <= 2^-lam at Q=2^lam (advantage 2^-50 at 2^50 queries)")
for mu in (1,3,5,10):
    a=2*mu*log2(2*2**50+mu+1)-l2fact(mu); b=2*mu*log2(2*2**64+mu+1)-l2fact(mu)
    print(f"mu={mu:2d}: (i) Q=2^50: {a:7.1f}  Q=2^64: {b:7.1f} | (ii) {a+50:7.1f} {b+64:7.1f} | per-round (eps_Pi/mu): +{log2(mu):.1f}")
print()
print("== Implied QROM 'bits' lam_Q = log2 Q* with L(Q*)*eps = 1 (time/advantage convention), DFM20:")
print("eps | mu=1 | mu=3 | mu=5 | mu=10")
for e in (100,128,192,256):
    row=[]
    for mu in (1,3,5,10):
        # solve 2mu*log2(2Q+mu+1) - log2 mu! = e  ->  log2(2Q) ~ (e+log2 mu!)/(2mu)
        x=(e+l2fact(mu))/(2*mu); row.append(x-1)
    print(f"2^-{e} | "+" | ".join(f"{r:5.1f}" for r in row))
print("  (for comparison, a mu-independent CMS19-style c*Q^2*eps lifting gives lam_Q ~ e/2: ", [e/2 for e in (100,128,192,256)],")")
print()
print("== Unruh rewinding + DFMS19 (Don thesis Table 1, 2-s => NIZK-PoK rate O(eps^3/q^6)): Adv_ext >= eps^3/q^6 (constants dropped)")
for q in (50,64):
    for adv in (128,):
        # eps <= q^2 * Adv^(1/3)
        print(f"q=2^{q}: eps_FS <= 2^{2*q - adv/3:.1f} given extractor-based MSIS advantage <= 2^-{adv} (vacuous if >= 0)")
print()
print("== ZK in QROM: GHHM21 Prop.2: |diff| <= (3R/2) sqrt(q p_max). Required min-entropy H of the reprogrammed input:")
for R in (1, 2**20, 2**30):
    for q,lam in ((2**50,50),(2**64,64),(2**64,128)):
        H = 2*(log2(1.5*R)+0.5*log2(q)+lam)
        print(f"R=2^{log2(R):.0f} q=2^{log2(q):.0f} target 2^-{lam}: H_min >= {H:.1f} bits")
print()
print("== BBD+23 Thm 2 extra terms (signature CMA->NMA; INFERENCE: proof oracle ~ signing oracle), eps=2^-H, p=1-1/M")
def bbd(qS,qH,H,M):
    e=2.0**-H; one_m_p=1.0/M
    t1=2*qS*sqrt(e)/one_m_p*sqrt(qH+1+qS/one_m_p); t2=2*(qH+1)*sqrt(qS*e/one_m_p)
    return log2(t1), log2(t2)
for H in (256,320,512,1024):
    for qS in (1,2**30):
        t1,t2=bbd(qS,2**64,H,4)
        print(f"H={H} qS=2^{log2(qS):.0f} qH=2^64 M=4: term1=2^{t1:.1f} term2=2^{t2:.1f}")
