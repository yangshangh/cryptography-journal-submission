// Local cost model of a common binary-selection proof with a separate range proof.
// No deployment, distributed signing, or security claim for the composition.
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{Field, One, Zero};
use ark_secp256k1::{Affine, Fr, Projective};
use ark_serialize::CanonicalSerialize;
use ark_std::{
    rand::{rngs::StdRng, SeedableRng},
    UniformRand,
};
use bulletproofs::{
    ipa::InnerProductProtocol,
    structs::{InnerProductParam, InnerProductProof},
};
use ringsignature::{
    commitment::pedersen::PedersenCommitmentScheme,
    ringsig::{
        linked, protocol_compressed,
        structs::{LogarithmicRingSignature, RingSignatureParams},
    },
};
use std::time::Instant;
use toolbox::{
    sigma::{transcript::ProofTranscript, SigmaProtocol},
    vec::{generate_powers, inner_product},
};
const PARAMETER_SETS: usize = 3;
const M: usize = 8;
type P = Projective;
type F = Fr;
type Tr = ProofTranscript<F>;
type Ipa = InnerProductProtocol<P>;
type Ip = InnerProductProof<P>;
type Linked = linked::RingSignatureScheme<P>;
type Inverse = protocol_compressed::RingSignatureScheme<P>;
type Core = LogarithmicRingSignature<P>;
struct Bases {
    g: Vec<Affine>,
    h: Vec<Affine>,
    v: P,
    u: P,
}
struct Range {
    points: [P; 4],
    responses: [F; 3],
    ip: Ip,
}
fn msm(b: &[Affine], s: &[F]) -> P {
    P::msm(b, s).unwrap()
}
fn powers() -> Vec<F> {
    let mut w = generate_powers(F::from(2u64), M);
    w[7] = F::zero();
    w
}
fn outer_bytes(c: &Core, linked: bool) -> Vec<u8> {
    let mut data = Vec::new();
    let o = &c.openings;
    for a in &c.commitments {
        a.into_affine().serialize_compressed(&mut data).unwrap()
    }
    if !linked {
        o.mu_2.serialize_compressed(&mut data).unwrap()
    }
    for s in [o.fs, o.hat_t, o.taux, o.mu_1] {
        s.serialize_compressed(&mut data).unwrap()
    }
    add_ip(&mut data, &c.compression_proof);
    data
}
fn add_ip(data: &mut Vec<u8>, ip: &Ip) {
    for a in ip.vec_L.iter().chain(&ip.vec_R) {
        a.serialize_compressed(&mut *data).unwrap()
    }
    for s in [ip.a, ip.b] {
        s.serialize_compressed(&mut *data).unwrap()
    }
}
fn range_bytes(r: &Range) -> usize {
    let mut data = Vec::new();
    for a in r.points {
        a.into_affine().serialize_compressed(&mut data).unwrap()
    }
    for s in r.responses {
        s.serialize_compressed(&mut data).unwrap()
    }
    add_ip(&mut data, &r.ip);
    data.len()
}
fn challenge(t: &mut Tr, label: &'static [u8]) -> F {
    t.get_and_append_nonzero_challenge(label).unwrap()
}
fn prefix(p: &RingSignatureParams<P>, b: &Bases, c: &Core, a: P, s: P) -> (Tr, Vec<F>, F) {
    let mut t = Tr::new(b"separate-seven-bit-count-v1");
    t.append_message(b"message", p.message.as_bytes()).unwrap();
    t.append_serializable_element(b"ring", &p.vec_pk).unwrap();
    for base in &p.com_parameters {
        t.append_serializable_element(b"blind", &base.generator)
            .unwrap();
        t.append_serializable_element(b"bases", &base.vec_gen)
            .unwrap()
    }
    t.append_serializable_element(b"range G", &b.g).unwrap();
    t.append_serializable_element(b"range H", &b.h).unwrap();
    t.append_message(b"core including V", &outer_bytes(c, true))
        .unwrap();
    t.append_serializable_element(b"A S", &[a, s]).unwrap();
    let y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");
    (t, generate_powers(y, M), z)
}
fn ipa_basis(b: &Bases, y: &[F], t: &mut Tr, resp: &[F; 3]) -> (InnerProductParam<P>, F) {
    t.append_serializable_element(b"t tau mu", resp).unwrap();
    let u = (b.v * challenge(t, b"ipa u")).into_affine();
    (
        InnerProductParam {
            vec_G: b.g.clone(),
            vec_H: b.h.clone(),
            u,
            factors_G: vec![F::one(); M],
            factors_H: y.iter().map(|a| a.inverse().unwrap()).collect(),
        },
        challenge(t, b"ipa context"),
    )
}
fn range_prove(
    rng: &mut StdRng,
    p: &RingSignatureParams<P>,
    b: &Bases,
    c: &Core,
    value: usize,
    gamma: F,
) -> Range {
    assert!(value < 128);
    let bits: Vec<_> = (0..M).map(|i| F::from(((value >> i) & 1) as u64)).collect();
    let minus: Vec<_> = bits.iter().map(|a| *a - F::one()).collect();
    let l1: Vec<_> = (0..M).map(|_| F::rand(rng)).collect();
    let mask: Vec<_> = (0..M).map(|_| F::rand(rng)).collect();
    let alpha = F::rand(rng);
    let beta = F::rand(rng);
    let a = msm(&b.g, &bits) + msm(&b.h, &minus) + b.u * alpha;
    let s = msm(&b.g, &l1) + msm(&b.h, &mask) + b.u * beta;
    let (mut t, y, z) = prefix(p, b, c, a, s);
    let w = powers();
    let z2 = z * z;
    let l0 = bits.iter().map(|v| *v - z).collect::<Vec<_>>();
    let r0 = (0..M)
        .map(|i| y[i] * (minus[i] + z) + z2 * w[i])
        .collect::<Vec<_>>();
    let r1 = (0..M).map(|i| y[i] * mask[i]).collect::<Vec<_>>();
    let e1 = F::rand(rng);
    let e2 = F::rand(rng);
    let t1 = b.v * (inner_product(&l1, &r0) + inner_product(&l0, &r1)) + b.u * e1;
    let t2 = b.v * inner_product(&l1, &r1) + b.u * e2;
    t.append_serializable_element(b"T", &[t1, t2]).unwrap();
    let x = challenge(&mut t, b"x");
    let l = (0..M).map(|i| l0[i] + x * l1[i]).collect::<Vec<_>>();
    let r = (0..M).map(|i| r0[i] + x * r1[i]).collect::<Vec<_>>();
    let responses = [
        inner_product(&l, &r),
        z2 * gamma + x * e1 + x * x * e2,
        alpha + x * beta,
    ];
    let (bases, ctx) = ipa_basis(b, &y, &mut t, &responses);
    let ip = Ipa::prove_with_context(&bases, l, r, ctx).unwrap();
    Range {
        points: [a, s, t1, t2],
        responses,
        ip,
    }
}
fn range_verify(p: &RingSignatureParams<P>, b: &Bases, c: &Core, r: &Range) {
    let [a, s, t1, t2] = r.points;
    let [hat, tau, mu] = r.responses;
    let (mut t, y, z) = prefix(p, b, c, a, s);
    let w = powers();
    let z2 = z * z;
    t.append_serializable_element(b"T", &[t1, t2]).unwrap();
    let x = challenge(&mut t, b"x");
    let delta = (z - z2) * y.iter().sum::<F>() - z * z2 * w.iter().sum::<F>();
    assert_eq!(
        b.v * (hat - delta) + b.u * tau,
        c.commitments[5] * z2 + t1 * x + t2 * (x * x)
    );
    let (bases, ctx) = ipa_basis(b, &y, &mut t, &r.responses);
    let coefs: Vec<_> = (0..M).map(|i| z + z2 * w[i] * bases.factors_H[i]).collect();
    let target = a + s * x + msm(&b.g, &[-z; M]) + msm(&b.h, &coefs) - b.u * mu + bases.u * hat;
    Ipa::verify_with_context(M, target, &bases, &r.ip, ctx).unwrap();
}
fn main() {
    let mut setup = StdRng::from_seed([71; 32]);
    let mut r = [StdRng::from_seed([72; 32]), StdRng::from_seed([73; 32])];
    assert_eq!(powers().iter().sum::<F>(), F::from(127u64));
    println!("round,position,N,k,arm,prove_ns,verify_ns,bytes");
    for k in [1, 128, 4] {
        let (p, w) = build_case(&mut setup, 128, k, "Shared authorization".to_string());
        let b = Bases {
            g: (0..M).map(|_| Affine::rand(&mut setup)).collect(),
            h: (0..M).map(|_| Affine::rand(&mut setup)).collect(),
            v: p.com_parameters[1].generator,
            u: p.com_parameters[0].generator,
        };
        for round in -4i32..(if k == 4 { 30 } else { -3 }) {
            for pos in 0..2 {
                let arm = (round + pos).rem_euclid(2) as usize;
                let rng = &mut r[arm];
                let start = Instant::now();
                let (pt, vt, len) = if arm == 0 {
                    let c = Inverse::prove(rng, &p, &w).unwrap();
                    let pt = start.elapsed();
                    let now = Instant::now();
                    assert!(Inverse::verify(&p, &c).unwrap());
                    let vt = now.elapsed();
                    (pt, vt, outer_bytes(&c, false).len())
                } else {
                    let mut c = Linked::prove(rng, &p, &w).unwrap();
                    let gamma = std::mem::take(&mut c.openings.mu_2);
                    let value = w[k..].iter().filter(|v| v.is_one()).count() - 1;
                    let rp = range_prove(rng, &p, &b, &c, value, gamma);
                    let pt = start.elapsed();
                    let now = Instant::now();
                    assert!(Linked::verify(&p, &c).unwrap());
                    range_verify(&p, &b, &c, &rp);
                    let vt = now.elapsed();
                    assert_eq!(
                        c.commitments[5],
                        b.v * F::from((k - 1) as u64) + b.u * gamma
                    );
                    assert_eq!(range_bytes(&rp), 490);
                    (pt, vt, outer_bytes(&c, true).len() + range_bytes(&rp))
                };
                assert_eq!(len, [851, 1342][arm]);
                if k == 4 {
                    println!(
                        "{round},{pos},128,{k},{},{},{},{len}",
                        ["inverse", "linked-range"][arm],
                        pt.as_nanos(),
                        vt.as_nanos()
                    )
                }
            }
        }
    }
}
