use ark_ec::VariableBaseMSM;
use ark_secp256k1::{Affine, Fr, Projective};
use ark_std::{UniformRand, rand::{SeedableRng, rngs::StdRng}};
use bulletproofs::{ipa::InnerProductProtocol, structs::InnerProductParam};
use std::time::Instant;
use toolbox::vec::inner_product;
type Ipa = InnerProductProtocol<Projective>;
fn main() {
    let mut rng = StdRng::seed_from_u64(20261214);
    println!("round,position,dimension,prove_ns,verify_ns");
    for round in -4i32..30 {
        let points: Vec<_> = (0..513).map(|_| Affine::rand(&mut rng)).collect();
        let scalars: Vec<_> = (0..513).map(|_| Fr::rand(&mut rng)).collect();
        let binding=scalars[512];
        let order = if round%2==0 {[128,256]} else {[256,128]};
        for (pos,n) in order.into_iter().enumerate() {
            let a=scalars[..n].to_vec();
            let b=scalars[256..256+n].to_vec();
            let p=InnerProductParam::<Projective>{vec_G:points[..n].to_vec(),vec_H:points[256..256+n].to_vec(),u:points[512],factors_G:vec![Fr::from(1u64);n],factors_H:vec![Fr::from(1u64);n]};
            let target=Projective::msm(&p.vec_G,&a).unwrap()+Projective::msm(&p.vec_H,&b).unwrap()+p.u*inner_product(&a,&b);
            let t=Instant::now();
            let proof=Ipa::prove_with_context(&p,a,b,binding).unwrap();
            let prove=t.elapsed().as_nanos();
            let t=Instant::now();
            Ipa::verify_with_context(n,target,&p,&proof,binding).unwrap();
            let verify=t.elapsed().as_nanos();
            println!("{round},{pos},{n},{prove},{verify}");
        }
    }
}
