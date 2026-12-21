// Append to the archived GK15 implementation, with the inverse case builder below.
use ringsignature::commitment::pedersen::PedersenCommitmentScheme;
use ringsignature::ringsig::protocol_compressed::RingSignatureScheme;
use ringsignature::ringsig::structs::RingSignatureParams;
use toolbox::sigma::SigmaProtocol;
use ark_std::rand::rngs::StdRng;
use ark_ec::AffineRepr;
type Ring=RingSignatureScheme<Projective>;
const PARAMETER_SETS:usize=3;
fn main(){
    let mut setup=StdRng::from_seed([0x31;32]);
    let mut rng=[StdRng::from_seed([0x32;32]),StdRng::from_seed([0x33;32]),StdRng::from_seed([0x34;32])];
    let n=128;
    let (p,w)=build_case(&mut setup,n,4,"One public authorization".to_string());
    let index=w[4..].iter().position(|x|x.is_one()).unwrap();
    let mut single=vec![Fr::zero();n+1]; single[0]=w[0]; single[1+index]=Fr::one();
    let mut p1=p.clone(); p1.num_witness=single.len();
    let gk=GroupParams{a:random_nonzero_point(&mut setup),b:p.com_parameters[2].vec_gen[0].into_group(),y:random_nonzero_point(&mut setup)};
    let list=p.vec_pk.iter().map(|pt|pt.into_group()).collect::<Vec<_>>();
    let wit=Witness{index,opening:w[0]}; assert_eq!(list[index],gk.b*wit.opening);
    let msg=p.message.as_bytes();
    // Untimed negative control with an independent test RNG, before warmup.
    let mut control=StdRng::from_seed([0x45;32]);
    let valid=Ring::prove(&mut control,&p1,&single).unwrap();
    assert!(Ring::verify(&p1,&valid).unwrap());
    let mut changed=p1.clone(); changed.message.push('!');
    assert!(!Ring::verify(&changed,&valid).unwrap_or(false));
    println!("round,position,scheme,prove_ns,verify_ns,bytes");
    for round in -6i32..30 {
        let orders=[[0,1,2],[1,2,0],[2,0,1],[2,1,0],[1,0,2],[0,2,1]];
        for (pos,j) in orders[(round+6) as usize%6].into_iter().enumerate(){
            let (pt,vt,bytes)=if j==0 {
                let start=Instant::now(); let proof=prove(&mut rng[j],&gk,&list,&wit,msg); let pt=start.elapsed();
                let start=Instant::now(); assert!(verify(&gk,&list,msg,&proof));let vt=start.elapsed();
                (pt,vt,proof_size_bytes(&proof))
            } else {
                let (par,ww)=if j==1 {(&p1,&single)} else {(&p,&w)};
                let start=Instant::now(); let proof=Ring::prove(&mut rng[j],par,ww).unwrap();let pt=start.elapsed();
                let start=Instant::now(); assert!(Ring::verify(par,&proof).unwrap());let vt=start.elapsed();
                let mut enc=Vec::new();
                for c in &proof.commitments {c.into_affine().serialize_compressed(&mut enc).unwrap();}
                let ip=&proof.compression_proof;
                for c in ip.vec_L.iter().chain(&ip.vec_R){c.serialize_compressed(&mut enc).unwrap();}
                let o=&proof.openings;
                for a in [o.mu_2,o.fs,o.hat_t,o.taux,o.mu_1,ip.a,ip.b]{a.serialize_compressed(&mut enc).unwrap();}
                (pt,vt,enc.len())
            };
            assert_eq!(bytes,if j==0 {1628}else{851});
            println!("{round},{pos},{},{},{},{bytes}",["GK15-1","inverse-1","inverse-4"][j],pt.as_nanos(),vt.as_nanos());
        }
    }
}
