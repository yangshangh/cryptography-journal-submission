// Paired verification benchmark comparing the archived multi-MSM verifier
// against a fully fused single-MSM verifier on identical proofs.
use std::time::Instant;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{batch_inversion, Field, One, PrimeField, Zero};
use ark_secp256k1::{Fr, Projective};
use ark_serialize::CanonicalSerialize;
use ark_std::{
    rand::{rngs::StdRng, Rng, SeedableRng},
    UniformRand,
};

use ringsignature::commitment::pedersen::PedersenCommitmentScheme;
use ringsignature::ringsig::protocol_compressed::RingSignatureScheme;
use ringsignature::ringsig::structs::{LogarithmicRingSignature, RingSignatureParams};
use toolbox::errors::SigmaErrors;
use toolbox::sigma::{transcript::ProofTranscript, SigmaProtocol};
use toolbox::vec::{generate_powers, inner_product};

type Ring = RingSignatureScheme<Projective>;
const PARAMETER_SETS: usize = 3;
const CASES: &[(usize, usize)] = &[(128, 4), (256, 4), (512, 4), (1024, 4)];
const WARMUPS: i32 = 4;
const REPETITIONS: i32 = 30;

fn compressed_encoding<C: CurveGroup>(point: &C::Affine) -> Result<Vec<u8>, SigmaErrors> {
    let mut encoded = Vec::new();
    point.serialize_compressed(&mut encoded)?;
    Ok(encoded)
}

fn validate_canonical_ring<C: CurveGroup>(ring: &[C::Affine]) -> Result<(), SigmaErrors> {
    let mut previous: Option<Vec<u8>> = None;
    for point in ring {
        if point.is_zero() {
            return Err(SigmaErrors::InvalidParameters(
                "public ring contains the identity element".to_string(),
            ));
        }
        let encoded = compressed_encoding::<C>(point)?;
        if previous.as_ref().is_some_and(|value| value >= &encoded) {
            return Err(SigmaErrors::InvalidParameters(
                "public ring must be strictly sorted by compressed encoding and contain no duplicates"
                    .to_string(),
            ));
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn initialize_transcript<C: CurveGroup>(
    params: &RingSignatureParams<C>,
) -> Result<ProofTranscript<C::ScalarField>, SigmaErrors> {
    let mut transcript = ProofTranscript::<C::ScalarField>::new(b"SEU-AMRS-v2");
    transcript.append_message(b"ring size", &params.num_pub_inputs.to_le_bytes())?;
    for parameter in &params.com_parameters {
        transcript.append_serializable_element(b"parameter blinding base", &parameter.generator)?;
        transcript.append_serializable_element(b"parameter vector bases", &parameter.vec_gen)?;
    }
    transcript.append_serializable_element(b"canonical public ring", &params.vec_pk)?;
    transcript.append_message(b"message", params.message.as_bytes())?;
    Ok(transcript)
}

fn first_layer_challenges<F: PrimeField>(
    transcript: &mut ProofTranscript<F>,
) -> Result<(F, F, F), SigmaErrors> {
    let prefix = transcript.clone();
    let mut y_transcript = prefix.clone();
    let y = y_transcript.get_and_append_nonzero_challenge(b"challenge omega seed")?;

    let mut z_transcript = prefix.clone();
    let z = loop {
        let candidate = z_transcript.get_and_append_challenge(b"challenge z")?;
        if !candidate.is_zero() && !candidate.is_one() {
            break candidate;
        }
    };

    let mut lambda_transcript = prefix;
    let lambda = lambda_transcript.get_and_append_nonzero_challenge(b"challenge lambda")?;

    transcript.append_field_element(b"accepted omega seed", &y)?;
    transcript.append_field_element(b"accepted z", &z)?;
    transcript.append_field_element(b"accepted lambda", &lambda)?;
    Ok((y, z, lambda))
}

/// Fully fused single-MSM verifier for the inverse-constrained compressed ring signature.
/// Folds derived bases, target commitment C_IPA, IPA verification, and Check (V1)
/// (weighted by fresh verifier randomness) into a single multi-scalar multiplication
/// of size 3N + 2*log2(N) + 9 over the original group elements.
fn verify_single_msm<C: CurveGroup, R: Rng>(
    params: &RingSignatureParams<C>,
    proof: &LogarithmicRingSignature<C>,
    rng: &mut R,
) -> Result<bool, SigmaErrors> {
    let n = params.num_pub_inputs;
    if n == 0
        || !n.is_power_of_two()
        || params.vec_pk.len() != n
        || params.com_parameters.len() != 3
        || proof.commitments.len() != 5
    {
        return Err(SigmaErrors::InvalidProof(
            "invalid ring parameters or optimized proof shape".to_string(),
        ));
    }
    validate_canonical_ring::<C>(&params.vec_pk)?;

    let ip = &proof.compression_proof;
    let log_n = ip.vec_L.len();
    if log_n >= 32 || ip.vec_R.len() != log_n || n != (1usize << log_n) {
        return Err(SigmaErrors::InvalidProof(
            "incorrect IPA proof length".to_string(),
        ));
    }

    let param_g_u = &params.com_parameters[0];
    let param_h_v = &params.com_parameters[1];
    let param_key = &params.com_parameters[2];
    if param_g_u.vec_gen.len() != n || param_h_v.vec_gen.len() != n || param_key.vec_gen.is_empty()
    {
        return Err(SigmaErrors::InvalidParameters(
            "mismatched generator vector length".to_string(),
        ));
    }

    let com_a = proof.commitments[0];
    let com_s = proof.commitments[1];
    let com_e = proof.commitments[2];
    let com_t1 = proof.commitments[3];
    let com_t2 = proof.commitments[4];
    let openings = &proof.openings;

    // 1. Reconstruct outer transcript challenges.
    let mut transcript = initialize_transcript::<C>(params)?;
    transcript.append_serializable_element(b"commitment A", &[com_a])?;
    let (y, z, lambda) = first_layer_challenges(&mut transcript)?;
    transcript
        .append_serializable_element(b"outer commitments", &[com_s, com_e, com_t1, com_t2])?;
    let x = transcript.get_and_append_nonzero_challenge(b"challenge x")?;
    transcript.append_serializable_element(
        b"outer responses",
        &[
            openings.mu_2,
            openings.fs,
            openings.hat_t,
            openings.taux,
            openings.mu_1,
        ],
    )?;
    let kappa = transcript.get_and_append_nonzero_challenge(b"challenge kappa")?;
    let ipa_binding = transcript.get_and_append_challenge(b"IPA transcript binding")?;

    // 2. Reconstruct IPA transcript challenges.
    let mut ipa_transcript = ProofTranscript::<C::ScalarField>::new(b"RingSignature");
    ipa_transcript.append_field_element(b"outer transcript binding", &ipa_binding)?;
    ipa_transcript.append_field_element(b"IPAsize", &C::ScalarField::from(n as u128))?;

    let mut challenges = Vec::with_capacity(log_n);
    for i in 0..log_n {
        ipa_transcript.append_serializable_element(
            b"commitments L, R",
            &[ip.vec_L[i], ip.vec_R[i]],
        )?;
        let u_j = ipa_transcript.get_and_append_nonzero_challenge(b"challenge")?;
        challenges.push(u_j);
    }

    // 3. Batch-invert omega and IPA challenges together.
    let omega = generate_powers(y, n);
    let mut to_invert = Vec::with_capacity(n + log_n);
    to_invert.extend_from_slice(&omega);
    to_invert.extend_from_slice(&challenges);
    batch_inversion(&mut to_invert);
    let omega_inv = &to_invert[..n];
    let challenges_inv = &to_invert[n..];

    let mut challenges_sq = Vec::with_capacity(log_n);
    let mut challenges_inv_sq = Vec::with_capacity(log_n);
    let mut all_inv = C::ScalarField::one();
    for j in 0..log_n {
        challenges_sq.push(challenges[j].square());
        challenges_inv_sq.push(challenges_inv[j].square());
        all_inv *= challenges_inv[j];
    }

    // Compute IPA folding scalars s_i = vec_box[i].
    let mut vec_box = Vec::with_capacity(n);
    vec_box.push(all_inv);
    let mut sum_s = all_inv;
    for i in 1..n {
        let log_i = (32 - 1 - (i as u32).leading_zeros()) as usize;
        let step = 1usize << log_i;
        let val = vec_box[i - step] * challenges_sq[log_n - 1 - log_i];
        vec_box.push(val);
        sum_s += val;
    }

    // Fresh verifier randomness to fold Check (V1) into the single MSM.
    let w_v1 = loop {
        let candidate = C::ScalarField::rand(rng);
        if !candidate.is_zero() {
            break candidate;
        }
    };

    let ones = vec![C::ScalarField::one(); n];
    let delta = (z - z.square()) * inner_product(&omega, &ones) + lambda;
    let n_scalar = C::ScalarField::from(n as u128);

    // 4. Assemble one MSM of size 3N + 2*log_n + 9.
    let total_len = 3 * n + 2 * log_n + 9;
    let mut bases = Vec::with_capacity(total_len);
    let mut scalars = Vec::with_capacity(total_len);

    // Bases J_i: a * s_i + z
    bases.extend_from_slice(&param_g_u.vec_gen);
    for i in 0..n {
        scalars.push(ip.a * vec_box[i] + z);
    }

    // Bases h_i: -omega_i^{-1} * b * s_{n-1-i} + z
    bases.extend_from_slice(&param_h_v.vec_gen);
    for i in 0..n {
        scalars.push(z - omega_inv[i] * ip.b * vec_box[n - 1 - i]);
    }

    // Bases P_i: kappa * omega_i * (a * s_i + z)
    bases.extend_from_slice(&params.vec_pk);
    for i in 0..n {
        scalars.push(kappa * omega[i] * (ip.a * vec_box[i] + z));
    }

    // Bases L_j: -u_j^2, R_j: -u_j^{-2}
    bases.extend_from_slice(&ip.vec_L);
    for &u_sq in &challenges_sq {
        scalars.push(-u_sq);
    }
    bases.extend_from_slice(&ip.vec_R);
    for &u_inv_sq in &challenges_inv_sq {
        scalars.push(-u_inv_sq);
    }

    // Remaining 9 scalar bases: v, u1, u2, g, A, S, E, T1, T2
    let v_exp = ip.a * ip.b
        + ip.a * lambda * openings.mu_2 * sum_s
        - (openings.hat_t - lambda * z * n_scalar * openings.mu_2)
        + w_v1 * (openings.hat_t - delta);
    let u1_exp = openings.mu_1 + w_v1 * openings.taux;
    let u2_exp = openings.mu_2;
    let g_exp = -(kappa * openings.fs);
    let a_exp = -C::ScalarField::one();
    let s_exp = -x;
    let e_exp = -(kappa * x);
    let t1_exp = -(w_v1 * x);
    let t2_exp = -(w_v1 * x.square());

    bases.push(param_h_v.generator.into_affine());
    scalars.push(v_exp);
    bases.push(param_g_u.generator.into_affine());
    scalars.push(u1_exp);
    bases.push(param_key.generator.into_affine());
    scalars.push(u2_exp);
    bases.push(param_key.vec_gen[0]);
    scalars.push(g_exp);
    bases.push(com_a.into_affine());
    scalars.push(a_exp);
    bases.push(com_s.into_affine());
    scalars.push(s_exp);
    bases.push(com_e.into_affine());
    scalars.push(e_exp);
    bases.push(com_t1.into_affine());
    scalars.push(t1_exp);
    bases.push(com_t2.into_affine());
    scalars.push(t2_exp);

    let acc = C::msm(&bases, &scalars).map_err(|_| {
        SigmaErrors::InvalidProof("single-MSM verification failed to execute".to_string())
    })?;
    if acc.is_zero() {
        Ok(true)
    } else {
        Err(SigmaErrors::InvalidProof(
            "single-MSM verification equation failed".to_string(),
        ))
    }
}

fn main() {
    let mut setup_rng = StdRng::from_seed([0x61; 32]);
    let mut prove_rng = StdRng::from_seed([0x62; 32]);
    let mut verify_rng = StdRng::from_seed([0x63; 32]);

    // Untimed positive and negative control checks before benchmarking.
    {
        let (p, w) = build_case(&mut setup_rng, 128, 4, "single-msm-control".to_string());
        let proof = Ring::prove(&mut prove_rng, &p, &w).unwrap();
        assert!(Ring::verify(&p, &proof).unwrap());
        assert!(verify_single_msm(&p, &proof, &mut verify_rng).unwrap());

        let mut bad_msg = p.clone();
        bad_msg.message.push('!');
        assert!(Ring::verify(&bad_msg, &proof).is_err());
        assert!(verify_single_msm(&bad_msg, &proof, &mut verify_rng).is_err());

        let mut bad_v1 = proof.clone();
        bad_v1.openings.hat_t += Fr::one();
        assert!(Ring::verify(&p, &bad_v1).is_err());
        assert!(verify_single_msm(&p, &bad_v1, &mut verify_rng).is_err());

        let mut bad_xi = proof.clone();
        bad_xi.openings.mu_2 += Fr::one();
        assert!(Ring::verify(&p, &bad_xi).is_err());
        assert!(verify_single_msm(&p, &bad_xi, &mut verify_rng).is_err());

        let mut bad_ipa = proof.clone();
        bad_ipa.compression_proof.a += Fr::one();
        assert!(Ring::verify(&p, &bad_ipa).is_err());
        assert!(verify_single_msm(&p, &bad_ipa, &mut verify_rng).is_err());
    }

    println!("ring_size,k,round,position,verifier,verify_ns");
    for &(ring_size, signer_count) in CASES {
        let message = format!("single_msm:N={ring_size}:k={signer_count}");
        let (params, witness) = build_case(&mut setup_rng, ring_size, signer_count, message);
        for round in -WARMUPS..REPETITIONS {
            let proof = Ring::prove(&mut prove_rng, &params, &witness).unwrap();
            let order = if (round + WARMUPS) % 2 == 0 {
                [0usize, 1usize]
            } else {
                [1usize, 0usize]
            };
            for (pos, arm) in order.into_iter().enumerate() {
                let (label, elapsed) = if arm == 0 {
                    let start = Instant::now();
                    assert!(Ring::verify(&params, &proof).unwrap());
                    ("archived", start.elapsed())
                } else {
                    let start = Instant::now();
                    assert!(verify_single_msm(&params, &proof, &mut verify_rng).unwrap());
                    ("single_msm", start.elapsed())
                };
                println!(
                    "{ring_size},{signer_count},{round},{pos},{label},{}",
                    elapsed.as_nanos()
                );
            }
        }
    }
}
