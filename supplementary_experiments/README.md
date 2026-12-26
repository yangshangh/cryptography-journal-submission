# Additional experiments for Section 6.4

For the first four benchmarks (Tables 5–7 and isolated IPA scaling), use the paper's source archive at `https://github.com/yangshangh/cryptography-journal-submission`, revision `1f68517afbf35f410ccfbc0a585533358e3b3951`. The harness reads its `code/inverse` and `code/gk15` folders and builds temporary copies. The locked inverse workspace supplies the shared dependencies. The driver removes unused nightly test declarations from the temporary library. The fourth experiment changes the outer weights in both temporary copies as detailed below. Fixed seeds are for measurement only.

## Windows reproduction for Tables 5–7 and isolated IPA scaling

From this directory, use Python 3.10 or newer with assertions enabled. The first two commands only read the supplied data and work without a Rust installation.

```powershell
python -X utf8 summarize.py
python -X utf8 summarize.py recheck
```

For a fresh run, use 64-bit Windows, Git, Rust with the MSVC target, the MSVC build tools and Windows SDK. Set `$src` to a clean checkout of the revision above. The output directory must be new. Use the nightly toolchain that reports `rustc 1.87.0-nightly (8c392966a 2025-03-01)` with `rustc -Vv`. The source archive pins `nightly-2025-03-02`. The local alias `nightly-x86_64-pc-windows-msvc` can point to a different compiler on another machine. Check the version before comparing runs.

```powershell
$src = 'C:\work\cryptography-journal-submission'
$env:PYTHONUTF8 = '1'
$env:RUSTUP_TOOLCHAIN = 'nightly-2025-03-02-x86_64-pc-windows-msvc'
$env:CARGO_BUILD_JOBS = '4'
rustc -Vv
python -X utf8 reproduce.py $src ..\new-results
```

We ran two fresh builds on Windows 11 (build 26300), AMD Ryzen 9 7945HX (16 cores, 32 logical processors), 16 GB RAM, arkworks 0.4 and secp256k1. Cargo built for `x86_64-pc-windows-msvc` with `--locked --release` and cached dependencies (`CARGO_NET_OFFLINE=true`). The runner sets thread counts to one, serializes runs sharing the same temporary directory and sets affinity to logical processor 2 for each benchmark launch. Set `RING_CPU` to another available index if necessary. We did not fix CPU frequency. Each `run.json` records the compiler, source revision, lockfile hash, executable hashes and UTC times.

Before warmup the single-signer harness checks that a valid inverse proof verifies and that changing the message causes rejection. Every timed proof is verified. Each configuration has 30 measured observations. Raw times are in nanoseconds except for the enclosing profile totals in milliseconds. Negative indices denote warmups. The profile has three initial unnumbered warmup pairs. We use inclusive, linearly interpolated quartiles. The summary reports the median (IQR) in milliseconds to three decimal places and ratios of unrounded medians to two decimal places, rounding ties away from zero.

* `one_signer.rs` uses the original GK15 proving and verification functions and the inverse program's input builder. It fixes the same canonical 128-key ring, key generator and message across three cases. A single member signs using a GK15 opening-to-zero proof bound to that message and ring. The same member signs alone in the inverse proof and is one of four in the aggregate case. All six orders occur equally often, after six warmup rounds. Each system uses its own transcript. Length checks serialize only the transmitted points and scalars after verification. Results appear in `one_signer.csv`.
* `ipa_pair.rs` alternates the order for 128 and 256 entries after four warmup pairs. Each pair uses a shared scalar binding, the same IPA code, unit base factors and fresh inputs with a common prefix. Sampling, input preparation and target construction are outside the timers. Results appear in `ipa_pair.csv`.
* `instrument.py` inserts nonoverlapping timers into a temporary copy of the archived inverse implementation. The benchmark fixes N = 128 and k = 4. `profile.csv` alternates generation and verification, beginning with three warmup pairs. Fields are operation, outer commitments or checks and target, outer transcript including serialization and hashes, derived bases, IPA including its own transcript, and other work such as validation or scalar arithmetic. Each timer stops before the next interval begins. The profiled intervals end after the IPA and exclude the final object assembly and logging. `profile_totals.csv` gives enclosing wall times in milliseconds, including instrumentation and logging. Use `profile.csv` for the component measurements. Medians of components need not sum to the median of totals.

* `prepare_range.py` and `range_pair.rs` implement the range comparison in Table 7 and Appendix F. `range_pair.csv` has one row per variant and pair, in execution order. Both variants use the same message, ring, selected positions and IPA code. The harness verifies both variants once at each endpoint k = 1 and k = 128, outside the recorded sample. At N = 128 and k = 4 it alternates the first variant, with four warmup pairs followed by 30 measured pairs. The paired statistic is the median of the 30 differences within each pair (range minus inverse), computed separately for generation and verification. It need not equal the difference of the two medians. The analysis retains negative and zero differences.

For the prover breakdown in Table 6, `summarize.py` divides the IPA time by the sum of the five generation intervals in each measured trial. The median of these 30 shares is 72.8% in the first run.

## Single-MSM verification (Table 8)

The benchmark uses `run_single_msm.py`, `single_msm.rs` and `code/inverse` from commit `01aad80967dfd8ec8295ad4625dcde22b6458413`. The first run is in `single_msm.csv` and `single_msm_run.json`. The second build produced the corresponding files in `recheck/`. Table 8 reports the first run.

From `supplementary_experiments/`, check both runs against `single_msm_summary.csv` with Python 3.10+ and NumPy 1.22+ (tested with 1.26.4). The second command writes a separate CSV for comparison.

```powershell
python -X utf8 summarize_single_msm.py
python -X utf8 summarize_single_msm.py --output ../regenerated_msm.csv
```

For each ring size (128, 256, 512 and 1024), both verifiers process the same signature in each pair with four signers. Execution order alternates. The analysis drops rounds −4 through −1 and uses rounds 0 through 29. It converts `verify_ns` to milliseconds and reports the median and interquartile range. Speedup divides the archived median by the single-MSM median. Paired savings subtract the single-MSM time from the archived time in each pair. The CSV also gives within-run 95% percentile intervals from 20,000 paired bootstrap samples (seed 20261226).

To collect new timings, use the Windows toolchain and environment above. Set `$msmSrc` to a checkout of `01aad80` and run its driver twice with new output directories. The output paths below are relative to `supplementary_experiments/`.

```powershell
$msmSrc = 'C:\work\cryptography-journal-submission-01aad80'
python -X utf8 "$msmSrc/supplementary_experiments/run_single_msm.py" $msmSrc ../benchmark_runs/msm-first
python -X utf8 "$msmSrc/supplementary_experiments/run_single_msm.py" $msmSrc ../benchmark_runs/msm-recheck
python -X utf8 summarize_single_msm.py --runs ../benchmark_runs/msm-first ../benchmark_runs/msm-recheck
```

## Range comparison

The comparison implements the range suggestion in Zheng et al. [5], Section VIII-B.1, in the signing framework of this paper. It is an experimental cost comparison. It does not reproduce the original authors' core format, implement a networked signing protocol or establish security for the composition.

After the profile, the driver restores the original uninstrumented source. The archived inverse code uses powers starting at 1. The single-signer comparison and profile retain this convention. `prepare_range.py` changes the outer powers to y through y^N for both variants in Table 7. It then generates `linked.rs` from the amended inverse source. The variants use different domains and include the fields specific to each check. Both keep S and E separate and derive kappa after the scalar responses.

The first proof in the range variant commits to V = v^(k−1) u1^gamma alongside A before the first challenge. Its polynomial uses the term lambda times (sum of the masked selection coordinates + zN − 1). The check on the polynomial includes V^lambda. Appendix F gives the equations. The second proof uses separate vector bases and hashes the entire serialized first proof (including V), public bases, ring and message under a distinct domain. Both generation and verification include this encoding. The weights (1,2,4,8,16,32,64,0) pad a seven-bit range to an eight-coordinate IPA without admitting the next power of two. The prover uses k to index the private witness. Neither verifier takes k as a required input to its checks. The driver removes gamma from the temporary response slot before verification and never includes it in the transmitted encoding.

At 33 bytes per point and 32 per scalar, the first proof with V uses 20 points and six scalars (852 bytes), and the range argument adds ten points and five scalars (490 bytes). The total is 1342 bytes. The inverse proof uses 19 points and seven scalars (851 bytes). The harness checks the serialized sizes after timing. It excludes the public parameters, message, public ring and transport framing.

## Scope and independent rerun

The measurements cover local proof operations. They exclude setup, key generation, signer communication and network latency. Tables 5–8 and the isolated IPA comparison use the first complete Windows run. The separate `recheck/` directory contains all measurements from a fresh build with the same test inputs and settings. Neither run is pooled with the other or with the earlier measurements in Sections 6.1–6.3.

For Table 7, median paired differences were 5.530 ms for generation and 2.408 ms for verification. The range proof took longer in 28 of 30 pairs for each operation. In the second run the differences were 6.180 ms (29 positive pairs) and 2.310 ms (27 positive pairs), respectively. All signed differences enter the calculation.
