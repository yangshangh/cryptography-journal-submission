# Additional experiments for Section 6.4

Use the paper's source archive at `https://github.com/yangshangh/cryptography-journal-submission`, revision `1f68517afbf35f410ccfbc0a585533358e3b3951`. The harness reads its `code/inverse` and `code/gk15` folders and builds temporary copies. The locked inverse workspace supplies the shared dependencies. The stable build removes the unused nightly test declarations from `ringsignature/src/lib.rs`. Removing these declarations has no effect on the measured operations. The fourth experiment changes the outer weights in both temporary copies as detailed below. All seeds are for repeatable experiments only.

Run from this folder with Python 3.10+ and stable Rust. The second argument must name a new output directory. To use the checked-in measurements, run just the first command.

```sh
python3 summarize.py
python3 reproduce.py /path/to/cryptography-journal-submission /tmp/ring-new-results
```

Recorded environment was Apple M4, macOS 15.6 arm64, rustc 1.99.0 (b940084d7), Cargo release, arkworks 0.4, secp256k1. Each process ran sequentially without CPU pinning or a fixed frequency. Each timed proof was verified. Each experiment has 30 measured observations per setting. Times in the raw files are nanoseconds except for the separate benchmark totals. The summary reports medians and inclusive, linearly interpolated IQRs in milliseconds. Negative rounds mark warmup. Reruns produce new timings.

* `one_signer.rs` uses the original GK15 proving and verification functions and the inverse program's input builder. It fixes the same canonical 128-key ring, key generator and message across three cases. A single member signs using a GK15 opening-to-zero proof bound to that message and ring. The same member signs alone in the inverse proof and is one of four in the aggregate case. All six orders occur equally often, after six warmup rounds. Each system uses its own transcript. Length checks serialize only the transmitted points and scalars after verification. Results appear in `one_signer.csv`.
* `ipa_pair.rs` alternates the order for 128 and 256 entries after four warmup pairs. Each pair uses a shared scalar binding, the same IPA code, unit base factors and fresh inputs with a common prefix. Sampling, input preparation and target construction are outside the timers. Results appear in `ipa_pair.csv`.
* `instrument.py` inserts nonoverlapping timers into a temporary copy of the archived inverse implementation. The benchmark fixes N = 128 and k = 4. `profile.csv` alternates generation and verification, beginning with three warmup pairs. Fields are operation, outer commitments or checks and target, outer transcript including serialization and hashes, derived bases, IPA including its own transcript, and other work such as validation or scalar arithmetic. Each timer stops before the next interval begins. The profiled intervals end after the IPA and exclude the final object assembly and logging. `profile_totals.csv` gives enclosing wall times in milliseconds, including instrumentation and logging. Use `profile.csv` for the component measurements. Medians of components need not sum to the median of totals.

* `prepare_range.py` and `range_pair.rs` implement the range comparison in Table 7 and Appendix F. `range_pair.csv` has one row per variant and pair, in execution order. Both variants use the same message, ring, selected positions and IPA code. The harness verifies both variants once at each endpoint k = 1 and k = 128, outside the recorded sample. At N = 128 and k = 4 it alternates the first variant, with four warmup pairs followed by 30 measured pairs. The paired statistic is the median of the 30 differences within each pair (range minus inverse), computed separately for generation and verification. It need not equal the difference of the two medians. The analysis retains negative and zero differences.

## Range comparison

The comparison implements the range suggestion in Zheng et al. [5], Section VIII-B.1, in the signing framework of this paper. It is an experimental cost comparison. It does not reproduce the original authors' core format, implement a networked signing protocol or establish security for the composition.

After the profile, the driver restores the original uninstrumented source. The archived inverse code uses powers starting at 1. The single-signer comparison and profile retain this convention. `prepare_range.py` changes the outer powers to y through y^N for both variants in Table 7. It then generates `linked.rs` from the amended inverse source. The variants use different domains and include the fields specific to each check. Both keep S and E separate and derive kappa after the scalar responses.

The first proof in the range variant commits to V = v^(k−1) u1^gamma alongside A before the first challenge. Its polynomial uses the term lambda times (sum of the masked selection coordinates + zN − 1). The check on the polynomial includes V^lambda. Appendix F gives the equations. The second proof uses separate vector bases and hashes the entire serialized first proof (including V), public bases, ring and message under a distinct domain. Both generation and verification include this encoding. The weights (1,2,4,8,16,32,64,0) pad a seven-bit range to an eight-coordinate IPA without admitting the next power of two. The prover uses k to index the private witness. Neither verifier takes k as a required input to its checks. The driver removes gamma from the temporary response slot before verification and never includes it in the transmitted encoding.

At 33 bytes per point and 32 per scalar, the first proof with V uses 20 points and six scalars (852 bytes), and the range argument adds ten points and five scalars (490 bytes). The total is 1342 bytes. The inverse proof uses 19 points and seven scalars (851 bytes). The harness checks the serialized sizes after timing. It excludes the public parameters, message, public ring and transport framing.

## Scope and independent rerun

The code measures proof operations on local inputs. It excludes setup, key generation, signer communication and network latency. It does not reproduce the original Windows environment. The four experiments run separately. Tables 5–7 and the IPA paragraph use the first complete run of each experiment in this directory. The `recheck` directory contains a separate run of the full build and measurement sequence. These data were not pooled with the first runs. Timings vary with scheduling and frequency.


To recompute the independent run, use the following command from this folder.

```sh
python3 summarize.py recheck
```

For Table 7, the first run gave median paired differences of 4.078 and 1.702 ms for generation and verification. The independent run gave 4.277 and 1.812 ms. Both operations had positive differences in all 30 pairs in each run. These results refer only to the specified inputs and platform. The scripts use fixed test seeds and are intended for measurement only.
