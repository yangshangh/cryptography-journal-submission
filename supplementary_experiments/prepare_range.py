"""Prepare both arms of the local cost comparison in a temporary inverse workspace."""
from pathlib import Path
root = Path('ringsignature/src')
source = root/'ringsig/protocol_compressed.rs'
s = source.read_text()
assert s.count('let omega = generate_powers(y, n);') == 2
# Use the manuscript's one-based powers in both arms. Keep other archives unchanged.
s = s.replace('let omega = generate_powers(y, n);','let omega = generate_powers(y, n + 1)[1..].to_vec();')
source.write_text(s)
s = s.split('#[cfg(test)]')[0]
def change(a, b, count=1):
    global s
    assert s.count(a)==count, a
    s=s.replace(a,b)
def block(a,b,repl):
    global s
    i=s.index(a); j=s.index(b,i); s=s[:i]+repl+s[j:]
change('SEU-AMRS-v2','linked-count-cost-v1')
block('/// Logarithmic any-out','impl<C> SigmaProtocol','// Cost model only. The separate range argument is checked in the driver.\n')
block('        let xi = signer_count.inverse()', '        let selected_count', '''        let gamma = C::ScalarField::rand(rng);
        let value = signer_count - C::ScalarField::one();
        let count_commit = param_h_v.generator.mul(value) + param_g_u.generator.mul(gamma);
''')
change('        // A = g^b0 h^b1 u2^xi u1^alpha.','        // Plain binary vector commitment.')
for name in ('xi','r_xi'):
    change(f'\n            + param_key.generator.mul({name});',';')
change('b"commitment A", &[com_a]', 'b"A and count commitment", &[com_a, count_commit]', 2)
change('        let r_xi = C::ScalarField::rand(rng);','')
change('lambda * (xi * r_sum + r_xi * signer_count)','lambda * r_sum')
change(' + lambda * r_xi * r_sum;', ';')
change('inner_product(&omega, &ones) + lambda;', 'inner_product(&omega, &ones);',2)
change('        let hat_xi = xi + x * r_xi;','')
change('let hat_t = delta +', 'let hat_t = delta + lambda * value +')
change('let taux = x * tau1', 'let taux = lambda * gamma + x * tau1')
change('[hat_xi, f, hat_t, taux, mu]', '[f, hat_t, taux, mu]')
change('lambda * hat_xi)', 'lambda)')
change('lambda * openings.mu_2)', 'lambda)')
change('inverse_constraint_base','weight_base',4)
change('com_a, com_s, com_e, com_t1, com_t2]', 'com_a, com_s, com_e, com_t1, com_t2, count_commit]')
# Reuse the memory layout. gamma is private state for the range prover only.
change('mu_2: hat_xi,', 'mu_2: gamma,')
change('proof.commitments.len() != 5','proof.commitments.len() != 6')
change('let openings = &proof.openings;', 'let count_commit = proof.commitments[5];\n        let openings = &proof.openings;')
change('                openings.mu_2,\n','')
change('= T1^x T2^(x^2).','= V^lambda T1^x T2^(x^2).')
change('let polynomial_rhs = com_t1.mul(x)', 'let polynomial_rhs = count_commit.mul(lambda) + com_t1.mul(x)')
change('            + param_key.generator.mul(-openings.mu_2)\n','')
change('lambda * z * n_scalar * openings.mu_2','lambda * (z * n_scalar - C::ScalarField::one())')
change('inverse-aware','weight-aware',2)
# Return private opening separately and clear its unused slot before verification.
assert 'openings.mu_2' not in s
(root/'ringsig/linked.rs').write_text(s)
with (root/'ringsig/mod.rs').open('a') as f: f.write('\npub mod linked;\n')
case = (root/'bin/paper_benchmark.rs').read_text().split('fn build_case(',1)[1].split('fn paper_size_bytes(')[0]
(root/'bin/range_pair.rs').write_text(Path(__file__).with_name('range_pair.rs').read_text()+'\nfn build_case('+case)
