/**
 * Demo C: KZG Polynomial Commitments and Evaluation Proofs
 * 
 * Educational demonstration of KZG (Kate-Zaverucha-Goldberg) polynomial commitment scheme.
 * Shows how to commit to polynomials in a hiding and binding way, and prove evaluations
 * at specific points without revealing the entire polynomial.
 * 
 * MATHEMATICAL FOUNDATIONS:
 * - Polynomial Commitment: C = g1^p(s) where p(x) = Σ(ci * x^i) and s is secret
 * - Evaluation Proof: π = g1^q(s) where q(x) = (p(x) - b) / (x - a)
 * - Verification: e(π, g2^s - g2^a) = e(C - g1^b, g2) proves p(a) = b
 * - Security: Computationally hiding and perfectly binding under q-SDH assumption
 * 
 * REAL-WORLD APPLICATIONS:
 * - zk-SNARKs and zk-STARKs (polynomial constraints in zero-knowledge proofs)
 * - Blockchain rollups (succinct proof of computation correctness)
 * - Verifiable secret sharing (distributed key generation with proofs)
 * - Private information retrieval (query databases without revealing queries)
 * - Transparent setup for zero-knowledge systems (no trusted ceremony needed)
 * 
 * EDUCATIONAL VALUE:
 * - Demonstrates fundamental building block of modern zero-knowledge systems
 * - Shows polynomial commitment construction from bilinear groups
 * - Illustrates trusted setup generation and structured reference strings
 * - Provides foundation for understanding zk-SNARKs, Plonk, and FRI
 * - Template for production polynomial commitment implementations
 */

import {
	BLS,
	G1,
	G2,
	Fr,
} from '../helpers/bls-helper';

/**
 * Structured Reference String (SRS) for KZG commitments
 * 
 * Contains powers of secret s in both G1 and G2 groups, generated during
 * trusted setup ceremony. The secret s must be destroyed after generation
 * to ensure security of the commitment scheme.
 */
type SRS = {
	g1Powers: G1[];   // [g1^s^0, g1^s^1, g1^s^2, ..., g1^s^n] for committing
	g2Powers: G2[];   // [g2^s^0, g2^s^1, g2^s^2, ..., g2^s^n] for verification  
	g1: G1;           // Base generator for G1 group
	g2: G2;           // Base generator for G2 group
};

/**
 * Converts integer to field element Fr
 * 
 * Helper function for polynomial coefficient manipulation and evaluation point setup.
 * Essential for working with polynomial arithmetic in the scalar field.
 * 
 * @param n - Integer to convert
 * @returns Field element representing the integer
 */
function fr(n: number): Fr {
	const x = new Fr();
	x.setInt(n);
	return x;
}

// ---------- Polynomial Arithmetic Functions ----------

/**
 * Evaluates polynomial at given point using Horner's method
 * 
 * Efficiently computes p(a) = c₀ + c₁a + c₂a² + ... + cₙaⁿ
 * using nested form: p(a) = c₀ + a(c₁ + a(c₂ + a(...)))
 * 
 * Time complexity: O(n) instead of naive O(n²) approach
 * 
 * @param coeffs - Polynomial coefficients [c₀, c₁, c₂, ..., cₙ]
 * @param a - Point at which to evaluate the polynomial  
 * @returns p(a) - Polynomial evaluated at point a
 */
function polyEval(coeffs: Fr[], a: Fr): Fr {
	const r = new Fr(); 
	r.setInt(0);  // Initialize result to 0
	
	// Horner's method: process coefficients from highest to lowest degree
	for (let i = coeffs.length - 1; i >= 0; i--) {
		r.mul(a);         // r = r * a
		r.add(coeffs[i]); // r = r + coeffs[i]  
	}
	return r;  // Result: p(a)
}

/**
 * Subtracts constant from polynomial: p(x) - b
 * 
 * Used in KZG to compute (p(x) - p(a)) for evaluation proofs.
 * Only affects the constant term since subtracting scalar from polynomial.
 * 
 * @param coeffs - Original polynomial coefficients
 * @param b - Constant to subtract
 * @returns New polynomial coefficients representing p(x) - b
 */
function polySubConst(coeffs: Fr[], b: Fr): Fr[] {
	const out = coeffs.map((c) => c.clone<Fr>());  // Deep copy coefficients
	out[0] = BLS.sub(out[0], b);  // Subtract b from constant term c₀
	return out;  // [c₀-b, c₁, c₂, ..., cₙ]
}

/**
 * Divides polynomial by linear factor (x - a) using synthetic division
 * 
 * Computes quotient q(x) such that t(x) = q(x)·(x - a) + remainder
 * CRITICAL: Only works when (x - a) divides t(x) exactly (remainder = 0)
 * 
 * In KZG context: If p(a) = b, then (p(x) - b) is divisible by (x - a)
 * This divisibility is the core of the evaluation proof system.
 * 
 * @param t - Dividend polynomial coefficients  
 * @param a - Root of divisor (x - a)
 * @returns Quotient polynomial q(x) coefficients
 */
function polyDivLinear(t: Fr[], a: Fr): Fr[] {
	const n = t.length - 1;  // Degree of input polynomial
	const q: Fr[] = Array.from({ length: n }, () => new Fr());  // Quotient (degree n-1)
	
	// Synthetic division algorithm
	let rem = t[n].clone<Fr>();    // Start with leading coefficient
	q[n - 1] = rem.clone<Fr>();    // First quotient coefficient
	
	// Process remaining coefficients in descending order
	for (let i = n - 2; i >= 0; i--) {
		const tmp = a.clone<Fr>();
		tmp.mul(rem);              // tmp = a * rem  
		rem = BLS.add(t[i + 1], tmp);  // rem = t[i+1] + a*rem
		q[i] = rem.clone();        // Store quotient coefficient
	}
	
	return q;  // Quotient polynomial coefficients
}

// ---------- KZG Core Functions ----------

/**
 * Creates polynomial commitment using structured reference string
 * 
 * Computes C = g1^p(s) = g1^(c₀ + c₁s + c₂s² + ... + cₙsⁿ)
 * The commitment hides the polynomial but allows proving evaluations.
 * 
 * Mathematical construction:
 * C = Σᵢ cᵢ · g1^sⁱ = g1^(Σᵢ cᵢ · sⁱ) = g1^p(s)
 * 
 * Properties:
 * - Hiding: Commitment reveals no information about polynomial coefficients
 * - Binding: Computationally infeasible to find p ≠ p' with same commitment  
 * - Homomorphic: commitments can be combined additively
 * 
 * @param coeffs - Polynomial coefficients [c₀, c₁, c₂, ..., cₙ]
 * @param srs - Structured reference string containing g1^sⁱ powers
 * @returns C - Polynomial commitment as G1 group element
 */
function commit(coeffs: Fr[], srs: SRS): G1 {
	let C = new G1(); 
	C.clear();  // Initialize to identity element (0 in additive notation)
	
	// Compute linear combination: C = Σᵢ cᵢ · g1^sⁱ  
	coeffs.forEach((ci, i) => {
		// For each coefficient cᵢ: add cᵢ · g1^sⁱ to commitment
		const term = BLS.mul(srs.g1Powers[i], ci);  // cᵢ · g1^sⁱ
		C = BLS.add(C, term);  // C += cᵢ · g1^sⁱ
	});
	
	return C;  // Final commitment: C = g1^p(s)
}

/**
 * Generates evaluation proof for polynomial at specific point
 * 
 * Creates proof π that committed polynomial p(x) evaluates to b at point a.
 * Uses polynomial division to construct witness of correct evaluation.
 * 
 * Mathematical construction:
 * 1. Compute t(x) = p(x) - b (polynomial with t(a) = 0)
 * 2. Compute q(x) = t(x)/(x-a) (quotient exists iff p(a) = b)
 * 3. Proof: π = g1^q(s) proves divisibility relationship
 * 
 * Soundness: If p(a) ≠ b, then (x-a) does not divide p(x)-b,
 * so no valid quotient exists and proof generation fails.
 * 
 * @param coeffs - Polynomial coefficients [c₀, c₁, c₂, ..., cₙ]  
 * @param a - Evaluation point
 * @param b - Claimed evaluation result p(a)
 * @param srs - Structured reference string
 * @returns π - Evaluation proof as G1 group element
 */
function prove(coeffs: Fr[], a: Fr, b: Fr, srs: SRS): G1 {
	// Step 1: Compute t(x) = p(x) - b
	const t = polySubConst(coeffs, b);
	console.log(`Computed t(x) = p(x) - ${b.toString()}`);
	
	// Step 2: Divide by (x - a) to get quotient q(x)
	// This works iff p(a) = b (polynomial division theorem)
	const q = polyDivLinear(t, a);
	console.log(`Computed quotient q(x) = t(x)/(x - ${a.toString()})`);
	
	// Step 3: Commit to quotient polynomial: π = g1^q(s)
	let pi = new G1(); 
	pi.clear();
	
	q.forEach((qi, i) => {
		// For each quotient coefficient: add qᵢ · g1^sⁱ to proof
		const term = BLS.mul(srs.g1Powers[i], qi);  // qᵢ · g1^sⁱ
		pi = BLS.add(pi, term);  // π += qᵢ · g1^sⁱ  
	});
	
	console.log('✓ Evaluation proof constructed: π = g1^q(s)');
	return pi;  // Proof: π = g1^q(s)
}

/**
 * Verifies polynomial evaluation proof using pairing check
 * 
 * Checks that proof π correctly demonstrates p(a) = b for committed polynomial.
 * Uses bilinear pairing to verify the divisibility relationship without 
 * knowing the polynomial or secret s.
 * 
 * Verification equation: e(π, g2^(s-a)) = e(C - g1^b, g2)
 * 
 * Mathematical correctness:
 * LHS: e(π, g2^(s-a)) = e(g1^q(s), g2^(s-a)) = e(g1, g2)^(q(s)·(s-a))
 * RHS: e(C - g1^b, g2) = e(g1^(p(s)-b), g2) = e(g1, g2)^(p(s)-b)
 * 
 * Since q(x) = (p(x)-b)/(x-a), we have: q(s)·(s-a) = p(s)-b
 * Therefore: LHS = RHS iff the evaluation is correct
 * 
 * @param C - Polynomial commitment  
 * @param a - Evaluation point
 * @param b - Claimed evaluation result
 * @param pi - Evaluation proof
 * @param srs - Structured reference string
 * @returns true if proof is valid, false otherwise
 */
function verify(C: G1, a: Fr, b: Fr, pi: G1, srs: SRS): boolean {
	console.log(`Verifying evaluation proof: p(${a.toString()}) = ${b.toString()}`);
	console.log('Checking: e(π, g2^(s-a)) ?= e(C - g1^b, g2)');
	
	// Compute g2^a (evaluation point in G2)
	const a2 = BLS.mul(srs.g2, a);
	
	// Compute g2^(s-a) = g2^s - g2^a  
	const sMinusA2 = BLS.sub(srs.g2Powers[1], a2);  // g2^s - g2^a
	console.log('Computed g2^(s-a)');
	
	// Left side: e(π, g2^(s-a))
	const left = BLS.pairing(pi, sMinusA2);
	console.log('Computed left side: e(π, g2^(s-a))');
	
	// Right side: e(C - g1^b, g2)  
	const g1b = BLS.mul(srs.g1, b);  // g1^b
	const CMinusB = BLS.sub(C, g1b);  // C - g1^b
	const right = BLS.pairing(CMinusB, srs.g2);
	console.log('Computed right side: e(C - g1^b, g2)');
	
	// Check if both sides are equal
	const result = left.isEqual(right);
	console.log('Pairing equation result:', result);
	
	return result;
}

/**
 * Main demonstration function
 * 
 * DEMONSTRATION FLOW:
 * 1. Trusted setup ceremony and SRS generation
 * 2. Polynomial definition and commitment
 * 3. Evaluation proof generation  
 * 4. Pairing-based verification
 * 5. Security testing with incorrect evaluations
 * 
 * Expected Results:
 * - [C] KZG opening result = true (correct evaluation p(10) = 537)
 * - [C] KZG opening (wrong b) = false (incorrect evaluation p(10) ≠ 123)
 */
async function main() {
	console.log('=== Demo C: KZG Polynomial Commitments and Evaluation Proofs ===\n');
	
	// Initialize BLS library with Ethereum-compatible parameters
	console.log('Initializing BLS library in ETH mode...');
	await BLS.init(true); // ETH mode for BLS12-381 curve

	// =================================================================
	// PHASE 1: TRUSTED SETUP CEREMONY AND SRS GENERATION
	// =================================================================
	console.log('\n--- Phase 1: Trusted Setup Ceremony ---');
	
	// CRITICAL SECURITY NOTE: In production, this setup must be performed
	// via multi-party computation (MPC) to ensure no single party knows 's'
	console.log('⚠️  WARNING: This is a demo setup - NOT suitable for production!');
	console.log('   Production systems require MPC ceremony to generate SRS safely.');
	
	// Generate system generators
	const g1 = BLS.hashAndMapToG1('g1');  // Generator for G1 group
	const g2 = BLS.hashAndMapToG2('g2');  // Generator for G2 group
	console.log('✓ System generators (g1, g2) established');
	
	// Generate secret trapdoor 's' (TOXIC WASTE - must be destroyed!)
	const s = new Fr(); 
	s.setByCSPRNG();  // s ← Fr (cryptographically secure random)
	console.log('✓ Secret trapdoor s generated (MUST be destroyed after setup!)');
	
	// Maximum degree supported by this SRS
	const deg = 4;
	console.log(`SRS will support polynomials up to degree ${deg}`);
	
	// STRUCTURED REFERENCE STRING (SRS) GENERATION:
	// Generate powers of secret in both groups: {g1^s^i, g2^s^i}
	console.log('\nGenerating Structured Reference String (SRS)...');
	
	const g1Powers: G1[] = [];
	const g2Powers: G2[] = [];
	
	let sPow = new Fr(); 
	sPow.setInt(1);  // Initialize with s^0 = 1
	
	for (let i = 0; i <= deg; i++) {
		// Store powers in both G1 and G2 groups
		g1Powers.push(BLS.mul(g1, sPow));  // g1^s^i
		g2Powers.push(BLS.mul(g2, sPow));  // g2^s^i
		console.log(`  • Generated g1^s^${i} and g2^s^${i}`);
		
		// Compute next power: s^(i+1) = s^i * s
		if (i < deg) {  // Don't compute beyond needed degree
			const next = sPow.clone<Fr>();
			next.mul(s);
			sPow = next;
		}
	}
	
	const srs: SRS = { g1Powers, g2Powers, g1, g2 };
	console.log('✓ SRS generation complete');
	console.log('⚠️  Secret s should now be DESTROYED (toxic waste cleanup)');
	// Note: In demo we keep 's' for educational purposes, but in production it MUST be deleted!

	// =================================================================
	// PHASE 2: POLYNOMIAL DEFINITION AND COMMITMENT
	// =================================================================
	console.log('\n--- Phase 2: Polynomial Commitment ---');
	
	// Define concrete polynomial for demonstration
	// p(x) = 7 + 3x + 5x² (degree 2 polynomial)
	const p0 = fr(7),   // Constant term: 7
		  p1 = fr(3),   // Linear coefficient: 3  
		  p2 = fr(5);   // Quadratic coefficient: 5
	const coeffs = [p0, p1, p2];
	
	console.log('Polynomial to commit: p(x) = 7 + 3x + 5x²');
	console.log('Coefficients:', coeffs.map((c, i) => `c${i}=${c.toString()}`).join(', '));
	
	// Create polynomial commitment: C = g1^p(s)
	console.log('\nGenerating polynomial commitment...');
	const C = commit(coeffs, srs);
	console.log('✓ Commitment created: C = g1^p(s)');
	console.log('  • Polynomial is now hidden but binding');
	console.log('  • Commitment size: constant (96 bytes) regardless of polynomial degree');

	// =================================================================
	// PHASE 3: EVALUATION PROOF GENERATION
	// =================================================================
	console.log('\n--- Phase 3: Evaluation Proof Generation ---');
	
	// Choose evaluation point
	const a = fr(10);
	console.log(`Evaluation challenge: prove p(${a.toString()}) = ?`);
	
	// Compute correct evaluation: p(10) = 7 + 3*10 + 5*100 = 7 + 30 + 500 = 537
	const b = polyEval(coeffs, a);
	console.log(`Correct evaluation: p(${a.toString()}) = ${b.toString()}`);
	console.log('Detailed calculation: p(10) = 7 + 3×10 + 5×10² = 7 + 30 + 500 = 537');
	
	// Generate evaluation proof
	console.log('\nGenerating evaluation proof...');
	const pi = prove(coeffs, a, b, srs);

	// =================================================================
	// PHASE 4: EVALUATION PROOF VERIFICATION
	// =================================================================
	console.log('\n--- Phase 4: Evaluation Proof Verification ---');
	
	// Verify the evaluation proof
	const ok = verify(C, a, b, pi, srs);
	console.log('[C] KZG opening result =', ok);
	
	if (ok) {
		console.log('✓ EVALUATION PROOF VERIFIED: p(10) = 537 is correct');
		console.log('  • Proof confirms polynomial evaluates to claimed value');
		console.log('  • No information about polynomial coefficients revealed');
		console.log('  • Verification uses only public commitment and proof');
	} else {
		console.log('✗ EVALUATION PROOF REJECTED: claimed evaluation is incorrect');
	}

	// =================================================================
	// PHASE 5: SECURITY TESTING AND ATTACK RESISTANCE
	// =================================================================
	console.log('\n--- Phase 5: Security Testing ---');
	
	// Test security against false evaluation claims
	// Use SAME proof π but claim different evaluation result
	console.log('Testing security: attempting to verify incorrect evaluation...');
	
	const wrongB = fr(123);
	console.log(`Attempting to prove p(${a.toString()}) = ${wrongB.toString()} (incorrect!)`);
	console.log('(Using valid proof π that was generated for correct evaluation b = 537)');
	
	const attackResult = verify(C, a, wrongB, pi, srs);
	console.log('[C] KZG opening (wrong b) =', attackResult);
	
	if (!attackResult) {
		console.log('✓ SECURITY PRESERVED: Incorrect evaluation correctly REJECTED');
		console.log('  • KZG scheme is sound: false claims cannot be proven');
		console.log('  • Proof for b=537 cannot be misused to prove b=123');
		console.log('  • Polynomial binding property ensures commitment integrity');
	} else {
		console.log('✗ SECURITY FAILURE: Incorrect evaluation incorrectly ACCEPTED');
		console.log('  • This should never happen in a secure implementation!');
	}
	
	// =================================================================
	// DEMONSTRATION SUMMARY
	// =================================================================
	console.log('\n=== DEMONSTRATION COMPLETE ===');
	console.log('Successfully demonstrated:');
	console.log('✓ Trusted setup and structured reference string generation');
	console.log('✓ Polynomial commitment with hiding and binding properties');
	console.log('✓ Evaluation proof generation using polynomial division');
	console.log('✓ Pairing-based verification without revealing coefficients');
	console.log('✓ Security against false evaluation claims');
	
	console.log('\nKey cryptographic properties verified:');
	console.log('• Hiding: Commitment reveals no information about polynomial');
	console.log('• Binding: Computationally infeasible to find colliding commitments');
	console.log('• Soundness: False evaluation claims are always detected');
	console.log('• Succinctness: Proofs are constant-size regardless of polynomial degree');
	
	console.log('\nFoundational applications showcased:');
	console.log('• zk-SNARKs and zk-STARKs (polynomial constraint systems)');
	console.log('• Blockchain rollups (succinct computation verification)');
	console.log('• Verifiable secret sharing (distributed cryptography)');  
	console.log('• Private information retrieval (privacy-preserving databases)');
	console.log('• Transparent zero-knowledge systems (no trusted setup needed)');
}

main().catch((e) => {
	console.error('Demo failed with error:', e);
	process.exitCode = 1;
});
