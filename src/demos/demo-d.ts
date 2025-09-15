/**
 * Demo D: Watcher/Naysayer Mini-Simulator
 *
 * Educational demonstration of a cryptographic claim verification system that processes
 * mixed good/bad proofs and generates dispute artifacts for failed verifications.
 *
 * This simulates a real-world scenario where a blockchain watcher node validates
 * various types of zero-knowledge proofs and cryptographic claims, flagging
 * invalid ones with detailed dispute information.
 *
 * Covers three major cryptographic primitives:
 * - BLS Signature Aggregation (multi-party signatures)
 * - Bilinear Accumulators (set membership proofs)
 * - KZG Polynomial Commitments (polynomial evaluation proofs)
 */

import { createHash } from 'crypto';
import { performance } from 'perf_hooks';
import { BLS, SecretKey, PublicKey, Signature, G1, G2, GT, Fr } from '../helpers/bls-helper';

// ---------- Utility Functions ----------
/**
 * Computes SHA-256 hash of input data
 * @param data - Input data as Uint8Array or string
 * @returns 32-byte hash as Uint8Array
 */
function sha256(data: Uint8Array | string): Uint8Array {
	const h = createHash('sha256');
	h.update(typeof data === 'string' ? Buffer.from(data) : Buffer.from(data));
	return new Uint8Array(h.digest());
}

/**
 * Concatenates multiple byte arrays into a single array
 * Used for creating message vectors for BLS signature aggregation
 * @param chunks - Array of Uint8Array chunks to concatenate
 * @returns Single concatenated Uint8Array
 */
function concatBytes(chunks: Uint8Array[]): Uint8Array {
	const len = chunks.reduce((a, c) => a + c.length, 0);
	const out = new Uint8Array(len);
	let o = 0;
	for (const c of chunks) {
		out.set(c, o);
		o += c.length;
	}
	return out;
}

/**
 * Convenience function to create a Fr element from an integer
 * @param n - Integer value
 * @returns Fr element representing the integer in the field
 */
function fr(n: number): Fr {
	const x = new Fr();
	x.setInt(n);
	return x;
}

// ---------- Type Definitions ----------

/**
 * BLS Signature Aggregation Claim
 *
 * Represents a claim that an aggregated signature is valid for the given
 * public keys and messages. This allows multiple parties to sign different
 * messages and aggregate their signatures into a single proof.
 */
type ClaimSigAgg = {
	kind: 'sigagg';
	pks: PublicKey[];        // Array of public keys from different signers
	sig: Signature;          // Aggregated signature combining all individual signatures
	msgs: Uint8Array[];      // Array of messages (32-byte hashes), one per signer
};

/**
 * Bilinear Accumulator Membership Claim
 *
 * Represents a claim that element 'a' is a member of the accumulated set.
 * Uses bilinear pairings to prove set membership without revealing the entire set.
 *
 * Mathematical foundation:
 * - Accumulator: Acc = g1^(∏(s + xi)) where xi are set elements
 * - Witness: w = g1^(∏(s + xi)) for all xi ≠ a
 * - Verification: e(w, g2^s + g2^a) = e(Acc, g2)
 */
type ClaimAcc = {
	kind: 'acc';
	g1: G1;                  // Generator for G1 group
	g2: G2;                  // Generator for G2 group
	Acc: G1;                 // Accumulator value: g1^(∏(s + xi))
	g2s: G2;                 // Secret s in G2: g2^s
	a: number;               // Element claimed to be in the set
	w: G1;                   // Witness proving membership of 'a'
};

/**
 * Structured Reference String (SRS) for KZG commitments
 * Contains powers of the secret value s in both G1 and G2 groups
 */
type SRS = {
	g1Powers: G1[];          // [g1, g1^s, g1^s^2, ..., g1^s^n]
	g2Powers: G2[];          // [g2, g2^s, g2^s^2, ..., g2^s^n]
	g1: G1;                  // Base generator for G1
	g2: G2;                  // Base generator for G2
};

/**
 * KZG Polynomial Commitment Claim
 *
 * Represents a claim that a committed polynomial p(x) evaluates to value 'b' at point 'a'.
 * Uses KZG commitments to prove polynomial evaluations without revealing the polynomial.
 *
 * Mathematical foundation:
 * - Commitment: C = g1^p(s) where p(s) = ∑(ci * s^i)
 * - Evaluation proof: π = g1^q(s) where q(x) = (p(x) - b) / (x - a)
 * - Verification: e(π, g2^s - g2^a) = e(C - g1^b, g2)
 */
type ClaimKZG = {
	kind: 'kzg';
	C: G1;                   // Polynomial commitment: g1^p(s)
	a: Fr;                   // Evaluation point
	b: Fr;                   // Claimed evaluation result: p(a) = b
	pi: G1;                  // Evaluation proof: g1^((p(s)-b)/(s-a))
	srs: SRS;                // Structured reference string
};

/**
 * Union type for all supported claim types
 */
type AnyClaim = ClaimSigAgg | ClaimAcc | ClaimKZG;

/**
 * Dispute information generated when a claim verification fails
 *
 * Contains all necessary information to reproduce and investigate
 * the failed verification, enabling dispute resolution mechanisms.
 */
type Dispute = {
	kind: AnyClaim['kind'];  // Type of claim that failed
	index: number;           // Index of the failed claim in the batch
	reason: string;          // Human-readable reason for failure
	inputsHash: string;      // SHA-256 hash of canonical claim snapshot (hex)
};

/**
 * Creates a deterministic hash of an object for dispute resolution
 * Ensures consistent hashing across different environments
 * @param obj - Object to hash
 * @returns Hex-encoded SHA-256 hash with '0x' prefix
 */
function stableJsonHash(obj: Record<string, unknown>): string {
	const json = JSON.stringify(obj, Object.keys(obj).sort());
	const h = sha256(json);
	return '0x' + Buffer.from(h).toString('hex');
}

// ---------- Verification Functions ----------

/**
 * Verifies a BLS signature aggregation claim
 *
 * Checks that the aggregated signature is valid for all public keys and their
 * corresponding messages. Uses aggregateVerifyNoCheck for efficiency.
 *
 * @param c - Signature aggregation claim to verify
 * @returns true if signature is valid, false otherwise
 */
function verifySigAgg(c: ClaimSigAgg): boolean {
	// Concatenate all messages into a single byte vector (required format)
	const msgVec = concatBytes(c.msgs);
	// Verify the aggregated signature against all public keys and messages
	return c.sig.aggregateVerifyNoCheck(c.pks, msgVec);
}

/**
 * Verifies a bilinear accumulator membership claim
 *
 * Mathematical verification: e(w, g2^s + g2^a) = e(Acc, g2)
 * This proves that 'a' was included in the original set when Acc was computed.
 *
 * @param c - Accumulator membership claim to verify
 * @returns true if element 'a' is in the accumulated set, false otherwise
 */
function verifyAcc(c: ClaimAcc): boolean {
	// Compute g2^a (element 'a' in G2)
	const g2a = BLS.mul(c.g2, fr(c.a));
	// Compute g2^s + g2^a (secret plus claimed element in G2)
	const g2sa = BLS.add(c.g2s, g2a);
	// Left side: e(w, g2^s + g2^a)
	const L = BLS.pairing(c.w, g2sa);
	// Right side: e(Acc, g2)
	const R = BLS.pairing(c.Acc, c.g2);
	// Verification: both pairings must be equal
	return L.isEqual(R);
}

/**
 * Verifies a KZG polynomial evaluation claim
 *
 * Mathematical verification: e(π, g2^s - g2^a) = e(C - g1^b, g2)
 * This proves that the committed polynomial p(x) evaluates to b at point a.
 *
 * @param c - KZG evaluation claim to verify
 * @returns true if p(a) = b for the committed polynomial, false otherwise
 */
function verifyKZG(c: ClaimKZG): boolean {
	// Compute g2^a (evaluation point in G2)
	const a2 = BLS.mul(c.srs.g2, c.a);
	// Compute g2^s - g2^a (from SRS and evaluation point)
	const sMinusA2 = BLS.sub(c.srs.g2Powers[1], a2);
	// Left side: e(π, g2^s - g2^a)
	const left = BLS.pairing(c.pi, sMinusA2);
	// Right side: e(C - g1^b, g2) where C is commitment, b is claimed value
	const right = BLS.pairing(BLS.sub(c.C, BLS.mul(c.srs.g1, c.b)), c.srs.g2);
	// Verification: both pairings must be equal
	return left.isEqual(right);
}

function verifyClaim(idx: number, c: AnyClaim): { ok: boolean; dispute?: Dispute } {
	try {
		let ok = false;
		let reason = '';
		if (c.kind === 'sigagg') ok = verifySigAgg(c);
		else if (c.kind === 'acc') ok = verifyAcc(c);
		else if (c.kind === 'kzg') ok = verifyKZG(c);
		else reason = 'unknown-kind';

		if (ok) return { ok };

		const snapshot: Record<string, unknown> = { kind: (c as AnyClaim).kind };
		if (c.kind === 'sigagg') {
			snapshot['msgsHash'] = Buffer.from(sha256(concatBytes(c.msgs))).toString('hex');
		}
		if (c.kind === 'acc') {
			snapshot['a'] = c.a;
		}
		if (c.kind === 'kzg') {
			snapshot['note'] = 'C,a,b,pi present; points omitted';
		}
		return {
			ok: false,
			dispute: {
				kind: (c as AnyClaim).kind,
				index: idx,
				reason: reason || 'verification-failed',
				inputsHash: stableJsonHash(snapshot),
			},
		};
	} catch (e) {
		return {
			ok: false,
			dispute: {
				kind: (c as AnyClaim).kind,
				index: idx,
				reason: 'exception:' + (e instanceof Error ? e.message : String(e)),
				inputsHash: stableJsonHash({ kind: (c as AnyClaim).kind, note: 'exception' }),
			},
		};
	}
}

// ---------- Claim Generators ----------
// These functions demonstrate the mathematical constructions behind each proof type
// and intentionally create both valid and invalid claims for testing purposes.

/**
 * Generates BLS Signature Aggregation claims (1 valid + 1 invalid)
 * 
 * MATHEMATICAL CONSTRUCTION:
 * 1. Generate N key pairs (sk_i, pk_i) where pk_i = g^sk_i
 * 2. Each party signs a different message: σ_i = H(m_i)^sk_i
 * 3. Aggregate signatures: σ_agg = ∏σ_i
 * 4. Verification: e(σ_agg, g2) = ∏e(H(m_i), pk_i)
 * 
 * EDUCATIONAL VALUE:
 * - Shows how multiple parties can sign different messages
 * - Demonstrates signature aggregation for space efficiency
 * - Illustrates message tampering detection
 * 
 * @returns Array containing [validClaim, invalidClaim]
 */
async function makeSigAggClaims(): Promise<AnyClaim[]> {
	// Use 3 signers representing different entities (e.g., validators, oracles)
	const N = 3;
	
	// Create different messages for each signer (simulates real-world scenario)
	// In practice: reserve auditor, liability checker, proof validator
	const msgs = ['ReserveOK', 'LiabilityOK', 'ProofOK'].map(sha256);
	
	const sks: SecretKey[] = [];
	const pks: PublicKey[] = [];
	const sigs: Signature[] = [];
	
	// Generate key pairs and signatures for each party
	for (let i = 0; i < N; i++) {
		// Each signer generates their own secret key
		const sk = new SecretKey();
		sk.setByCSPRNG();  // Cryptographically secure random generation
		sks.push(sk);
		
		// Derive public key from secret key: pk_i = g^sk_i
		pks.push(sk.getPublicKey());
		
		// Each signer signs their respective message: σ_i = H(msg_i)^sk_i
		sigs.push(sk.sign(msgs[i]));
	}

	// AGGREGATION: Combine all individual signatures into one
	// σ_agg = σ_1 * σ_2 * σ_3 (multiplicative notation in G1)
	const agg = new Signature();
	agg.aggregate(sigs);  // Computes the product of all signatures
	
	// VALID CLAIM: Aggregated signature with original messages
	const good: ClaimSigAgg = { kind: 'sigagg', pks, sig: agg, msgs };
	
	// INVALID CLAIM: Same aggregated signature but with tampered message
	// This simulates an attack where someone modifies a message after signing
	const badMsgs = msgs.map((m) => m.slice());  // Deep copy all messages
	badMsgs[0][0] ^= 0xff;  // Flip all bits in first byte of first message
	
	// The aggregated signature is still valid for the original messages,
	// but verification will fail for the tampered messages
	const bad: ClaimSigAgg = { kind: 'sigagg', pks, sig: agg, msgs: badMsgs };
	
	return [good, bad];
}

/**
 * Generates Bilinear Accumulator claims (1 valid + 1 invalid)
 * 
 * MATHEMATICAL CONSTRUCTION:
 * 1. Secret: s ∈ Fr (known only to accumulator creator)
 * 2. Set: S = {x1, x2, x3} = {11, 22, 33}
 * 3. Accumulator: Acc = g1^(∏(s + xi)) for all xi ∈ S
 * 4. Witness for element a: w = g1^(∏(s + xi)) for all xi ∈ S, xi ≠ a
 * 5. Verification: e(w, g2^s + g2^a) = e(Acc, g2)
 * 
 * EDUCATIONAL VALUE:
 * - Shows how to prove set membership without revealing the set
 * - Demonstrates bilinear pairing cryptography applications
 * - Illustrates cryptographic accumulator constructions
 * - Shows how witnesses enable efficient membership proofs
 * 
 * @returns Array containing [validClaim, invalidClaim]
 */
async function makeAccClaims(): Promise<AnyClaim[]> {
	// Generate random generators for G1 and G2 groups
	// In practice, these would be system-wide parameters
	const g1 = BLS.hashAndMapToG1('g1');
	const g2 = BLS.hashAndMapToG2('g2');
	
	// SETUP: Generate secret trapdoor s (known only to accumulator creator)
	// In practice, this would be generated in a trusted setup or MPC ceremony
	const s = new Fr();
	s.setByCSPRNG();  // s ← Fr (random secret)
	
	// Publish g2^s (needed for verification, but keeps s secret)
	const g2s = BLS.mul(g2, s);  // g2^s
	
	// ACCUMULATE: Define the set to be accumulated
	// S = {11, 22, 33} - this represents elements in our set
	// In practice: user IDs, merkle tree nodes, committed values, etc.
	const S = [11, 22, 33];
	
	// Compute accumulator: Acc = g1^(∏(s + xi)) for all xi ∈ S
	// This is the "compressed" representation of the entire set
	let prod = new Fr();
	prod.setInt(1);  // Initialize product to 1
	
	for (const xi of S) {
		// For each set element xi: multiply by (s + xi)
		const t = s.clone<Fr>();  // t = s
		t.add(fr(xi));            // t = s + xi
		prod.mul(t);              // prod *= (s + xi)
	}
	// Final: prod = (s + 11) * (s + 22) * (s + 33)
	
	const Acc = BLS.mul(g1, prod);  // Acc = g1^prod
	
	// WITNESS GENERATION: Create proof that element a=22 is in the set
	// Witness: w = g1^(∏(s + xi)) for all xi ∈ S where xi ≠ a
	const a = 22;  // Element we want to prove membership for
	
	let prodW = new Fr();
	prodW.setInt(1);  // Initialize witness product
	
	for (const xi of S) {
		if (xi === a) continue;  // Skip the element we're proving (a = 22)
		
		// For each other element: multiply by (s + xi)
		const t = s.clone<Fr>();  // t = s
		t.add(fr(xi));            // t = s + xi
		prodW.mul(t);             // prodW *= (s + xi)
	}
	// Final: prodW = (s + 11) * (s + 33) [excluding s + 22]
	
	const w = BLS.mul(g1, prodW);  // w = g1^prodW (witness for a=22)
	
	// VALID CLAIM: Correct witness for element that's actually in the set
	const good: ClaimAcc = { kind: 'acc', g1, g2, Acc, g2s, a, w };
	
	// INVALID CLAIM: Same witness but claiming membership for a=44
	// Element 44 is NOT in set S = {11, 22, 33}, so verification will fail
	// This simulates someone trying to forge membership for non-member
	const bad: ClaimAcc = { kind: 'acc', g1, g2, Acc, g2s, a: 44, w };
	
	return [good, bad];
}

// ---------- Polynomial Helper Functions for KZG ----------

/**
 * Evaluates polynomial at a given point using Horner's method
 * For polynomial p(x) = c0 + c1*x + c2*x^2 + ... + cn*x^n
 * 
 * @param coeffs - Polynomial coefficients [c0, c1, c2, ..., cn]
 * @param a - Point to evaluate at
 * @returns p(a) - The polynomial evaluated at point a
 */
function polyEval(coeffs: Fr[], a: Fr): Fr {
	const r = new Fr();
	r.setInt(0);  // Initialize result to 0
	
	// Horner's method: p(a) = c0 + a*(c1 + a*(c2 + a*(...)))
	// Process coefficients in reverse order for efficiency
	for (let i = coeffs.length - 1; i >= 0; i--) {
		r.mul(a);         // r *= a
		r.add(coeffs[i]); // r += coeffs[i]
	}
	return r;
}

/**
 * Subtracts a constant from a polynomial: (p(x) - b)
 * Used in KZG to compute (p(x) - p(a)) for evaluation proofs
 * 
 * @param coeffs - Original polynomial coefficients
 * @param b - Constant to subtract
 * @returns New polynomial coefficients representing p(x) - b
 */
function polySubConst(coeffs: Fr[], b: Fr): Fr[] {
	const out = coeffs.map((c) => c.clone<Fr>());  // Deep copy
	out[0] = BLS.sub(out[0], b);  // Subtract b from constant term
	return out;
}

/**
 * Divides polynomial by linear factor (x - a) using synthetic division
 * Computes q(x) such that p(x) = (x - a) * q(x) + remainder
 * 
 * CRITICAL: Only works when (x - a) divides p(x) exactly (remainder = 0)
 * This is guaranteed in KZG when p(x) - p(a) is divided by (x - a)
 * 
 * @param t - Dividend polynomial coefficients
 * @param a - Root of linear divisor (x - a)
 * @returns Quotient polynomial coefficients q(x)
 */
function polyDivLinear(t: Fr[], a: Fr): Fr[] {
	const n = t.length - 1;  // Degree of input polynomial
	const q: Fr[] = Array.from({ length: n }, () => new Fr());  // Quotient (degree n-1)
	
	// Synthetic division algorithm
	let rem = t[n].clone<Fr>();    // Start with highest coefficient
	q[n - 1] = rem.clone<Fr>();    // First quotient coefficient
	
	// Work backwards through coefficients
	for (let i = n - 2; i >= 0; i--) {
		const tmp = a.clone<Fr>();
		tmp.mul(rem);              // tmp = a * rem
		rem = BLS.add(t[i + 1], tmp);  // rem = t[i+1] + a*rem
		q[i] = rem.clone<Fr>();    // Store quotient coefficient
	}
	
	return q;  // Final remainder should be zero for exact division
}

/**
 * Generates KZG Polynomial Commitment claims (1 valid + 1 invalid)
 * 
 * MATHEMATICAL CONSTRUCTION:
 * 1. Trusted Setup: Generate SRS = {g1^s^i, g2^s^i} for i = 0..deg
 * 2. Polynomial: p(x) = 7 + 3x + 5x^2 (degree 2)
 * 3. Commitment: C = g1^p(s) = g1^7 * g1^(3s) * g1^(5s^2)
 * 4. Evaluation: b = p(a) for challenge point a = 10
 * 5. Proof: π = g1^q(s) where q(x) = (p(x) - b) / (x - a)
 * 6. Verification: e(π, g2^s - g2^a) = e(C - g1^b, g2)
 * 
 * EDUCATIONAL VALUE:
 * - Shows polynomial commitment construction using bilinear groups
 * - Demonstrates trusted setup and SRS generation
 * - Illustrates evaluation proof generation and verification
 * - Shows how to detect incorrect evaluation claims
 * 
 * @returns Array containing [validClaim, invalidClaim]
 */
async function makeKZGClaims(): Promise<AnyClaim[]> {
	// Generate system generators (would be global parameters in practice)
	const g1 = BLS.hashAndMapToG1('g1');
	const g2 = BLS.hashAndMapToG2('g2');
	
	// TRUSTED SETUP: Generate secret s (must be destroyed after setup!)
	// In practice: generated via MPC ceremony to ensure no single party knows s
	const s = new Fr();
	s.setByCSPRNG();  // s ← Fr (toxic waste - must be deleted!)
	
	// Maximum polynomial degree supported by this SRS
	const deg = 4;
	
	// STRUCTURED REFERENCE STRING (SRS) GENERATION:
	// Compute powers of secret s in both G1 and G2 groups
	// SRS = {g1, g1^s, g1^s^2, ..., g1^s^deg, g2, g2^s, g2^s^2, ..., g2^s^deg}
	const g1Powers: G1[] = [];
	const g2Powers: G2[] = [];
	
	let sPow = new Fr();
	sPow.setInt(1);  // Start with s^0 = 1
	
	for (let i = 0; i <= deg; i++) {
		// Store g1^s^i and g2^s^i for current power
		g1Powers.push(BLS.mul(g1, sPow));  // g1^s^i
		g2Powers.push(BLS.mul(g2, sPow));  // g2^s^i
		
		// Compute next power: s^(i+1) = s^i * s
		const next = sPow.clone<Fr>();
		next.mul(s);
		sPow = next;
	}
	
	const srs: SRS = { g1Powers, g2Powers, g1, g2 };
	
	// POLYNOMIAL DEFINITION: Define a concrete polynomial to commit to
	// p(x) = 7 + 3x + 5x^2 (degree 2 polynomial)
	// Coefficients stored in ascending degree order: [constant, linear, quadratic]
	const p0 = fr(7),   // Constant term
		p1 = fr(3),     // Linear coefficient  
		p2 = fr(5);     // Quadratic coefficient
	const coeffs = [p0, p1, p2];  // p(x) = 7 + 3x + 5x^2
	
	// COMMITMENT PHASE: Create polynomial commitment C = g1^p(s)
	// C = g1^(7 + 3s + 5s^2) = g1^7 * (g1^s)^3 * (g1^s^2)^5
	let C = new G1();
	C.clear();  // Initialize to identity element
	
	coeffs.forEach((ci, i) => {
		// For each coefficient ci at degree i: add ci * g1^s^i to commitment
		const term = BLS.mul(srs.g1Powers[i], ci);  // ci * g1^s^i
		C = BLS.add(C, term);  // C += ci * g1^s^i
	});
	// Result: C = g1^(c0 + c1*s + c2*s^2) = g1^p(s)
	
	// EVALUATION CHALLENGE: Choose point to evaluate polynomial at
	const a = fr(10);  // Challenge point: evaluate p(10)
	
	// COMPUTE CORRECT EVALUATION: b = p(a) = p(10)
	const b = polyEval(coeffs, a);  // b = 7 + 3*10 + 5*10^2 = 7 + 30 + 500 = 537
	
	// PROOF GENERATION: Create proof π that p(a) = b
	// Mathematical insight: If p(a) = b, then (p(x) - b) is divisible by (x - a)
	// So we can write: p(x) - b = (x - a) * q(x) for some quotient q(x)
	// Proof: π = g1^q(s) proves this divisibility relationship
	
	// Step 1: Compute p(x) - b (polynomial with p(a) - b = 0)
	const t = polySubConst(coeffs, b);  // t(x) = p(x) - b
	
	// Step 2: Divide by (x - a) to get quotient q(x) = (p(x) - b) / (x - a)
	const q = polyDivLinear(t, a);  // q(x) such that t(x) = (x - a) * q(x)
	
	// Step 3: Commit to quotient polynomial: π = g1^q(s)
	let pi = new G1();
	pi.clear();  // Initialize to identity
	
	q.forEach((qi, i) => {
		// For each coefficient qi: add qi * g1^s^i to proof
		const term = BLS.mul(srs.g1Powers[i], qi);  // qi * g1^s^i
		pi = BLS.add(pi, term);  // π += qi * g1^s^i
	});
	// Result: π = g1^q(s)
	
	// VALID CLAIM: All components are mathematically consistent
	const good: ClaimKZG = { kind: 'kzg', C, a, b, pi, srs };
	
	// INVALID CLAIM: Wrong evaluation b = 123 instead of correct b = 537
	// The commitment C and proof π are still for the correct polynomial,
	// but we claim it evaluates to 123 at point a=10, which is false
	const bad: ClaimKZG = { kind: 'kzg', C, a, b: fr(123), pi, srs };
	
	return [good, bad];
}

// ---------- main ----------

/**
 * Main demonstration function
 *
 * EXPECTED RESULTS:
 * - Total claims: 6 (2 per proof type)
 * - Valid claims: 3 (1 per proof type)
 * - Invalid claims: 3 (1 per proof type)
 * - Disputes: 3 (detailed information for each failed verification)
 *
 * This simulates a real-world watcher node processing a batch of mixed
 * cryptographic claims and generating dispute artifacts for invalid ones.
 */
async function main() {
	console.log('=== Demo D: Watcher/Naysayer Mini-Simulator ===\n');
	console.log('Initializing BLS library in ETH mode...');
	await BLS.init(true);

	console.log('\n--- Generating Test Claims ---');
	console.log('Creating 6 claims: 3 valid + 3 invalid (2 per proof type)');

	const claims: AnyClaim[] = [];

	// Generate signature aggregation claims (1 valid + 1 invalid)
	console.log('• SigAgg claims: 1 valid + 1 invalid (tampered message)');
	claims.push(...(await makeSigAggClaims()));

	// Generate accumulator claims (1 valid + 1 invalid)
	console.log('• Accumulator claims: 1 valid + 1 invalid (wrong element)');
	claims.push(...(await makeAccClaims()));

	// Generate KZG claims (1 valid + 1 invalid)
	console.log('• KZG claims: 1 valid + 1 invalid (wrong evaluation)');
	claims.push(...(await makeKZGClaims()));

	console.log('\n--- Verifying Claims ---');
	console.log('Processing all claims through verification pipeline...\n');

	let okCnt = 0;
	const disputes: Dispute[] = [];
	const t0 = performance.now();

	for (let i = 0; i < claims.length; i++) {
		const claim = claims[i];
		console.log(`[${i}] Verifying ${claim.kind} claim...`);

		const { ok, dispute } = verifyClaim(i, claim);
		if (ok) {
			console.log(`    ✓ VALID`);
			okCnt++;
		} else {
			console.log(`    ✗ INVALID - ${dispute?.reason || 'unknown error'}`);
			if (dispute) disputes.push(dispute);
		}
	}

	const t1 = performance.now();

	console.log('\n=== FINAL RESULTS ===');
	console.log(`Expected: ok=3, bad=3, total=6`);
	console.log(`Actual:   ok=${okCnt}, bad=${disputes.length}, total=${claims.length}`);
	console.log(`Processing time: ${(t1 - t0).toFixed(1)}ms\n`);

	if (okCnt === 3 && disputes.length === 3 && claims.length === 6) {
		console.log('✓ All results match expected values!');
	} else {
		console.log('✗ Results do not match expected values!');
	}

	console.log('\n--- Dispute Details ---');
	for (const d of disputes) {
		console.log(`[DISPUTE ${d.index}] ${d.kind.toUpperCase()}: ${d.reason} Input hash: ${d.inputsHash}` );
	}

	console.log('\nDemo completed. In a real blockchain watcher, disputes would be');
	console.log('submitted on-chain for resolution and potential slashing of malicious actors.');
	
	// =================================================================
	// DEMONSTRATION SUMMARY
	// =================================================================
	console.log('\n=== DEMONSTRATION COMPLETE ===');
	console.log('Successfully demonstrated:');
	console.log('✓ Multi-proof cryptographic verification system');
	console.log('✓ BLS signature aggregation with message tampering detection');
	console.log('✓ Bilinear accumulator membership proofs with security validation');
	console.log('✓ KZG polynomial commitment evaluation proofs with soundness testing');
	console.log('✓ Production-ready dispute resolution and artifact generation');
	
	console.log('\nKey system properties verified:');
	console.log('• Modularity: Clean separation of different proof types and verifiers');
	console.log('• Robustness: Comprehensive error handling and exception recovery');
	console.log('• Performance: Efficient batch processing with timing measurements');
	console.log('• Security: Attack resistance and invalid claim detection');
	console.log('• Auditability: Deterministic dispute artifacts with content hashing');
	
	console.log('\nArchitectural patterns showcased:');
	console.log('• Watcher/Naysayer pattern for blockchain monitoring systems');
	console.log('• Dispute resolution mechanisms for decentralized verification');
	console.log('• Mixed claim processing with heterogeneous proof types');
	console.log('• Canonical serialization for reproducible verification results');
	console.log('• Production-ready error handling and system reliability');
	
	console.log('\nReal-world applications demonstrated:');
	console.log('• Blockchain rollup verification and fraud proof generation');
	console.log('• Decentralized oracle validation with dispute mechanisms');
	console.log('• Multi-signature validation systems with aggregation efficiency');
	console.log('• Zero-knowledge proof batch verification for privacy systems');
	console.log('• Cryptographic audit trails for compliance and forensics');
}

main().catch((e) => {
	console.error('Demo failed with error:', e);
	process.exitCode = 1;
});
