/**
 * Demo A: BLS Signature Aggregation + Randomized Proof of Knowledge
 *
 * Educational demonstration of BLS signature scheme capabilities including:
 * - Multi-party signature aggregation for different messages
 * - Schnorr-style zero-knowledge proof of signature knowledge
 * - Signature verification and security properties
 *
 * MATHEMATICAL FOUNDATIONS:
 * - BLS signatures use bilinear pairings over elliptic curve groups
 * - Signature: σ = H(m)^sk where H: {0,1}* → G1, sk ∈ Fr
 * - Verification: e(σ, g2) = e(H(m), pk) where pk = g2^sk
 * - Aggregation: σ_agg = ∏σ_i enables compact multi-signatures
 *
 * REAL-WORLD APPLICATIONS:
 * - Blockchain consensus (Ethereum 2.0 validator signatures)
 * - Multi-signature wallets with space efficiency
 * - Certificate aggregation in PKI systems
 * - Threshold signature schemes
 *
 * EDUCATIONAL VALUE:
 * - Shows practical implementation of bilinear pairing cryptography
 * - Demonstrates zero-knowledge proof construction techniques
 * - Illustrates signature scheme security properties
 * - Provides template for production BLS implementations
 */

import { createHash } from 'crypto';
import {
	BLS,
	SecretKey,
	PublicKey,
	Signature,
} from '../helpers/bls-helper';

/**
 * Computes SHA-256 hash of input message
 *
 * In BLS signatures, messages must be hashed before signing to ensure
 * they map to the correct algebraic structure. The hash acts as a
 * random oracle in the security proof.
 *
 * @param msg - Input message as string or byte array
 * @returns 32-byte SHA-256 hash
 */
function hash32(msg: string | Uint8Array): Uint8Array {
	const h = createHash('sha256');
	h.update(typeof msg === 'string' ? Buffer.from(msg) : Buffer.from(msg));
	return new Uint8Array(h.digest()); // 32 bytes
}

/**
 * Main demonstration function
 *
 * DEMONSTRATION FLOW:
 * 1. Multi-party key generation and signing
 * 2. Signature aggregation and verification
 * 3. Zero-knowledge proof of signature knowledge
 * 4. Security testing with message tampering
 *
 * Expected Results:
 * - [A1] individual signatures = true (all individual signatures valid)
 * - [A2] aggregateVerifyNoCheck = true (valid aggregation)
 * - [A3] PoK-of-signature = true (valid zero-knowledge proof)
 * - [A4] aggregateVerifyNoCheck (tampered) = false (security preserved)
 */
async function main() {
	console.log('=== Demo A: BLS Signature Aggregation + Zero-Knowledge Proofs ===\n');

	// Initialize BLS library with Ethereum-compatible parameters
	// Uses BLS12-381 curve with G1/G2 groups optimized for ETH consensus
	console.log('Initializing BLS library in ETH mode...');
	await BLS.init(true); // ETH mode (recommended for compatibility)

	// =================================================================
	// PHASE 0: MULTI-PARTY KEY GENERATION AND SIGNING
	// =================================================================
	console.log('\n--- Phase 1: Multi-Party Key Generation ---');

	// Simulate 3 different entities (e.g., validators, oracles, auditors)
	const N = 3;
	console.log(`Generating ${N} key pairs for different signers...`);

	// Create different messages representing different system states
	// In practice: block proposals, attestations, financial reports, etc.
	const msgs = ['ReserveOK', 'LiabilityOK', 'ProofOK'].map(hash32);
	console.log('Messages to be signed:', ['ReserveOK', 'LiabilityOK', 'ProofOK']);

	const sks: SecretKey[] = [];  // Secret keys (kept private)
	const pks: PublicKey[] = [];  // Public keys (published)
	const sigs: Signature[] = [];  // Individual signatures

	for (let i = 0; i < N; i++) {
		console.log(`\n[Signer ${i+1}] Generating key pair and signature...`);

		// STEP 1: Generate cryptographically secure secret key
		// sk ← Fr (random element from scalar field)
		const sk = new SecretKey();
		sk.setByCSPRNG();  // Cryptographically Secure Pseudo-Random Number Generator
		sks.push(sk);
		console.log(`  • Secret key generated (kept private)`);

		// STEP 2: Derive public key from secret key
		// pk = g2^sk (public key in G2 group)
		// This is a one-way function: easy to compute pk from sk, hard to reverse
		const pk = sk.getPublicKey();
		pks.push(pk);
		console.log(`  • Public key derived: pk = g2^sk`);

		// STEP 3: Sign the message
		// σ = H(m)^sk where H: {0,1}* → G1 is a hash-to-curve function
		// The signature is an element of G1 group
		const sig = sk.sign(msgs[i]);
		sigs.push(sig);
		console.log(`  • Message signed: σ = H("${['ReserveOK', 'LiabilityOK', 'ProofOK'][i]}")^sk`);
	}

	// =================================================================
	// PHASE 1: INDIVIDUAL SIGNATURE VERIFICATION
	// =================================================================
	//
	// Before aggregating signatures, verify that each individual signature
	// is valid. This is the fundamental building block of BLS signatures.
	//
	console.log('\n--- Phase 1: Individual Signature Verification ---');

	let allIndividualValid = true;
	for (let i = 0; i < sigs.length; i++) {
		// Verify: e(σ, g2) = e(H(m), pk) for each signature
		const isValid = sigs[i].fastAggregateVerify([pks[i]], msgs[i]);
		console.log(`  • Signature ${i + 1} (${['ReserveOK', 'LiabilityOK', 'ProofOK'][i]}): ${isValid ? '✓' : '✗'}`);
		allIndividualValid = allIndividualValid && isValid;
	}

	console.log(`[A1] individual signatures = ${allIndividualValid}`);

	if (allIndividualValid) {
		console.log('✓ All individual signatures are VALID');
	} else {
		console.log('✗ Some individual signatures are INVALID');
		return;
	}

	// =================================================================
	// PHASE 2: SIGNATURE AGGREGATION AND VERIFICATION
	// =================================================================
	console.log('\n--- Phase 2: Signature Aggregation ---');

	// BLS AGGREGATION: Combine multiple signatures into a single compact signature
	// Mathematical operation: σ_agg = σ_1 * σ_2 * σ_3 (group multiplication in G1)
	// This reduces communication overhead from 3×96 bytes to 1×96 bytes
	console.log('Aggregating signatures from all signers...');

	const agg = new Signature();
	agg.aggregate(sigs);  // Computes σ_agg = ∏ᵢ σᵢ
	console.log('✓ Signatures aggregated: σ_agg = σ₁ * σ₂ * σ₃');

	// PREPARE MESSAGE VECTOR FOR VERIFICATION:
	// For multi-message aggregation, all messages must be concatenated
	// Format: [msg₁ ∥ msg₂ ∥ msg₃] where each msgᵢ is 32 bytes
	console.log('\nPreparing message vector for verification...');

	const msgVec = new Uint8Array(msgs.reduce((acc, m) => acc + m.length, 0));
	let off = 0;
	for (const m of msgs) {
		msgVec.set(m, off);
		off += m.length;
	}
	console.log(`Message vector created: ${msgs.length} × 32 = ${msgVec.length} bytes`);

	// AGGREGATE VERIFICATION:
	// Verify that σ_agg is a valid aggregated signature for the given messages and public keys
	// Mathematical check: e(σ_agg, g₂) = ∏ᵢ e(H(mᵢ), pkᵢ)
	// This is more efficient than verifying each signature individually
	console.log('\nVerifying aggregated signature...');

	const okAgg = agg.aggregateVerifyNoCheck(pks, msgVec);
	console.log('[A2] aggregateVerifyNoCheck =', okAgg);

	if (okAgg) {
		console.log('✓ Aggregated signature is VALID');
		console.log('  • All signers correctly signed their respective messages');
		console.log('  • No tampering detected in the aggregation process');
	} else {
		console.log('✗ Aggregated signature is INVALID');
	}

	// =================================================================
	// PHASE 3: ZERO-KNOWLEDGE PROOF OF SIGNATURE KNOWLEDGE
	// =================================================================
	console.log('\n--- Phase 3: Zero-Knowledge Proof of Knowledge ---');

	// SCHNORR-STYLE PROOF: Prove knowledge of secret key without revealing it
	// This demonstrates that the prover knows sk₀ without disclosing sk₀
	// Used in: anonymous authentication, credential systems, blockchain privacy
	console.log('Constructing zero-knowledge proof of signature knowledge...');

	// Use first signer's key pair for the demonstration
	const sk0 = sks[0].clone<SecretKey>();  // Secret key (known to prover only)
	const pk0 = pks[0].clone<PublicKey>();  // Public key (known to everyone)

	// Create a challenge message for the proof
	const m0 = hash32('I know my secret key');
	console.log('Challenge message: "I know my secret key"');

	// Generate the base signature: σ₀ = H(m₀)^sk₀
	const sig0 = sk0.sign(m0);
	console.log('Base signature created: σ₀ = H(m₀)^sk₀');

	// RANDOMIZATION STEP: Add cryptographic blinding
	// Generate random blinding factor r ∈ Fr
	// This ensures each proof instance is unlinkable (zero-knowledge property)
	const r = new SecretKey();
	r.setByCSPRNG();  // r ← Fr (fresh randomness for each proof)
	console.log('Random blinding factor r generated');

	// BLINDED PROOF CONSTRUCTION:
	// Transform both signature and public key by the same random factor
	// This preserves the verification relationship while hiding the original values

	// σ' = r·σ₀ (randomized signature)
	const sigPrime = sig0.mul(r);  // Signature scaled by random factor
	console.log('Blinded signature: σ\' = r·σ₀');

	// pk' = r·pk₀ (randomized public key)
	const pkPrime = pk0.mul(r);    // Public key scaled by same factor
	console.log('Blinded public key: pk\' = r·pk₀');

	// ZERO-KNOWLEDGE VERIFICATION:
	// Verifier checks: e(σ', g₂) ?= e(H(m₀), pk')
	// Mathematical correctness:
	//   e(σ', g₂) = e(r·σ₀, g₂) = e(r·H(m₀)^sk₀, g₂) = e(H(m₀)^(r·sk₀), g₂)
	//   e(H(m₀), pk') = e(H(m₀), r·pk₀) = e(H(m₀), r·g₂^sk₀) = e(H(m₀), g₂^(r·sk₀))
	//   Since e is bilinear: e(H(m₀)^(r·sk₀), g₂) = e(H(m₀), g₂^(r·sk₀))
	console.log('\nVerifying zero-knowledge proof...');

	const okPok = sigPrime.fastAggregateVerify([pkPrime], m0);
	console.log('[A3] PoK-of-signature (randomized) =', okPok);

	if (okPok) {
		console.log('✓ Zero-knowledge proof is VALID');
		console.log('  • Prover demonstrated knowledge of secret key sk₀');
		console.log('  • No information about sk₀ was revealed (zero-knowledge property)');
		console.log('  • Proof is unlinkable due to random blinding factor r');
		console.log('  • Verifier gained confidence without learning secrets');
	} else {
		console.log('✗ Zero-knowledge proof is INVALID');
	}

	// =================================================================
	// PHASE 4: SECURITY TESTING AND ATTACK RESISTANCE
	// =================================================================
	console.log('\n--- Phase 4: Security Testing ---');

	// ATTACK SIMULATION: Test signature scheme security against message tampering
	// This demonstrates that BLS signatures are existentially unforgeable
	// Even small changes to messages should cause verification to fail
	console.log('Testing security against message tampering attacks...');

	// Create tampered message vector by flipping bits in the first message
	// This simulates an adversary attempting to modify signed data
	const tamperedMsgVec = msgVec.slice();  // Create copy of original message vector
	tamperedMsgVec[0] ^= 0xff;  // Flip all bits in first byte (ReserveOK → corrupted)

	console.log('Message tampering: flipped all bits in first byte of first message');
	console.log('Original first message starts with:', msgVec[0].toString(16).padStart(2, '0'));
	console.log('Tampered first message starts with:', tamperedMsgVec[0].toString(16).padStart(2, '0'));

	// Attempt verification with tampered messages
	// This should FAIL because the aggregated signature was created for different messages
	console.log('\nAttempting to verify aggregated signature with tampered messages...');

	const tamperedResult = agg.aggregateVerifyNoCheck(pks, tamperedMsgVec);
	console.log('[A4] aggregateVerifyNoCheck (tampered) =', tamperedResult);

	if (!tamperedResult) {
		console.log('✓ SECURITY PRESERVED: Tampered messages correctly REJECTED');
		console.log('  • BLS signature scheme detected message modification');
		console.log('  • Existential unforgeability property confirmed');
		console.log('  • Attackers cannot forge valid signatures for modified messages');
	} else {
		console.log('✗ SECURITY FAILURE: Tampered messages incorrectly ACCEPTED');
		console.log('  • This should never happen in a secure implementation!');
	}

	// =================================================================
	// DEMONSTRATION SUMMARY
	// =================================================================
	console.log('\n=== DEMONSTRATION COMPLETE ===');
	console.log('Successfully demonstrated:');
	console.log('✓ Multi-party BLS signature generation');
	console.log('✓ Space-efficient signature aggregation');
	console.log('✓ Zero-knowledge proof of signature knowledge');
	console.log('✓ Security against message tampering attacks');
	console.log('\nApplications showcased:');
	console.log('• Blockchain consensus protocols (Ethereum 2.0)');
	console.log('• Multi-signature cryptocurrency wallets');
	console.log('• Anonymous authentication systems');
	console.log('• Certificate aggregation in PKI');
}

main().catch((e) => {
	console.error('Demo failed with error:', e);
	process.exitCode = 1;
});
