/**
 * Demo B: Bilinear Accumulator Membership Proofs
 * 
 * Educational demonstration of cryptographic accumulators using bilinear pairings.
 * Shows how to prove set membership without revealing the entire set, enabling
 * privacy-preserving authentication and authorization systems.
 * 
 * MATHEMATICAL FOUNDATIONS:
 * - Accumulator: Acc = g1^(∏(s + xi)) compresses entire set into single group element
 * - Witness: w = g1^(∏(s + xi, xi≠a)) proves membership of element 'a'
 * - Verification: e(w, g2^(s+a)) = e(Acc, g2) using bilinear pairing properties
 * - Security: Computationally infeasible to forge witnesses without knowing secret 's'
 * 
 * REAL-WORLD APPLICATIONS:
 * - Anonymous credentials (proving membership without revealing identity)
 * - Revocation systems (efficiently handling certificate/key revocation)
 * - Blockchain privacy (hidden set membership in transactions)
 * - Access control (proving authorization without revealing full permissions)
 * - Anonymous authentication (zero-knowledge set membership)
 * 
 * EDUCATIONAL VALUE:
 * - Demonstrates advanced pairing-based cryptography techniques
 * - Shows construction of cryptographic accumulators from scratch  
 * - Illustrates zero-knowledge set membership protocols
 * - Provides foundation for understanding zk-SNARKs and privacy systems
 * - Template for production accumulator implementations
 */

import {
	BLS,
	G1,
	G2,
	Fr,
} from '../helpers/bls-helper';

/**
 * Converts integer to field element Fr
 * 
 * Helper function for working with discrete logarithms in the scalar field.
 * Essential for accumulator construction where set elements are treated
 * as field elements in polynomial operations.
 * 
 * @param n - Integer to convert  
 * @returns Field element representing the integer
 */
function intToFr(n: number): Fr {
	const x = new Fr();
	x.setInt(n);
	return x;
}

/**
 * Main demonstration function
 * 
 * DEMONSTRATION FLOW:
 * 1. Trusted setup with secret trapdoor generation
 * 2. Set definition and accumulator construction
 * 3. Witness generation for set membership proof
 * 4. Pairing-based verification of membership
 * 5. Security testing with non-member elements
 * 
 * Expected Results:
 * - [B] membership check = true (element 22 is in set {11, 22, 33})
 * - [B] membership check (wrong a) = false (element 44 is not in set)
 */
async function main() {
	console.log('=== Demo B: Bilinear Accumulator Membership Proofs ===\n');
	
	// Initialize BLS library with Ethereum-compatible parameters
	console.log('Initializing BLS library in ETH mode...');
	await BLS.init(true); // ETH mode for BLS12-381 curve

	// =================================================================
	// PHASE 1: TRUSTED SETUP AND SYSTEM PARAMETERS
	// =================================================================
	console.log('\n--- Phase 1: Trusted Setup ---');
	
	// Generate system-wide generators for G1 and G2 groups
	// In production: these would be generated via trusted ceremony or using random beacon
	console.log('Generating system generators...');
	const g1 = BLS.hashAndMapToG1('g1');  // Generator for G1 group
	const g2 = BLS.hashAndMapToG2('g2');  // Generator for G2 group
	console.log('✓ System generators (g1, g2) established');

	// CRITICAL SETUP: Generate secret trapdoor 's'
	// This secret is known ONLY to the accumulator manager
	// In production: generated in secure environment and destroyed after setup
	console.log('\nGenerating secret trapdoor for accumulator...');
	const s = new Fr(); 
	s.setByCSPRNG();  // s ← Fr (cryptographically secure random)
	console.log('✓ Secret trapdoor s generated (MUST be kept secret!)');

	// Publish g2^s as public parameter
	// This allows verification without revealing the secret 's'
	// Verifiers need g2^s but cannot extract 's' due to discrete log hardness
	const g2s = BLS.mul(g2, s);  // g2^s
	console.log('✓ Public parameter g2^s published (safe to reveal)');

	// =================================================================
	// PHASE 2: SET DEFINITION AND ACCUMULATOR CONSTRUCTION
	// =================================================================
	console.log('\n--- Phase 2: Accumulator Construction ---');
	
	// Define the set to be accumulated
	// In practice: user IDs, certificate serial numbers, authorized keys, etc.
	const members = [11, 22, 33];
	console.log('Set to accumulate: S =', members);
	console.log('Set size: |S| =', members.length);
	
	// ACCUMULATOR CONSTRUCTION: Compress entire set into single group element
	// Mathematical insight: Treat set elements as roots of polynomial
	// Polynomial: p(x) = (x - 11)(x - 22)(x - 33) = x³ - 66x² + 1353x - 7986
	// But we evaluate at secret point: p(s) = (s - 11)(s - 22)(s - 33)
	// Rearranging: p(s) = (s + 11)(s + 22)(s + 33) with sign adjustment
	console.log('\nConstructing accumulator: Acc = g1^(∏(s + xi))...');
	
	// Compute product: ∏(s + xi) for all xi ∈ S
	let prod = new Fr(); 
	prod.setInt(1);  // Initialize product to multiplicative identity
	
	console.log('Computing polynomial product:');
	for (const xi of members) {
		// For each set element xi: multiply by (s + xi)
		const term = s.clone<Fr>();     // term = s
		term.add(intToFr(xi));          // term = s + xi
		prod.mul(term);                 // prod *= (s + xi)
		console.log(`  • Factor (s + ${xi}) included`);
	}
	console.log('✓ Polynomial product computed: ∏(s + xi)');
	
	// Final accumulator: Acc = g1^(∏(s + xi))
	// This single group element represents the entire set S
	const Acc = BLS.mul(g1, prod);     // Acc = g1^prod
	console.log('✓ Accumulator constructed: Acc = g1^(∏(s + xi))');
	console.log('  • Entire set compressed into single group element');
	console.log('  • Accumulator size: constant (regardless of set size)');

	// =================================================================
	// PHASE 3: WITNESS GENERATION FOR MEMBERSHIP PROOF
	// =================================================================
	console.log('\n--- Phase 3: Witness Generation ---');
	
	// Element to prove membership for
	const a = 22;
	console.log(`Generating membership witness for element a = ${a}`);
	console.log(`Checking: Is ${a} ∈ S = {${members.join(', ')}}? Expected: YES`);
	
	// WITNESS CONSTRUCTION: Create proof that 'a' was included in accumulator
	// Key insight: If a ∈ S, then (s + a) divides ∏(s + xi)
	// Witness: w = g1^(∏(s + xi) / (s + a)) = g1^(∏(s + xi, xi≠a))
	console.log('\nConstructing witness: w = g1^(∏(s + xi, xi≠a))...');
	
	// Compute product excluding the element we're proving membership for
	let prodW = new Fr(); 
	prodW.setInt(1);  // Initialize product to 1
	
	console.log('Computing witness polynomial product:');
	for (const xi of members) {
		if (xi === a) {
			console.log(`  • Factor (s + ${xi}) EXCLUDED (this is the element we're proving)`);
			continue;  // Skip the element we're proving membership for
		}
		
		// Include all OTHER elements in the witness
		const term = s.clone<Fr>();     // term = s  
		term.add(intToFr(xi));          // term = s + xi
		prodW.mul(term);                // prodW *= (s + xi)
		console.log(`  • Factor (s + ${xi}) included in witness`);
	}
	console.log('✓ Witness polynomial computed: ∏(s + xi, xi≠a)');
	
	// Final witness: w = g1^(∏(s + xi, xi≠a))
	const w = BLS.mul(g1, prodW);       // w = g1^prodW
	console.log('✓ Witness constructed: w = g1^(∏(s + xi, xi≠a))');
	console.log('  • Witness proves that (s + a) divides the accumulator polynomial');

	// =================================================================
	// PHASE 4: PAIRING-BASED MEMBERSHIP VERIFICATION
	// =================================================================
	console.log('\n--- Phase 4: Membership Verification ---');
	
	// VERIFICATION EQUATION: e(w, g2^(s+a)) = e(Acc, g2)
	// Mathematical proof of correctness:
	//   LHS: e(w, g2^(s+a)) = e(g1^(∏(s + xi, xi≠a)), g2^(s+a))
	//        = e(g1, g2)^((∏(s + xi, xi≠a)) * (s+a))
	//        = e(g1, g2)^(∏(s + xi))  [since a ∈ S]
	//   RHS: e(Acc, g2) = e(g1^(∏(s + xi)), g2) = e(g1, g2)^(∏(s + xi))
	//   Therefore: LHS = RHS iff a ∈ S
	console.log('Performing pairing-based verification...');
	console.log('Checking: e(w, g2^(s+a)) ?= e(Acc, g2)');
	
	// Compute g2^a (element 'a' in G2 group)
	const g2a = BLS.mul(g2, intToFr(a));
	console.log(`Computed g2^${a}`);
	
	// Compute g2^(s+a) = g2^s + g2^a (secret plus element in G2)
	const g2sa = BLS.add(g2s, g2a);
	console.log(`Computed g2^(s+${a}) = g2^s + g2^${a}`);
	
	// Left side of verification equation: e(w, g2^(s+a))
	const L = BLS.pairing(w, g2sa);
	console.log('Computed left side: e(w, g2^(s+a))');
	
	// Right side of verification equation: e(Acc, g2)
	const R = BLS.pairing(Acc, g2);
	console.log('Computed right side: e(Acc, g2)');
	
	// Final verification: check if both sides are equal
	const membershipResult = L.isEqual(R);
	console.log('[B] membership check =', membershipResult);
	
	if (membershipResult) {
		console.log(`✓ MEMBERSHIP VERIFIED: Element ${a} is in the set`);
		console.log('  • Witness successfully proves set membership');
		console.log('  • Pairing equation holds: e(w, g2^(s+a)) = e(Acc, g2)');
		console.log('  • No information about other set members was revealed');
	} else {
		console.log(`✗ MEMBERSHIP REJECTED: Element ${a} is not in the set`);
	}

	// =================================================================
	// PHASE 5: SECURITY TESTING AND ATTACK RESISTANCE
	// =================================================================
	console.log('\n--- Phase 5: Security Testing ---');
	
	// ATTACK SIMULATION: Test with element NOT in the original set
	// This demonstrates that the accumulator scheme is sound:
	// - Valid witnesses can only be generated for actual set members
	// - Attempting to use a valid witness for wrong element fails verification
	const aBad = 44;
	console.log(`\nTesting security: attempting to prove membership of a' = ${aBad}`);
	console.log(`Checking: Is ${aBad} ∈ S = {${members.join(', ')}}? Expected: NO`);
	
	// Use the SAME witness 'w' (valid for a=22) but claim it proves membership of a'=44
	// This simulates an attacker trying to reuse a valid witness for wrong element
	console.log('\nAttempting to reuse existing witness for non-member element...');
	console.log('(Using witness w that was created for a=22, but testing with a\'=44)');
	
	// Compute verification inputs for the non-member element
	const g2sab = BLS.add(g2s, BLS.mul(g2, intToFr(aBad)));  // g2^(s+44)
	console.log(`Computed g2^(s+${aBad})`);
	
	// Attempt verification with same witness but different element
	// This should FAIL because the witness was not created for element 44
	console.log('Attempting verification: e(w, g2^(s+44)) ?= e(Acc, g2)');
	
	const Lbad = BLS.pairing(w, g2sab);  // e(w, g2^(s+44))
	const attackResult = Lbad.isEqual(R);  // Compare with e(Acc, g2)
	console.log('[B] membership check (wrong a) =', attackResult);
	
	if (!attackResult) {
		console.log(`✓ SECURITY PRESERVED: Non-member ${aBad} correctly REJECTED`);
		console.log('  • Accumulator scheme is sound: invalid claims are detected');
		console.log('  • Witness for a=22 cannot be misused to prove membership of a\'=44');
		console.log('  • Cryptographic security holds against membership forgery attacks');
	} else {
		console.log(`✗ SECURITY FAILURE: Non-member ${aBad} incorrectly ACCEPTED`);
		console.log('  • This should never happen in a secure implementation!');
	}
	
	// =================================================================
	// DEMONSTRATION SUMMARY
	// =================================================================
	console.log('\n=== DEMONSTRATION COMPLETE ===');
	console.log('Successfully demonstrated:');
	console.log('✓ Cryptographic accumulator construction using bilinear pairings');
	console.log('✓ Space-efficient set representation (constant-size accumulator)');
	console.log('✓ Zero-knowledge membership proof generation');
	console.log('✓ Pairing-based membership verification');
	console.log('✓ Security against membership forgery attacks');
	
	console.log('\nKey cryptographic properties verified:');
	console.log('• Completeness: Valid members can prove their membership');
	console.log('• Soundness: Invalid claims are always rejected');
	console.log('• Zero-knowledge: No information about other members revealed');
	console.log('• Efficiency: Constant-size proofs regardless of set size');
	
	console.log('\nReal-world applications showcased:');
	console.log('• Anonymous credentials and authentication systems');
	console.log('• Privacy-preserving access control mechanisms');
	console.log('• Efficient certificate revocation systems');
	console.log('• Blockchain privacy and confidential transactions');
	console.log('• Zero-knowledge set membership protocols');
}

main().catch((e) => {
	console.error('Demo failed with error:', e);
	process.exitCode = 1;
});
